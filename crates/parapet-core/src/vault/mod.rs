//! Versioned, authenticated, encrypted vault.

pub mod format;
pub mod header;
pub mod keyhierarchy;
pub mod records;

pub use records::{RecordKind, VaultBody, VaultRecord};

use zeroize::Zeroize;

use crate::crypto::aead::{self, AeadAlgorithm};
use crate::crypto::kdf::{KdfParams, KDF_ID_ARGON2ID};
use crate::crypto::key::{key32_from_slice, Key32};
use crate::crypto::random;
use crate::error::Error;
use crate::vault::format::{Reader, Writer};
use crate::vault::header::{Header, CRYPTO_VERSION, FORMAT_VERSION};

/// Default AEAD algorithm for new vaults.
pub const DEFAULT_AEAD: AeadAlgorithm = AeadAlgorithm::ChaCha20Poly1305;

/// Maximum accepted body ciphertext length (16 MiB). Rejects maliciously
/// crafted vault headers that would otherwise trigger multi-gigabyte
/// allocations (DoS).
pub const MAX_BODY_CT_LEN: usize = 16 * 1024 * 1024;

/// An unlocked vault: the plaintext records plus the wrap key needed to
/// re-lock (the VEK is rotated on every lock). Key material is zeroized when
/// the vault is dropped or locked.
///
/// **Security note:** `Vault` does NOT implement `Debug` (which would risk
/// leaking key material or record secrets via logging).
pub struct Vault {
    header: Header,
    wrap_key: Key32,
    body: VaultBody,
}

impl Drop for Vault {
    fn drop(&mut self) {
        // Zeroize all plaintext record secrets that live in the body.
        for r in &mut self.body.records {
            r.secret.zeroize();
            if let Some(n) = &mut r.notes {
                n.zeroize();
            }
        }
        // wrap_key is Zeroizing<[u8;32]> and zeroizes itself on drop,
        // but self.body is not Zeroizing, so we do it manually here.
    }
}

impl Vault {
    /// Create a new empty vault and return its locked serialized bytes.
    #[must_use = "the returned bytes are the encrypted vault; ignoring them loses the vault"]
    pub fn create(password: &[u8]) -> crate::Result<Vec<u8>> {
        Self::create_with(password, KdfParams::default(), DEFAULT_AEAD)
    }

    /// Create a new empty vault with explicit KDF and AEAD parameters.
    #[must_use = "the returned bytes are the encrypted vault; ignoring them loses the vault"]
    pub fn create_with(
        password: &[u8],
        kdf_params: KdfParams,
        aead: AeadAlgorithm,
    ) -> crate::Result<Vec<u8>> {
        kdf_params.validate()?;
        let salt = random::salt16()?;
        let header = Header {
            format_version: FORMAT_VERSION,
            crypto_version: CRYPTO_VERSION,
            kdf_id: KDF_ID_ARGON2ID,
            kdf_params,
            salt,
            aead,
        };
        let vek = random::key32()?;
        let body = VaultBody {
            version: 1,
            records: Vec::new(),
        };
        let kek = keyhierarchy::kek(password, &header.salt, &header.kdf_params)?;
        let wrap_key = keyhierarchy::wrap_key(&kek)?;
        seal(&header, &vek, &body, &wrap_key)
    }

    /// Unlock a vault from its serialized bytes.
    ///
    /// A wrong password, corrupted data, or tampered data all return
    /// [`Error::AuthenticationFailed`] (indistinguishable on purpose).
    pub fn unlock(password: &[u8], data: &[u8]) -> crate::Result<Self> {
        let (header, body, wrap_key) = open(password, data)?;
        Ok(Vault {
            header,
            wrap_key,
            body,
        })
    }

    /// The plaintext records (read-only access).
    pub fn records(&self) -> &[VaultRecord] {
        &self.body.records
    }

    /// Look up a record by name.
    pub fn get(&self, name: &str) -> Option<&VaultRecord> {
        self.body.records.iter().find(|r| r.name == name)
    }

    /// Mutable access to the records (for in-place updates).
    ///
    /// This is an in-memory mutation API of the same kind as `add_record` /
    /// `remove_record`: it changes the plaintext body only and has no effect
    /// on the vault format, key hierarchy, or cryptography. Persistence still
    /// requires a subsequent `serialize()` / `lock()`.
    pub fn records_mut(&mut self) -> &mut [VaultRecord] {
        &mut self.body.records
    }

    /// Append a record.
    pub fn add_record(&mut self, record: VaultRecord) {
        self.body.records.push(record);
    }

    /// Remove a record by name, returning it.
    pub fn remove_record(&mut self, name: &str) -> Option<VaultRecord> {
        let i = self.body.records.iter().position(|r| r.name == name)?;
        Some(self.body.records.remove(i))
    }

    /// Re-lock the vault, rotating the VEK and all nonces, and return the new
    /// serialized bytes. Consumes the vault (zeroizing its key material).
    #[must_use = "the returned bytes are the encrypted vault; ignoring them loses updates"]
    pub fn lock(self) -> crate::Result<Vec<u8>> {
        let vek = random::key32()?; // rotate the VEK for per-save key freshness
        seal(&self.header, &vek, &self.body, &self.wrap_key)
    }

    /// Serialize the vault to bytes WITHOUT consuming it, so the caller can
    /// persist changes while keeping the vault unlocked. Rotates the VEK and
    /// nonces (same crypto as `lock`), so a saved file is always cryptographically
    /// independent of the previous one.
    pub fn serialize(&self) -> crate::Result<Vec<u8>> {
        let vek = random::key32()?;
        seal(&self.header, &vek, &self.body, &self.wrap_key)
    }
}

/// A unique random record identifier (32 hex characters).
pub fn random_id() -> crate::Result<String> {
    let b = random::bytes::<16>()?;
    Ok(hex::encode(b))
}

/// Serialize (encrypt) a vault from its components.
fn seal(
    header: &Header,
    vek: &Key32,
    body: &VaultBody,
    wrap_key: &Key32,
) -> crate::Result<Vec<u8>> {
    let header_raw = header.serialize();

    // --- wrap the VEK under the wrap key ---
    let wrap_nonce = random::nonce12()?;
    let wrap_ct_len = crate::crypto::key::KEY_LEN + aead::TAG_LEN; // 32 + 16 = 48
    let wrap_aad = {
        let mut w = Writer::new();
        w.bytes(&header_raw);
        w.u8(aead::NONCE_LEN as u8);
        w.bytes(&wrap_nonce);
        w.u16(wrap_ct_len as u16);
        w.into_vec()
    };
    let wrap_ct = aead::encrypt(
        header.aead,
        wrap_key.as_ref(),
        &wrap_nonce,
        vek.as_ref(),
        &wrap_aad,
    )?;
    debug_assert_eq!(wrap_ct.len(), wrap_ct_len);

    let wrap_section = {
        let mut w = Writer::new();
        w.u8(aead::NONCE_LEN as u8);
        w.bytes(&wrap_nonce);
        w.u16(wrap_ct_len as u16);
        w.bytes(&wrap_ct);
        w.into_vec()
    };

    // --- encrypt the body under a key derived from the VEK ---
    let body_key = keyhierarchy::body_key(vek)?;
    let body_nonce = random::nonce12()?;
    let body_plain = body.to_json()?;
    let body_aad = {
        let mut w = Writer::new();
        w.bytes(&header_raw);
        w.bytes(&wrap_section);
        w.into_vec()
    };
    let body_ct = aead::encrypt(
        header.aead,
        body_key.as_ref(),
        &body_nonce,
        &body_plain,
        &body_aad,
    )?;

    let mut out = Writer::new();
    out.bytes(&header_raw);
    out.bytes(&wrap_section);
    out.u8(aead::NONCE_LEN as u8);
    out.bytes(&body_nonce);
    out.u32(body_ct.len() as u32);
    out.bytes(&body_ct);
    Ok(out.into_vec())
}

/// Parse and decrypt a vault into its components.
fn open(password: &[u8], data: &[u8]) -> crate::Result<(Header, VaultBody, Key32)> {
    let (header, header_raw) = Header::parse(data)?;
    header.kdf_params.validate()?;
    let mut r = Reader::new(&data[header_raw.len()..]);

    // --- parse the wrap section ---
    let wrap_nonce_len = r.u8()?;
    if wrap_nonce_len != aead::NONCE_LEN as u8 {
        return Err(Error::MalformedVault("bad wrap nonce length"));
    }
    let wrap_nonce = r.take(aead::NONCE_LEN)?;
    let wrap_ct_len = r.u16()? as usize;
    if wrap_ct_len != crate::crypto::key::KEY_LEN + aead::TAG_LEN {
        return Err(Error::MalformedVault("bad wrapped key length"));
    }
    let wrap_ct = r.take(wrap_ct_len)?;

    // --- parse the body section ---
    let body_nonce_len = r.u8()?;
    if body_nonce_len != aead::NONCE_LEN as u8 {
        return Err(Error::MalformedVault("bad body nonce length"));
    }
    let body_nonce = r.take(aead::NONCE_LEN)?;
    let body_ct_len = r.u32()? as usize;
    if body_ct_len < aead::TAG_LEN {
        return Err(Error::MalformedVault("body ciphertext too short"));
    }
    if body_ct_len > MAX_BODY_CT_LEN {
        return Err(Error::MalformedVault(
            "body ciphertext exceeds maximum size",
        ));
    }
    let body_ct = r.take(body_ct_len)?;
    if !r.is_empty() {
        return Err(Error::MalformedVault("trailing data after body"));
    }

    // --- unwrap the VEK ---
    let kek = keyhierarchy::kek(password, &header.salt, &header.kdf_params)?;
    let wrap_key = keyhierarchy::wrap_key(&kek)?;
    let wrap_aad = {
        let mut w = Writer::new();
        w.bytes(header_raw);
        w.u8(wrap_nonce_len);
        w.bytes(wrap_nonce);
        w.u16(wrap_ct_len as u16);
        w.into_vec()
    };
    let mut vek_bytes = aead::decrypt(
        header.aead,
        wrap_key.as_ref(),
        wrap_nonce,
        wrap_ct,
        &wrap_aad,
    )?;
    let vek = key32_from_slice(&vek_bytes[..])?;
    vek_bytes.zeroize();

    // --- decrypt the body ---
    let body_key = keyhierarchy::body_key(&vek)?;
    let body_aad = {
        let mut w = Writer::new();
        w.bytes(header_raw);
        w.u8(wrap_nonce_len);
        w.bytes(wrap_nonce);
        w.u16(wrap_ct_len as u16);
        w.bytes(wrap_ct);
        w.into_vec()
    };
    let mut body_plain = aead::decrypt(
        header.aead,
        body_key.as_ref(),
        body_nonce,
        body_ct,
        &body_aad,
    )?;
    let body = VaultBody::from_json(&body_plain[..])?;
    body_plain.zeroize();

    Ok((header, body, wrap_key))
}
