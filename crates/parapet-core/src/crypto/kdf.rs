//! Password-based key derivation: Argon2id (RFC 9106, v1.3).
//!
//! Argon2id was chosen because it resists both GPU (side-channel) and
//! time-memory trade-off attacks. Default parameters target the OWASP
//! recommendation for interactive password hashing (64 MiB, t=3, p=4).
//! Parameters are stored in the vault header so they can be tuned upward in
//! future format versions without breaking existing vaults.

use argon2::{Algorithm, Argon2, Params, Version};

use crate::crypto::key::{key32_from_array, Key32};
use crate::error::Error;

/// Default memory cost in KiB (64 MiB).
pub const DEFAULT_M_COST_KIB: u32 = 64 * 1024;
/// Default time (iteration) cost.
pub const DEFAULT_T_COST: u32 = 3;
/// Default parallelism (lanes).
pub const DEFAULT_P_COST: u32 = 4;
/// Salt length in bytes (128 bits).
pub const SALT_LEN: usize = 16;
/// KDF output length in bytes (256-bit key).
pub const OUTPUT_LEN: usize = 32;
/// Wire identifier for Argon2id, recorded in the vault header.
pub const KDF_ID_ARGON2ID: u16 = 1;

/// Maximum accepted memory cost (1 GiB). Rejects maliciously crafted vault
/// headers that would otherwise trigger multi-gigabyte allocations (DoS).
pub const MAX_M_COST_KIB: u32 = 1024 * 1024;
/// Maximum accepted time (iteration) cost.
pub const MAX_T_COST: u32 = 100;
/// Maximum accepted parallelism.
pub const MAX_P_COST: u32 = 64;

/// Minimum accepted memory cost (8 KiB). Prevents weak KDF parameters that
/// would make brute-force attacks trivially fast.
pub const MIN_M_COST_KIB: u32 = 8;
/// Minimum accepted time (iteration) cost.
pub const MIN_T_COST: u32 = 1;
/// Minimum accepted parallelism.
pub const MIN_P_COST: u32 = 1;

/// Argon2id parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory cost, in KiB.
    pub m_cost_kib: u32,
    /// Time (iteration) cost.
    pub t_cost: u32,
    /// Parallelism.
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            m_cost_kib: DEFAULT_M_COST_KIB,
            t_cost: DEFAULT_T_COST,
            p_cost: DEFAULT_P_COST,
        }
    }
}

impl KdfParams {
    /// Convert to the `argon2` crate's `Params`, enforcing safe bounds.
    pub fn to_argon2(&self) -> crate::Result<Params> {
        self.validate()?;
        Params::new(self.m_cost_kib, self.t_cost, self.p_cost, Some(OUTPUT_LEN))
            .map_err(|e| Error::Kdf(e.to_string()))
    }

    /// Validate that parameters are within safe bounds. Called on both
    /// create and unlock paths to ensure no weak or DoS-inducing parameters
    /// are accepted.
    pub fn validate(&self) -> crate::Result<()> {
        if self.m_cost_kib < MIN_M_COST_KIB {
            return Err(Error::InvalidParameter("memory cost below safe minimum"));
        }
        if self.m_cost_kib > MAX_M_COST_KIB {
            return Err(Error::InvalidParameter("memory cost exceeds safe maximum"));
        }
        if self.t_cost < MIN_T_COST {
            return Err(Error::InvalidParameter("time cost below safe minimum"));
        }
        if self.t_cost > MAX_T_COST {
            return Err(Error::InvalidParameter("time cost exceeds safe maximum"));
        }
        if self.p_cost < MIN_P_COST {
            return Err(Error::InvalidParameter("parallelism below safe minimum"));
        }
        if self.p_cost > MAX_P_COST {
            return Err(Error::InvalidParameter("parallelism exceeds safe maximum"));
        }
        Ok(())
    }
}

/// Derive a 256-bit key-encryption key (KEK) from a password and salt using
/// Argon2id v1.3. The password bytes are used only inside the KDF and are
/// not logged, cached, or copied beyond what the KDF requires.
///
/// The salt must be at least 8 bytes (enforced by Argon2). The vault format
/// layer additionally requires a 16-byte salt in the header.
pub fn derive_kek(password: &[u8], salt: &[u8], params: &KdfParams) -> crate::Result<Key32> {
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.to_argon2()?);
    let mut out = [0u8; OUTPUT_LEN];
    argon
        .hash_password_into(password, salt, &mut out)
        .map_err(|e| Error::Kdf(e.to_string()))?;
    Ok(key32_from_array(out))
}
