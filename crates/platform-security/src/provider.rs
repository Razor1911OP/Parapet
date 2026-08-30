//! The platform key provider trait.
//!
//! This trait abstracts platform-specific key-protection mechanisms (TPM,
//! Keychain, Secure Enclave, Android Keystore, Linux kernel keyring). It
//! does NOT replace the vault cryptography — it adds an optional
//! device-bound key-protection layer.
//!
//! ## Key wrapping architecture
//!
//! The existing vault key (derived from master password → Argon2id → HKDF)
//! can be additionally wrapped by a platform key. This provides device
//! binding: the vault file alone is insufficient to decrypt the vault
//! because the platform key is needed to unwrap the vault key.
//!
//! ```text
//! Master Password → Argon2id → HKDF → Vault Key
//!                                          │
//!                                     Platform
//!                                     Protection
//!                                          │
//!                              TPM / Keychain / Keystore
//! ```
//!
//! The platform key is never exposed as raw bytes when the platform API
//! provides opaque key handles (e.g., Android Keystore, Secure Enclave).

use crate::capabilities::ProviderCapabilities;
use zeroize::Zeroizing;

/// Error type for platform key operations.
#[derive(Debug, thiserror::Error)]
pub enum PlatformError {
    /// The provider is not available on this device.
    #[error("platform provider not available")]
    ProviderUnavailable,

    /// The hardware security module is not present or is disabled.
    #[error("hardware security not available: {0}")]
    HardwareUnavailable(String),

    /// User authentication was cancelled or failed.
    #[error("user authentication failed or cancelled")]
    UserAuthFailed,

    /// The requested key does not exist in the platform store.
    #[error("key not found in platform store")]
    KeyNotFound,

    /// The key exists but cannot be used (e.g., invalidated by biometric change).
    #[error("key has been invalidated: {0}")]
    KeyInvalidated(String),

    /// A cryptographic operation failed.
    #[error("cryptographic operation failed: {0}")]
    CryptoError(String),

    /// The operation is not supported by this provider.
    #[error("operation not supported: {0}")]
    Unsupported(String),

    /// Permission to access the platform store was denied.
    #[error("permission denied: {0}")]
    PermissionDenied(String),

    /// An internal provider error.
    #[error("provider error: {0}")]
    Internal(String),
}

/// The platform key provider trait.
///
/// Implementations are platform-specific. The trait is deliberately narrow:
/// it exposes operations, not raw key material.
pub trait PlatformKeyProvider: Send + Sync {
    /// Report the provider's capabilities on this device.
    fn capabilities(&self) -> ProviderCapabilities;

    /// Generate a new protection key in the platform store.
    ///
    /// The key is identified by `key_id`. If the key already exists, this
    /// returns an error.
    fn generate_protection_key(&self, key_id: &str) -> Result<(), PlatformError>;

    /// Check whether a key with the given ID exists in the platform store.
    fn key_exists(&self, key_id: &str) -> Result<bool, PlatformError>;

    /// Wrap (encrypt) a key using the platform protection key.
    ///
    /// `plaintext_key` is the vault key (or any 256-bit key) to protect.
    /// Returns a wrapped blob that can be stored alongside the vault file.
    /// The wrapped blob can only be unwrapped on this device (or with this
    /// platform key).
    fn wrap_key(&self, key_id: &str, plaintext_key: &[u8]) -> Result<Vec<u8>, PlatformError>;

    /// Unwrap (decrypt) a wrapped key using the platform protection key.
    ///
    /// Returns the unwrapped key in a `Zeroizing` buffer. If user
    /// authentication is required, the platform will prompt the user.
    fn unwrap_key(
        &self,
        key_id: &str,
        wrapped_key: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, PlatformError>;

    /// Delete a key from the platform store.
    fn delete_key(&self, key_id: &str) -> Result<(), PlatformError>;

    /// Whether using this key requires user authentication (biometric, PIN).
    fn requires_user_auth(&self) -> bool {
        self.capabilities().user_auth_required.is_yes()
    }

    /// Whether the key is hardware-backed.
    fn is_hardware_backed(&self) -> bool {
        self.capabilities().hardware_backed.is_yes()
    }

    /// Return attestation evidence for the key, if supported.
    ///
    /// This returns raw attestation data (e.g., a certificate chain). The
    /// caller is responsible for verifying the attestation chain.
    fn attestation(&self, _key_id: &str) -> Result<Vec<u8>, PlatformError> {
        Err(PlatformError::Unsupported(
            "attestation not supported by this provider".into(),
        ))
    }
}
