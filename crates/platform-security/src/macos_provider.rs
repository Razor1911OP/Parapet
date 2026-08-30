//! macOS platform key provider.
//!
//! Uses Keychain for OS-level key storage and Secure Enclave for
//! hardware-backed keys where supported.
//!
//! ## Secure Enclave constraints
//!
//! Apple documents that Secure Enclave private keys are generated there
//! and cannot be imported. The architecture must use a wrapping/indirection
//! approach: generate an SE key, use it to wrap the vault key.
//!
//! ## Current status
//!
//! This provider is an interface stub. On macOS, it would use the
//! `Security` framework via the `core-foundation` and `security-framework`
//! crates. Capabilities are reported as `Unknown` until the actual
//! implementation is built and tested on real hardware.

use crate::capabilities::{AttestationSupport, Exportability, ProviderCapabilities, TriState};
use crate::provider::{PlatformError, PlatformKeyProvider};
use zeroize::Zeroizing;

pub struct MacOsProvider {
    caps: ProviderCapabilities,
}

impl MacOsProvider {
    pub fn new() -> Self {
        let caps = detect_capabilities();
        Self { caps }
    }
}

impl Default for MacOsProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl PlatformKeyProvider for MacOsProvider {
    fn capabilities(&self) -> ProviderCapabilities {
        self.caps.clone()
    }

    fn generate_protection_key(&self, _key_id: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(
            "macOS provider not yet implemented".into(),
        ))
    }

    fn key_exists(&self, _key_id: &str) -> Result<bool, PlatformError> {
        Err(PlatformError::Unsupported(
            "macOS provider not yet implemented".into(),
        ))
    }

    fn wrap_key(&self, _key_id: &str, _plaintext_key: &[u8]) -> Result<Vec<u8>, PlatformError> {
        Err(PlatformError::Unsupported(
            "macOS provider not yet implemented".into(),
        ))
    }

    fn unwrap_key(
        &self,
        _key_id: &str,
        _wrapped_key: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        Err(PlatformError::Unsupported(
            "macOS provider not yet implemented".into(),
        ))
    }

    fn delete_key(&self, _key_id: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(
            "macOS provider not yet implemented".into(),
        ))
    }
}

fn detect_capabilities() -> ProviderCapabilities {
    // Keychain is always available on macOS.
    // Secure Enclave availability depends on the hardware (Apple T-series
    // or Apple Silicon). We report Unknown until actual detection is built.
    ProviderCapabilities {
        provider_name: "Keychain (Secure Enclave detection not yet implemented)".into(),
        provider_available: true,
        hardware_backed: TriState::Unknown,
        user_auth_required: TriState::Unknown,
        non_exportable: Exportability::Unknown,
        secure_execution: TriState::Unknown,
        attestation: AttestationSupport::Unknown,
        persistent: TriState::Yes, // Keychain persists
        platform: "macos".into(),
    }
}
