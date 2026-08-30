//! Android platform key provider.
//!
//! Uses Android Keystore for hardware-backed key protection. Android
//! Keystore can provide hardware-backed keys (via TEE or StrongBox),
//! user-authentication binding, key attestation, and non-exportable keys.
//!
//! ## Communication model
//!
//! On Android, the Rust security core is loaded via FFI. The Keystore
//! operations are performed on the Kotlin/Android side, with results
//! passed back through FFI. This provider is the Rust-side interface
//! that would delegate to the Android platform adapter.
//!
//! ## Current status
//!
//! This provider is an interface stub. The actual Android Keystore
//! integration will be implemented in the Android app (Phase 6).
//! Capabilities are reported as `Unknown` until actual detection is built
//! and tested on real hardware.

use crate::capabilities::{AttestationSupport, Exportability, ProviderCapabilities, TriState};
use crate::provider::{PlatformError, PlatformKeyProvider};
use zeroize::Zeroizing;

pub struct AndroidProvider {
    caps: ProviderCapabilities,
}

impl AndroidProvider {
    pub fn new() -> Self {
        let caps = detect_capabilities();
        Self { caps }
    }
}

impl Default for AndroidProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl PlatformKeyProvider for AndroidProvider {
    fn capabilities(&self) -> ProviderCapabilities {
        self.caps.clone()
    }

    fn generate_protection_key(&self, _key_id: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(
            "Android provider not yet implemented".into(),
        ))
    }

    fn key_exists(&self, _key_id: &str) -> Result<bool, PlatformError> {
        Err(PlatformError::Unsupported(
            "Android provider not yet implemented".into(),
        ))
    }

    fn wrap_key(&self, _key_id: &str, _plaintext_key: &[u8]) -> Result<Vec<u8>, PlatformError> {
        Err(PlatformError::Unsupported(
            "Android provider not yet implemented".into(),
        ))
    }

    fn unwrap_key(
        &self,
        _key_id: &str,
        _wrapped_key: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        Err(PlatformError::Unsupported(
            "Android provider not yet implemented".into(),
        ))
    }

    fn delete_key(&self, _key_id: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(
            "Android provider not yet implemented".into(),
        ))
    }
}

fn detect_capabilities() -> ProviderCapabilities {
    ProviderCapabilities {
        provider_name: "Android Keystore (not yet implemented)".into(),
        provider_available: true, // Keystore is always available on Android
        hardware_backed: TriState::Unknown, // Depends on device hardware
        user_auth_required: TriState::Unknown,
        non_exportable: Exportability::Unknown,
        secure_execution: TriState::Unknown,
        attestation: AttestationSupport::Unknown,
        persistent: TriState::Yes, // Keystore keys persist
        platform: "android".into(),
    }
}
