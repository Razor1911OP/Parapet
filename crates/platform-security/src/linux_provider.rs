//! Linux platform key provider.
//!
//! Linux support must acknowledge distro and hardware variability.
//! Potential mechanisms: TPM 2.0, kernel keyring (trusted/encrypted keys),
//! desktop secret-storage services (Secret Service / GNOME Keyring / KWallet).
//!
//! ## Current status
//!
//! This provider is an interface stub. On Linux, it would check:
//! - `/dev/tpm0` or `/dev/tpmrm0` for TPM 2.0 presence
//! - `/proc/keys` for kernel keyring support
//! - `org.freedesktop.secrets` D-Bus service for desktop secret storage
//!
//! Capabilities are reported as `Unknown` until actual detection is built
//! and tested on real hardware.

use crate::capabilities::{AttestationSupport, Exportability, ProviderCapabilities, TriState};
use crate::provider::{PlatformError, PlatformKeyProvider};
use zeroize::Zeroizing;

pub struct LinuxProvider {
    caps: ProviderCapabilities,
}

impl LinuxProvider {
    pub fn new() -> Self {
        let caps = detect_capabilities();
        Self { caps }
    }
}

impl Default for LinuxProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl PlatformKeyProvider for LinuxProvider {
    fn capabilities(&self) -> ProviderCapabilities {
        self.caps.clone()
    }

    fn generate_protection_key(&self, _key_id: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(
            "Linux provider not yet implemented".into(),
        ))
    }

    fn key_exists(&self, _key_id: &str) -> Result<bool, PlatformError> {
        Err(PlatformError::Unsupported(
            "Linux provider not yet implemented".into(),
        ))
    }

    fn wrap_key(&self, _key_id: &str, _plaintext_key: &[u8]) -> Result<Vec<u8>, PlatformError> {
        Err(PlatformError::Unsupported(
            "Linux provider not yet implemented".into(),
        ))
    }

    fn unwrap_key(
        &self,
        _key_id: &str,
        _wrapped_key: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        Err(PlatformError::Unsupported(
            "Linux provider not yet implemented".into(),
        ))
    }

    fn delete_key(&self, _key_id: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(
            "Linux provider not yet implemented".into(),
        ))
    }
}

fn detect_capabilities() -> ProviderCapabilities {
    // Check for TPM device files.
    let tpm_present =
        std::path::Path::new("/dev/tpmrm0").exists() || std::path::Path::new("/dev/tpm0").exists();

    ProviderCapabilities {
        provider_name: if tpm_present {
            "Linux (TPM 2.0 device detected, full provider not yet implemented)"
        } else {
            "Linux (no TPM detected, keyring detection not yet implemented)"
        }
        .into(),
        provider_available: true, // Some form of key storage is always possible on Linux
        hardware_backed: if tpm_present {
            TriState::Unknown
        } else {
            TriState::No
        },
        // Unknown because even with TPM present, we haven't verified it's usable
        user_auth_required: TriState::Unknown,
        non_exportable: Exportability::Unknown,
        secure_execution: if tpm_present {
            TriState::Unknown
        } else {
            TriState::No
        },
        attestation: AttestationSupport::Unknown,
        persistent: TriState::Unknown, // Depends on which mechanism is used
        platform: "linux".into(),
    }
}
