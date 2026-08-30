//! Provider capability reporting.
//!
//! Every provider reports what it can actually verify. `Unknown` is never
//! converted to `Yes`. The UI must display these values faithfully.

use serde::Serialize;

/// A tri-state: `Yes`, `No`, or `Unknown`.
///
/// `Unknown` means the provider could not verify the property. It must
/// never be silently upgraded to `Yes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TriState {
    Yes,
    No,
    Unknown,
}

impl TriState {
    pub fn is_yes(self) -> bool {
        matches!(self, TriState::Yes)
    }

    pub fn is_no(self) -> bool {
        matches!(self, TriState::No)
    }

    pub fn is_unknown(self) -> bool {
        matches!(self, TriState::Unknown)
    }
}

impl From<bool> for TriState {
    fn from(b: bool) -> Self {
        if b {
            TriState::Yes
        } else {
            TriState::No
        }
    }
}

/// Key exportability classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Exportability {
    NonExportable,
    Exportable,
    Unknown,
}

/// Attestation support level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestationSupport {
    Supported,
    Unsupported,
    Unknown,
}

/// The full capability set reported by a provider.
#[derive(Debug, Clone, Serialize)]
pub struct ProviderCapabilities {
    /// Human-readable provider name (e.g., "TPM/CNG", "Keychain/Secure Enclave").
    pub provider_name: String,
    /// Whether the provider is available on this device.
    pub provider_available: bool,
    /// Whether the provider uses hardware-backed key storage.
    pub hardware_backed: TriState,
    /// Whether key use requires user authentication (biometric, PIN, etc.).
    pub user_auth_required: TriState,
    /// Whether keys are non-exportable from the hardware/software store.
    pub non_exportable: Exportability,
    /// Whether secure execution (TEE, SE, TPM) is available.
    pub secure_execution: TriState,
    /// Whether key attestation is supported.
    pub attestation: AttestationSupport,
    /// Whether keys persist across reboots.
    pub persistent: TriState,
    /// Platform identifier (e.g., "windows", "macos", "linux", "android").
    pub platform: String,
}

impl Default for ProviderCapabilities {
    fn default() -> Self {
        Self {
            provider_name: "none".into(),
            provider_available: false,
            hardware_backed: TriState::No,
            user_auth_required: TriState::No,
            non_exportable: Exportability::Unknown,
            secure_execution: TriState::No,
            attestation: AttestationSupport::Unsupported,
            persistent: TriState::No,
            platform: "unknown".into(),
        }
    }
}
