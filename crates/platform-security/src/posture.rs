//! Security posture engine.
//!
//! Computes the overall security posture from the platform provider's
//! capabilities. The posture is a factual assessment, not a marketing claim.
//!
//! ## Security levels
//!
//! Level 1 — Software: vault is protected by master password + AEAD only.
//! Level 2 — Hardened: OS secure storage adds a device-bound layer.
//! Level 3 — Hardware-Backed: hardware (TPM/SE/Keystore) protects the key.
//!
//! ## Degradation
//!
//! If a hardware provider becomes unavailable, the posture degrades
//! explicitly. The UI must reflect this immediately. Silent downgrade
//! is prohibited.

use crate::capabilities::{AttestationSupport, Exportability, ProviderCapabilities, TriState};
use serde::Serialize;

/// The security level (1, 2, or 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityLevel {
    /// Level 1 — master password + AEAD only.
    Software,
    /// Level 2 — OS secure storage adds device binding.
    Hardened,
    /// Level 3 — hardware (TPM/SE/Keystore) protects the key.
    HardwareBacked,
}

impl SecurityLevel {
    pub fn label(self) -> &'static str {
        match self {
            SecurityLevel::Software => "Level 1 — Software",
            SecurityLevel::Hardened => "Level 2 — Hardened",
            SecurityLevel::HardwareBacked => "Level 3 — Hardware-Backed",
        }
    }

    pub fn from_capabilities(caps: &ProviderCapabilities) -> Self {
        if !caps.provider_available {
            return SecurityLevel::Software;
        }

        // Level 3 requires hardware backing.
        if caps.hardware_backed.is_yes() {
            return SecurityLevel::HardwareBacked;
        }

        // Level 2 requires at least OS secure storage (provider available
        // but not hardware-backed).
        if caps.provider_available {
            return SecurityLevel::Hardened;
        }

        SecurityLevel::Software
    }
}

/// Posture state machine states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PostureState {
    /// No platform protection — vault relies on password + AEAD.
    SoftwareOnly,
    /// OS secure storage is active.
    OsProtected,
    /// Hardware-backed key protection is active.
    HardwareBacked,
    /// Hardware was available but is now unavailable (degraded).
    Degraded,
    /// An error occurred during posture assessment.
    Error,
}

/// The full security posture assessment.
#[derive(Debug, Clone, Serialize)]
pub struct SecurityPosture {
    /// Current security level.
    pub level: SecurityLevel,
    /// Current posture state.
    pub state: PostureState,
    /// Provider name (if any).
    pub provider: String,
    /// Whether hardware backing is verified.
    pub hardware_backed: TriState,
    /// Whether user authentication is required.
    pub user_auth_required: TriState,
    /// Whether keys are non-exportable.
    pub non_exportable: Exportability,
    /// Whether attestation is supported.
    pub attestation: AttestationSupport,
    /// Whether device binding is active.
    pub device_bound: bool,
    /// Human-readable evidence list.
    pub evidence: Vec<String>,
    /// Human-readable recommendations.
    pub recommendations: Vec<String>,
}

impl SecurityPosture {
    /// Compute the posture from provider capabilities.
    pub fn from_capabilities(caps: &ProviderCapabilities, device_bound: bool) -> Self {
        let level = SecurityLevel::from_capabilities(caps);
        let state = if !caps.provider_available {
            PostureState::SoftwareOnly
        } else if caps.hardware_backed.is_yes() {
            PostureState::HardwareBacked
        } else {
            PostureState::OsProtected
        };

        let mut evidence = Vec::new();
        let mut recommendations = Vec::new();

        match level {
            SecurityLevel::Software => {
                evidence.push("Encrypted vault (AEAD)".into());
                evidence.push("Master password (Argon2id)".into());
                recommendations
                    .push("Enable platform-backed protection for device binding.".into());
            }
            SecurityLevel::Hardened => {
                evidence.push(format!("OS secure storage ({})", caps.provider_name));
                evidence.push("Encrypted vault (AEAD)".into());
                evidence.push("Master password (Argon2id)".into());
                if caps.hardware_backed.is_no() {
                    evidence.push("Hardware-backed key unavailable".into());
                }
                recommendations.push("Enable hardware-backed protection if available.".into());
            }
            SecurityLevel::HardwareBacked => {
                evidence.push(format!("Hardware-backed key ({})", caps.provider_name));
                evidence.push("Encrypted vault (AEAD)".into());
                evidence.push("Master password (Argon2id)".into());
                if caps.user_auth_required.is_yes() {
                    evidence.push("User authentication required".into());
                }
                if matches!(caps.non_exportable, Exportability::NonExportable) {
                    evidence.push("Non-exportable key".into());
                }
            }
        }

        if device_bound {
            evidence.push("Vault is device-bound".into());
        } else {
            recommendations.push("Enable device binding to prevent cross-device attacks.".into());
        }

        Self {
            level,
            state,
            provider: caps.provider_name.clone(),
            hardware_backed: caps.hardware_backed,
            user_auth_required: caps.user_auth_required,
            non_exportable: caps.non_exportable,
            attestation: caps.attestation,
            device_bound,
            evidence,
            recommendations,
        }
    }

    /// Posture when no provider is available.
    pub fn software_only() -> Self {
        Self {
            level: SecurityLevel::Software,
            state: PostureState::SoftwareOnly,
            provider: "none".into(),
            hardware_backed: TriState::No,
            user_auth_required: TriState::No,
            non_exportable: Exportability::Unknown,
            attestation: AttestationSupport::Unsupported,
            device_bound: false,
            evidence: vec![
                "Encrypted vault (AEAD)".into(),
                "Master password (Argon2id)".into(),
            ],
            recommendations: vec!["Enable platform-backed protection for device binding.".into()],
        }
    }

    /// Degraded posture — hardware was available but is now unavailable.
    pub fn degraded(previous_provider: &str) -> Self {
        Self {
            level: SecurityLevel::Software,
            state: PostureState::Degraded,
            provider: format!("{} (unavailable)", previous_provider),
            hardware_backed: TriState::No,
            user_auth_required: TriState::No,
            non_exportable: Exportability::Unknown,
            attestation: AttestationSupport::Unsupported,
            device_bound: false,
            evidence: vec![
                "Hardware protection was available but is now unavailable".into(),
                "Encrypted vault (AEAD)".into(),
                "Master password (Argon2id)".into(),
            ],
            recommendations: vec![
                "Hardware protection is unavailable. The vault is now software-only.".into(),
                "Check your TPM/hardware security settings.".into(),
            ],
        }
    }
}
