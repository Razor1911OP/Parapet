//! Platform security commands — expose capability/posture info to the frontend.
//!
//! These commands let the UI display the device's actual security capabilities.
//! No raw keys or sensitive material cross the boundary.

use platform_security::{current_provider, ProviderCapabilities, SecurityPosture};

/// Get the platform's security capabilities (from the actual provider).
#[tauri::command]
pub fn get_platform_capabilities() -> Option<ProviderCapabilities> {
    let provider = current_provider()?;
    Some(provider.capabilities())
}

/// Get the current security posture (level, state, evidence).
#[tauri::command]
pub fn get_platform_security_posture() -> SecurityPosture {
    match current_provider() {
        Some(provider) => {
            let caps = provider.capabilities();
            SecurityPosture::from_capabilities(&caps, false)
        }
        None => SecurityPosture::software_only(),
    }
}
