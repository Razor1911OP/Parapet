//! Platform-backed key protection and hardware capability detection.
//!
//! This crate provides the `PlatformKeyProvider` trait and platform-specific
//! implementations. It does **not** replace the vault cryptography in
//! `parapet-core`; it adds an optional device-bound key-protection layer.
//!
//! ## Design principle
//!
//! > The product should never tell the user "your device is secure."
//! > It should tell the user "your device currently provides these verified
//! > security capabilities, and this vault is using them in these specific
//! > ways."
//!
//! Every provider reports actual capabilities. `UNKNOWN` is never converted
//! to `YES`. If a hardware feature cannot be verified, it is reported as
//! `UNKNOWN` or `NO`, never as `YES`.

#![forbid(unsafe_code)]

pub mod capabilities;
pub mod posture;
pub mod provider;

pub use capabilities::*;
pub use posture::*;
pub use provider::*;

#[cfg(target_os = "windows")]
pub mod windows_provider;

#[cfg(target_os = "macos")]
pub mod macos_provider;

#[cfg(target_os = "linux")]
pub mod linux_provider;

#[cfg(target_os = "android")]
pub mod android_provider;

/// Get the platform provider for the current OS.
///
/// Returns `None` if no provider is available (e.g., unsupported OS or
/// hardware not detected).
pub fn current_provider() -> Option<Box<dyn PlatformKeyProvider>> {
    #[cfg(target_os = "windows")]
    {
        let p = windows_provider::WindowsProvider::new();
        if p.capabilities().provider_available {
            return Some(Box::new(p));
        }
    }

    #[cfg(target_os = "macos")]
    {
        let p = macos_provider::MacOsProvider::new();
        if p.capabilities().provider_available {
            return Some(Box::new(p));
        }
    }

    #[cfg(target_os = "linux")]
    {
        let p = linux_provider::LinuxProvider::new();
        if p.capabilities().provider_available {
            return Some(Box::new(p));
        }
    }

    #[cfg(target_os = "android")]
    {
        let p = android_provider::AndroidProvider::new();
        if p.capabilities().provider_available {
            return Some(Box::new(p));
        }
    }

    None
}
