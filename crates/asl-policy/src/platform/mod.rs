#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(windows)]
pub mod windows;

/// Set an environment variable during single-threaded process startup.
///
/// Callers must invoke this before spawning workers or any other thread that
/// can read or write the process environment.
pub fn set_startup_environment(
    name: impl AsRef<std::ffi::OsStr>,
    value: impl AsRef<std::ffi::OsStr>,
) {
    // SAFETY: the public contract restricts this to pre-threaded startup.
    unsafe { std::env::set_var(name, value) }
}

#[cfg(any(windows, target_os = "linux"))]
pub use self::platform_impl::{protect_secret, unprotect_secret, validate_storage_root};

#[cfg(windows)]
mod platform_impl {
    pub use super::windows::{protect_secret, unprotect_secret, validate_storage_root};
}

#[cfg(target_os = "linux")]
mod platform_impl {
    pub use super::linux::{protect_secret, unprotect_secret, validate_storage_root};
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn validate_storage_root(_: &std::path::Path) -> Result<(), asl_types::error::AslError> {
    Err(asl_types::error::AslError::PlatformUnavailable)
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn protect_secret(_: &[u8]) -> Result<Vec<u8>, asl_types::error::AslError> {
    Err(asl_types::error::AslError::PlatformUnavailable)
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn unprotect_secret(
    _: &[u8],
) -> Result<zeroize::Zeroizing<Vec<u8>>, asl_types::error::AslError> {
    Err(asl_types::error::AslError::PlatformUnavailable)
}
