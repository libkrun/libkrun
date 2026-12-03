//! Errors returned by the libkrun API.
//!
//! Each kind of operation has its own error type, so a function can only
//! fail with the codes that apply to it. `Display` prints diagnostics, as does
//! `krun_error_message` in C. The message is not part of the API; branch
//! on the variant (the error code in C), never on the text.
//!
//! The messages are opaque to C, which reads them only through
//! `krun_error_message`. Each enum is `#[non_exhaustive]` and ends with an
//! `Internal` variant for unexpected failures. Generated clients also map
//! codes they do not know to `Internal`, so later releases can add variants;
//! the C API always reports the real code.

use std::fmt;

/// Error configuring a device or building a VM.
#[derive(Debug, thiserror::Error)]
#[cfg_attr(feature = "ffi", derive(ffier::FfiError))]
#[non_exhaustive]
pub enum ConfigurationError {
    /// An argument or required setting is missing or invalid.
    #[error("{0}")]
    #[cfg_attr(feature = "ffi", ffier(code = 1, opaque, message = "invalid argument"))]
    InvalidArg(InvalidArgDetails),

    /// Two settings cannot be used together.
    #[error("{0}")]
    #[cfg_attr(
        feature = "ffi",
        ffier(code = 3, opaque, message = "conflicting settings")
    )]
    Conflicting(ConflictDetails),

    /// The host could not create or configure a resource.
    #[error("{0}")]
    #[cfg_attr(
        feature = "ffi",
        ffier(code = 2, opaque, unknown, message = "internal error")
    )]
    Internal(Box<str>),
}

impl ConfigurationError {
    /// Report which argument or setting was rejected and why.
    pub fn invalid_arg(argument: &'static str, reason: impl Into<Box<str>>) -> Self {
        Self::InvalidArg(InvalidArgDetails {
            argument,
            reason: reason.into(),
        })
    }

    /// Report which settings conflict and why.
    pub fn conflicting(
        first: &'static str,
        second: &'static str,
        reason: impl Into<Box<str>>,
    ) -> Self {
        Self::Conflicting(ConflictDetails {
            first,
            second,
            reason: reason.into(),
        })
    }
}

/// Diagnostic details for a rejected configuration argument.
#[derive(Debug)]
pub struct InvalidArgDetails {
    argument: &'static str,
    reason: Box<str>,
}

impl fmt::Display for InvalidArgDetails {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid argument '{}': {}", self.argument, self.reason)
    }
}

/// Diagnostic details for incompatible configuration settings.
#[derive(Debug)]
pub struct ConflictDetails {
    first: &'static str,
    second: &'static str,
    reason: Box<str>,
}

impl fmt::Display for ConflictDetails {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "conflicting settings '{}' and '{}': {}",
            self.first, self.second, self.reason
        )
    }
}

/// Error loading a guest payload: a kernel, firmware or enclave image.
#[derive(Debug, thiserror::Error)]
#[cfg_attr(feature = "ffi", derive(ffier::FfiError))]
#[non_exhaustive]
pub enum PayloadError {
    /// A file the payload needs cannot be read.
    #[error("{0}")]
    #[cfg_attr(feature = "ffi", ffier(code = 1, opaque, message = "file not found"))]
    NotFound(Box<str>),

    /// libkrunfw is missing, has an incompatible ABI, or did not provide the
    /// images the payload needs.
    #[error("{0}")]
    #[cfg_attr(feature = "ffi", ffier(code = 2, opaque, message = "libkrunfw error"))]
    Libkrunfw(Box<str>),

    /// This build of libkrun does not support the payload.
    #[error("unsupported: {0}")]
    #[cfg_attr(feature = "ffi", ffier(code = 3, opaque, message = "unsupported"))]
    Unsupported(Box<str>),

    /// An unexpected failure, such as a failed operating system call. Generated
    /// clients also map codes they do not know here.
    #[error("{0}")]
    #[cfg_attr(
        feature = "ffi",
        ffier(code = 4, opaque, unknown, message = "internal error")
    )]
    Internal(Box<str>),
}

/// Error from running a VM.
#[derive(Debug, thiserror::Error)]
#[cfg_attr(feature = "ffi", derive(ffier::FfiError))]
#[non_exhaustive]
pub enum StartError {
    /// The VM could not start or encountered a fatal error while running.
    #[error("{0}")]
    #[cfg_attr(
        feature = "ffi",
        ffier(code = 1, opaque, unknown, message = "internal error")
    )]
    Internal(Box<str>),
}

/// Error asking a VM to change state through a `VmmHandle`.
#[derive(Debug, thiserror::Error)]
#[cfg_attr(feature = "ffi", derive(ffier::FfiError))]
#[non_exhaustive]
pub enum VmControlError {
    /// The request is not supported for this VM, platform or build.
    #[error("unsupported: {0}")]
    #[cfg_attr(feature = "ffi", ffier(code = 1, opaque, message = "unsupported"))]
    Unsupported(Box<str>),

    /// The VM no longer accepts control requests.
    #[error("the VM control connection is closed")]
    #[cfg_attr(feature = "ffi", ffier(code = 3))]
    Disconnected,

    /// An unexpected failure, such as a failed operating system call. Generated
    /// clients also map codes they do not know here.
    #[error("{0}")]
    #[cfg_attr(
        feature = "ffi",
        ffier(code = 2, opaque, unknown, message = "internal error")
    )]
    Internal(Box<str>),
}

/// Error setting up libkrun's logger.
#[derive(Debug, thiserror::Error)]
#[cfg_attr(feature = "ffi", derive(ffier::FfiError))]
#[non_exhaustive]
pub enum LogError {
    /// A logger is already installed in this process.
    #[error("{0}")]
    #[cfg_attr(
        feature = "ffi",
        ffier(code = 1, opaque, message = "logger already initialized")
    )]
    AlreadyInitialized(Box<str>),

    /// The log target cannot be used.
    #[error("{0}")]
    #[cfg_attr(
        feature = "ffi",
        ffier(code = 2, opaque, message = "invalid log target")
    )]
    Target(Box<str>),

    /// An unexpected failure, such as a failed operating system call. Generated
    /// clients also map codes they do not know here.
    #[error("{0}")]
    #[cfg_attr(
        feature = "ffi",
        ffier(code = 3, opaque, unknown, message = "internal error")
    )]
    Internal(Box<str>),
}
