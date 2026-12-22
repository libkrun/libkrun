//! Errors returned by the libkrun API.

use std::fmt;
use std::io;
#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;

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

    /// The host could not create or configure a resource, or an unclassified
    /// failure occurred. Specific failures may move to dedicated variants in
    /// future releases; generated clients also map unknown codes here.
    #[error("{0}")]
    #[cfg_attr(
        feature = "ffi",
        ffier(code = 2, opaque, unknown, message = "internal error")
    )]
    Internal(ErrorDetails),
}

impl ConfigurationError {
    /// Report which argument or setting was rejected and why.
    pub(crate) fn invalid_arg(argument: &'static str, reason: impl Into<Box<str>>) -> Self {
        Self::InvalidArg(InvalidArgDetails {
            argument,
            reason: reason.into(),
        })
    }

    /// Report which settings conflict and why.
    pub(crate) fn conflicting(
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

/// Diagnostic details for an unsupported feature or operation.
#[derive(Debug)]
pub struct UnsupportedDetails {
    feature: &'static str,
    reason: Box<str>,
}

impl fmt::Display for UnsupportedDetails {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unsupported '{}': {}", self.feature, self.reason)
    }
}

/// Diagnostic details for a libkrunfw ABI version mismatch.
#[derive(Debug)]
pub struct LibkrunfwAbiMismatchDetails {
    expected: i32,
    found: i32,
}

impl LibkrunfwAbiMismatchDetails {
    /// Expected libkrunfw ABI version.
    pub fn expected(&self) -> i32 {
        self.expected
    }

    /// Actual ABI version reported by the loaded libkrunfw.
    pub fn found(&self) -> i32 {
        self.found
    }
}

impl fmt::Display for LibkrunfwAbiMismatchDetails {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "libkrunfw ABI mismatch: expected {}, found {}",
            self.expected, self.found
        )
    }
}

/// Opaque diagnostic message attached to an error variant.
#[derive(Debug)]
pub struct ErrorDetails(Box<str>);

impl fmt::Display for ErrorDetails {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<String> for ErrorDetails {
    fn from(message: String) -> Self {
        Self(message.into_boxed_str())
    }
}

impl From<&str> for ErrorDetails {
    fn from(message: &str) -> Self {
        Self(message.into())
    }
}

/// Diagnostic details for a host file that could not be read.
#[derive(Debug)]
pub struct FileIoDetails {
    path: PathBuf,
    error: io::Error,
}

#[cfg(test)]
impl FileIoDetails {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn kind(&self) -> io::ErrorKind {
        self.error.kind()
    }
}

impl fmt::Display for FileIoDetails {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path.display(), self.error)
    }
}

/// Error loading a guest payload: a kernel, firmware or enclave image.
#[derive(Debug, thiserror::Error)]
#[cfg_attr(feature = "ffi", derive(ffier::FfiError))]
#[non_exhaustive]
pub enum PayloadError {
    /// A file the payload needs cannot be read.
    #[error("{0}")]
    #[cfg_attr(feature = "ffi", ffier(code = 1, opaque, message = "file I/O error"))]
    FileIo(FileIoDetails),

    /// libkrunfw is missing or did not provide the images the payload needs.
    #[error("{0}")]
    #[cfg_attr(feature = "ffi", ffier(code = 2, opaque, message = "libkrunfw error"))]
    Libkrunfw(ErrorDetails),

    /// libkrunfw has an incompatible ABI version.
    #[error("{0}")]
    #[cfg_attr(
        feature = "ffi",
        ffier(code = 5, opaque, message = "libkrunfw ABI mismatch")
    )]
    LibkrunfwAbiMismatch(LibkrunfwAbiMismatchDetails),

    /// This build of libkrun does not support the payload.
    #[error("{0}")]
    #[cfg_attr(feature = "ffi", ffier(code = 3, opaque, message = "unsupported"))]
    Unsupported(UnsupportedDetails),

    /// An unexpected or unclassified failure, such as a failed operating system
    /// call. Specific failures may move to dedicated variants in future
    /// releases; generated clients also map unknown codes here.
    #[error("{0}")]
    #[cfg_attr(
        feature = "ffi",
        ffier(code = 4, opaque, unknown, message = "internal error")
    )]
    Internal(ErrorDetails),
}

impl PayloadError {
    pub(crate) fn file_io(path: impl Into<PathBuf>, error: io::Error) -> Self {
        Self::FileIo(FileIoDetails {
            path: path.into(),
            error,
        })
    }

    pub(crate) fn libkrunfw_abi_mismatch(expected: i32, found: i32) -> Self {
        Self::LibkrunfwAbiMismatch(LibkrunfwAbiMismatchDetails { expected, found })
    }

    #[cfg(not(feature = "tee"))]
    pub(crate) fn unsupported(feature: &'static str, reason: impl Into<Box<str>>) -> Self {
        Self::Unsupported(UnsupportedDetails {
            feature,
            reason: reason.into(),
        })
    }
}

/// A recoverable failure while starting a VM.
#[derive(Debug, thiserror::Error)]
#[cfg_attr(feature = "ffi", derive(ffier::FfiError))]
#[non_exhaustive]
pub enum StartError {
    /// The VM could not start. Specific failures may move to dedicated
    /// variants in future releases. Generated clients also map unknown
    /// codes here.
    #[error("{0}")]
    #[cfg_attr(
        feature = "ffi",
        ffier(code = 1, opaque, unknown, message = "internal error")
    )]
    Internal(ErrorDetails),
}

/// Error asking a VM to change state through a `VmmHandle`.
#[derive(Debug, thiserror::Error)]
#[cfg_attr(feature = "ffi", derive(ffier::FfiError))]
#[non_exhaustive]
pub enum VmControlError {
    /// The request is not supported for this VM, platform or build.
    #[error("{0}")]
    #[cfg_attr(feature = "ffi", ffier(code = 1, opaque, message = "unsupported"))]
    Unsupported(UnsupportedDetails),

    /// The VM no longer accepts control requests.
    #[error("the VM control connection is closed")]
    #[cfg_attr(feature = "ffi", ffier(code = 3))]
    Disconnected,

    /// The VM did not start the request in time. The request was withdrawn and
    /// has no effect.
    #[error("timed out and withdrawn before the VM started the request")]
    #[cfg_attr(feature = "ffi", ffier(code = 4))]
    TimedOut,

    /// An unexpected or unclassified failure, such as a failed operating system
    /// call. Specific failures may move to dedicated variants in future
    /// releases; generated clients also map unknown codes here.
    #[error("{0}")]
    #[cfg_attr(
        feature = "ffi",
        ffier(code = 2, opaque, unknown, message = "internal error")
    )]
    Internal(ErrorDetails),
}

impl VmControlError {
    pub(crate) fn unsupported(feature: &'static str, reason: impl Into<Box<str>>) -> Self {
        Self::Unsupported(UnsupportedDetails {
            feature,
            reason: reason.into(),
        })
    }
}

/// Error setting up libkrun's logger.
#[cfg(feature = "ffi")]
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
    AlreadyInitialized(ErrorDetails),

    /// The log target cannot be used.
    #[error("{0}")]
    #[cfg_attr(
        feature = "ffi",
        ffier(code = 2, opaque, message = "invalid log target")
    )]
    Target(ErrorDetails),

    /// An unexpected or unclassified failure, such as a failed operating system
    /// call. Specific failures may move to dedicated variants in future
    /// releases; generated clients also map unknown codes here.
    #[error("{0}")]
    #[cfg_attr(
        feature = "ffi",
        ffier(code = 3, opaque, unknown, message = "internal error")
    )]
    Internal(ErrorDetails),
}
