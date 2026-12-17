//! # Errors
//!
//! Each kind of operation has its own `#[non_exhaustive]` error enum ending
//! with an `Internal` variant for unexpected or unclassified failures.
//! `Display` prints diagnostics, as does `krun_error_message` in C; branch on
//! the variant (or error code in C), never on the message text.
//!
//! Generated `*-via-cdylib` clients map codes they do not recognize to
//! `Internal` while preserving the diagnostic message and numeric code, and
//! specific failures currently returned as `Internal` may be promoted to
//! dedicated variants in future releases.

#![recursion_limit = "256"]

#[macro_use]
extern crate log;

mod api;
pub use api::*;

pub(crate) mod vmm;

#[cfg(feature = "ffi")]
ffier::generate_bridge!(
    local = __ffier_krun_metadata,
    schema_output = "../../target/ffier-krun.json"
);

#[cfg(feature = "aws-nitro")]
use std::os::fd::OwnedFd;
#[cfg(feature = "aws-nitro")]
use std::path::{Path, PathBuf};
#[cfg(feature = "aws-nitro")]
#[derive(Default)]
pub struct NitroConfig {
    workdir: Option<Vec<u8>>,
    exec_path: Option<Vec<u8>>,
    env: Option<String>,
    args: Option<String>,
    rlimits: Option<String>,
    console_output: Option<PathBuf>,
    rootfs: Option<PathBuf>,
    net_unixfd: Option<OwnedFd>,
    debug: bool,
}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "feature = \"aws-nitro\""))]
#[cfg_attr(not(feature = "ffi"), cfg(feature = "aws-nitro"))]
impl NitroConfig {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn rootfs(&mut self, path: &Path) -> &mut Self {
        self.rootfs = Some(path.to_path_buf());
        self
    }

    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn exec_path(&mut self, path: &[u8]) -> &mut Self {
        self.exec_path = Some(path.to_vec());
        self
    }

    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn args(&mut self, args: &str) -> &mut Self {
        self.args = Some(args.to_string());
        self
    }

    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn env(&mut self, env: &str) -> &mut Self {
        self.env = Some(env.to_string());
        self
    }

    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn workdir(&mut self, path: &[u8]) -> &mut Self {
        self.workdir = Some(path.to_vec());
        self
    }

    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn rlimits(&mut self, rlimits: &str) -> &mut Self {
        self.rlimits = Some(rlimits.to_string());
        self
    }

    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn console_output(&mut self, path: &Path) -> &mut Self {
        self.console_output = Some(PathBuf::from(path));
        self
    }

    /// Set or clear the network proxy socket descriptor.
    ///
    /// Takes ownership of `fd`; replacing or clearing it closes the previous
    /// descriptor. Pass `None` (`-1` in C) to clear it.
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    #[cfg(unix)]
    pub fn net_fd(&mut self, fd: Option<OwnedFd>) -> &mut Self {
        self.net_unixfd = fd;
        self
    }

    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn debug(&mut self, enable: bool) -> &mut Self {
        self.debug = enable;
        self
    }
}

#[cfg(feature = "aws-nitro")]
impl NitroConfig {
    pub(crate) fn into_enclave(
        self,
        vcpus: u8,
        mem_size_mib: usize,
    ) -> Result<aws_nitro::enclave::NitroEnclave, ConfigurationError> {
        let rootfs = self
            .rootfs
            .ok_or_else(|| ConfigurationError::invalid_arg("rootfs", "not specified"))?
            .into_os_string()
            .into_string()
            .map_err(|_| ConfigurationError::invalid_arg("rootfs", "Nitro requires UTF-8"))?;
        let exec_path = self
            .exec_path
            .ok_or_else(|| ConfigurationError::invalid_arg("exec_path", "not specified"))?;
        let exec_path = String::from_utf8(exec_path)
            .map_err(|_| ConfigurationError::invalid_arg("exec_path", "Nitro requires UTF-8"))?;
        let exec_env = self
            .env
            .ok_or_else(|| ConfigurationError::invalid_arg("env", "not specified"))?;
        let exec_args = self
            .args
            .ok_or_else(|| ConfigurationError::invalid_arg("args", "not specified"))?;
        let output_path = self
            .console_output
            .ok_or_else(|| ConfigurationError::invalid_arg("console_output", "not specified"))?;
        Ok(aws_nitro::enclave::NitroEnclave {
            mem_size_mib,
            vcpus,
            rootfs,
            exec_path,
            exec_args,
            exec_env,
            net_unixfd: self.net_unixfd,
            output_path,
            debug: self.debug,
        })
    }
}

#[cfg(all(test, feature = "aws-nitro"))]
mod nitro_tests {
    use super::*;

    #[test]
    fn nitro_config_preserves_path_bytes() {
        let mut config = NitroConfig::new();
        config
            .rootfs(Path::new("root"))
            .console_output(Path::new("out"))
            .exec_path(b"/bin/\xff")
            .workdir(b"/work/\xfe")
            .args("custom-argv0")
            .env("PATH=/bin");
        assert_eq!(config.exec_path.as_deref().unwrap(), b"/bin/\xff");
        assert_eq!(config.workdir.as_deref().unwrap(), b"/work/\xfe");
        assert!(matches!(
            config.into_enclave(2, 256),
            Err(ConfigurationError::InvalidArg(_))
        ));
    }
}
