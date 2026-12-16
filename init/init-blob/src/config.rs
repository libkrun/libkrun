// SPDX-License-Identifier: Apache-2.0
//
//! Init configuration builder and applicator.
//!
//! A [`Builder`] can be constructed from scratch or from an OCI runtime-spec
//! config.json via [`Builder::from_oci_json`]. The internal serialization
//! format is an implementation detail — callers should not rely on it.

use std::borrow::Cow;
use std::fmt;
#[cfg(unix)]
use std::path::{Path, PathBuf};

use crate::oci_schema::OciSchema;
#[cfg(unix)]
use krun_init_common::control::DEFAULT_VSOCK_PORT;
#[cfg(unix)]
use krun_init_common::init_schema::ControlServerConfig;
use krun_init_common::init_schema::{ConfigSchema, Mount, Resource, Rlimit, RootDisk};

#[cfg(feature = "krun")]
pub type ConfigurationError = krun::ConfigurationError;

#[cfg(feature = "ffi")]
pub type ConfigurationError = libkrun_via_cdylib::ConfigurationError;

/// Opaque diagnostic message attached to an error variant.
#[derive(Clone, Debug)]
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

/// Diagnostic details for a missing dynamically loaded libkrun symbol.
#[derive(Debug)]
pub struct SymbolNotFoundDetails {
    message: Box<str>,
}

impl fmt::Display for SymbolNotFoundDetails {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<String> for SymbolNotFoundDetails {
    fn from(message: String) -> Self {
        Self {
            message: message.into_boxed_str(),
        }
    }
}

impl From<&str> for SymbolNotFoundDetails {
    fn from(message: &str) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Error type for init configuration operations.
#[derive(Clone, Debug, thiserror::Error)]
#[cfg_attr(feature = "ffi", derive(ffier::FfiError))]
#[non_exhaustive]
pub enum ConfigError {
    /// The JSON string could not be parsed.
    #[error("invalid config JSON: {0}")]
    #[cfg_attr(feature = "ffi", ffier(code = 1, opaque))]
    InvalidJson(ErrorDetails),
    /// An unexpected failure. Generated clients also map codes they do not
    /// know here.
    #[error("{0}")]
    #[cfg_attr(
        feature = "ffi",
        ffier(code = 2, opaque, unknown, message = "internal error")
    )]
    Internal(ErrorDetails),
}

/// Error returned by [`Config::apply`].
#[cfg(any(feature = "krun", feature = "ffi"))]
#[derive(Debug, thiserror::Error)]
#[cfg_attr(feature = "ffi", derive(ffier::FfiError))]
#[non_exhaustive]
pub enum ApplyError {
    /// A required libkrun symbol could not be loaded.
    #[error("{0}")]
    #[cfg_attr(feature = "ffi", ffier(code = 1, opaque))]
    SymbolNotFound(SymbolNotFoundDetails),
    /// An error occurred while adding an overlay file.
    #[error("overlay error: {0}")]
    #[cfg_attr(feature = "ffi", ffier(code = 2, opaque))]
    OverlayError(ConfigurationError),
    /// A control socket was configured but `apply` was used instead of `apply_with_vsock`.
    #[cfg(unix)]
    #[error("the control socket needs a vsock device, use apply_with_vsock")]
    #[cfg_attr(feature = "ffi", ffier(code = 3))]
    ControlSocketWithoutVsock,
    /// An unexpected failure. Generated clients also map codes they do not
    /// know here.
    #[error("{0}")]
    #[cfg_attr(
        feature = "ffi",
        ffier(code = 4, opaque, unknown, message = "internal error")
    )]
    Internal(ErrorDetails),
}

/// Guest-side path of the init binary (e.g. for `init=` kernel arg).
pub const INIT_PATH: &[u8] = b"/init.krun";

/// Kernel cmdline argument to boot with the embedded init.
pub const KERNEL_INIT_ARG: &str = "init=/init.krun";

/// A file that the init process expects to find on the guest root filesystem.
pub(crate) struct GuestFile {
    pub path: &'static [u8],
    pub data: Cow<'static, [u8]>,
    pub mode: u32,
    pub one_shot: bool,
}

/// Host endpoint of the guest control server.
#[cfg(unix)]
pub(crate) struct ControlEndpoint {
    pub socket_path: PathBuf,
    pub vsock_port: u32,
}

/// Built init configuration. Immutable after construction.
///
/// Holds the init binary and the serialized configuration as guest files.
/// The caller **must keep this value alive for the entire lifetime of the VM**.
pub struct Config {
    init: GuestFile,
    config: GuestFile,
    #[cfg(unix)]
    control: Option<ControlEndpoint>,
}

#[cfg(feature = "ffi")]
#[cfg_attr(feature = "ffi", ffier::export)]
impl Config {
    /// Start building a new init configuration.
    pub fn builder() -> Builder {
        Builder::default()
    }

    /// The serialized configuration, for a guest that does not receive it
    /// through `apply`, such as a FreeBSD guest reading it from a config disk.
    /// Its format is private to libkrun and the bundled init.
    ///
    /// The bytes are not NUL-terminated and stay valid until the `Config` is
    /// dropped.
    pub fn config_bytes(&self) -> &[u8] {
        &self.config.data
    }

    /// Apply this init configuration to a VM's filesystem overlay and payload.
    ///
    /// Adds the init binary and associated configuration file(s) as overlay
    /// files, enables the exit-code ioctl on the overlay, and appends the init
    /// kernel command line argument to the payload. On Unix, a configured
    /// control socket needs a vsock device; use `apply_with_vsock` in that case.
    ///
    /// The caller must keep this `Config` (or `KrunInitConfig`) alive for the
    /// entire lifetime of the VM; `apply` borrows data pointers that remain
    /// referenced until the VM exits.
    pub fn apply<'a>(
        &'a self,
        #[ffier(foreign = ::libkrun_via_cdylib, c_name = "KrunFsOverlay")]
        overlay: &mut libkrun_via_cdylib::FsOverlay<'a>,
        #[ffier(foreign = ::libkrun_via_cdylib, c_name = "KrunPayload")]
        payload: &mut libkrun_via_cdylib::Payload,
    ) -> Result<(), ApplyError> {
        #[cfg(unix)]
        if self.control.is_some() {
            return Err(ApplyError::ControlSocketWithoutVsock);
        }
        self.apply_files(overlay, payload)
    }

    /// Like [`apply`](Self::apply), and also map the control server's vsock
    /// port to the configured control socket on `vsock`.
    #[cfg(unix)]
    pub fn apply_with_vsock<'a>(
        &'a self,
        #[ffier(foreign = ::libkrun_via_cdylib, c_name = "KrunFsOverlay")]
        overlay: &mut libkrun_via_cdylib::FsOverlay<'a>,
        #[ffier(foreign = ::libkrun_via_cdylib, c_name = "KrunPayload")]
        payload: &mut libkrun_via_cdylib::Payload,
        #[ffier(foreign = ::libkrun_via_cdylib, c_name = "KrunVsockDevice")]
        vsock: &mut libkrun_via_cdylib::VsockDevice,
    ) -> Result<(), ApplyError> {
        if self.control.is_some() {
            libkrun_via_cdylib::ffier::require(&[
                libkrun_via_cdylib::ffier::Symbol::KrunVsockDeviceAddUnixPort,
            ])
            .map_err(|e| ApplyError::SymbolNotFound(e.to_string().into()))?;
        }
        self.apply_files(overlay, payload)?;
        if let Some(control) = &self.control {
            vsock.add_unix_port(control.vsock_port, &control.socket_path, true);
        }
        Ok(())
    }
}

#[cfg(feature = "ffi")]
impl Config {
    fn apply_files<'a>(
        &'a self,
        overlay: &mut libkrun_via_cdylib::FsOverlay<'a>,
        payload: &mut libkrun_via_cdylib::Payload,
    ) -> Result<(), ApplyError> {
        libkrun_via_cdylib::ffier::require(&[
            libkrun_via_cdylib::ffier::Symbol::KrunFsOverlayAddFile,
            libkrun_via_cdylib::ffier::Symbol::KrunFsOverlaySetExitCodeIoctl,
            libkrun_via_cdylib::ffier::Symbol::KrunPayloadAppendCmdline,
        ])
        .map_err(|e| ApplyError::SymbolNotFound(e.to_string().into()))?;

        for file in [&self.init, &self.config] {
            overlay
                .add_file(file.path, &file.data, file.mode, file.one_shot)
                .map_err(ApplyError::OverlayError)?;
        }
        overlay.set_exit_code_ioctl(true);
        payload.append_cmdline(KERNEL_INIT_ARG);
        Ok(())
    }
}

#[cfg(all(not(feature = "ffi"), feature = "krun"))]
impl Config {
    /// Start building a new init configuration.
    pub fn builder() -> Builder {
        Builder::default()
    }

    /// The serialized configuration, for a guest that does not receive it
    /// through `apply`, such as a FreeBSD guest reading it from a config disk.
    /// Its format is private to libkrun and the bundled init.
    ///
    /// The bytes are not NUL-terminated and stay valid until the `Config` is
    /// dropped.
    pub fn config_bytes(&self) -> &[u8] {
        &self.config.data
    }

    /// Apply this init configuration using statically-linked libkrun types.
    ///
    /// The caller must keep this `Config` alive for the entire lifetime of the VM.
    pub fn apply<'a>(
        &'a self,
        overlay: &mut krun::FsOverlay<'a>,
        payload: &mut krun::Payload,
    ) -> Result<(), ApplyError> {
        #[cfg(unix)]
        if self.control.is_some() {
            return Err(ApplyError::ControlSocketWithoutVsock);
        }
        self.apply_files(overlay, payload)
    }

    /// Like [`apply`](Self::apply), and also map the control server's vsock
    /// port to the configured control socket on `vsock`.
    #[cfg(unix)]
    pub fn apply_with_vsock<'a>(
        &'a self,
        overlay: &mut krun::FsOverlay<'a>,
        payload: &mut krun::Payload,
        vsock: &mut krun::VsockDevice,
    ) -> Result<(), ApplyError> {
        self.apply_files(overlay, payload)?;
        if let Some(control) = &self.control {
            vsock.add_unix_port(control.vsock_port, &control.socket_path, true);
        }
        Ok(())
    }

    fn apply_files<'a>(
        &'a self,
        overlay: &mut krun::FsOverlay<'a>,
        payload: &mut krun::Payload,
    ) -> Result<(), ApplyError> {
        for file in [&self.init, &self.config] {
            overlay
                .add_file(file.path, &file.data, file.mode, file.one_shot)
                .map_err(ApplyError::OverlayError)?;
        }
        overlay.set_exit_code_ioctl(true);
        payload.append_cmdline(KERNEL_INIT_ARG);
        Ok(())
    }
}

/// Builder for [`Config`].
#[derive(Clone, Debug)]
#[cfg_attr(not(unix), derive(Default))]
pub struct Builder {
    inner: ConfigSchema,
    #[cfg(unix)]
    control_socket: Option<PathBuf>,
    #[cfg(unix)]
    control_vsock_port: u32,
}

#[cfg(unix)]
impl Default for Builder {
    fn default() -> Self {
        Self {
            inner: ConfigSchema::default(),
            control_socket: None,
            control_vsock_port: DEFAULT_VSOCK_PORT,
        }
    }
}

#[cfg_attr(feature = "ffi", ffier::export)]
impl Builder {
    /// Parse an OCI runtime-spec config.json string into a builder.
    ///
    /// Unknown fields are silently ignored. The caller can further
    /// modify the builder (e.g. add rlimits, mounts) before calling
    /// [`build()`](Self::build).
    #[cfg_attr(not(unix), allow(clippy::needless_update))]
    pub fn from_oci_json(json: &str) -> Result<Self, ConfigError> {
        let oci: OciSchema = serde_json::from_str(json)
            .map_err(|e| ConfigError::InvalidJson(e.to_string().into()))?;
        Ok(Self {
            inner: oci.into(),
            ..Self::default()
        })
    }

    /// Append a single argument to argv.
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn arg(&mut self, arg: &str) -> &mut Self {
        self.inner.process.args.push(arg.to_string());
        self
    }

    /// Append multiple arguments to argv.
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn args(&mut self, argv: &[&str]) -> &mut Self {
        self.inner
            .process
            .args
            .extend(argv.iter().map(|s| s.to_string()));
        self
    }

    /// Append a single environment variable (`"KEY=value"`).
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn env_var(&mut self, var: &str) -> &mut Self {
        self.inner.process.env.push(var.to_string());
        self
    }

    /// Append multiple environment variables.
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn env_vars(&mut self, vars: &[&str]) -> &mut Self {
        self.inner
            .process
            .env
            .extend(vars.iter().map(|s| s.to_string()));
        self
    }

    /// Set the guest working directory.
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn workdir(&mut self, dir: &[u8]) -> &mut Self {
        self.inner.process.cwd = Some(dir.to_vec());
        self
    }

    /// Set the guest hostname. Defaults to `localhost`.
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn hostname(&mut self, hostname: &str) -> &mut Self {
        self.inner.hostname = Some(hostname.to_string());
        self
    }

    /// Add a mount specification.
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn mount(&mut self, destination: &[u8], fs_type: &str, source: &[u8]) -> &mut Self {
        self.inner.mounts.push(Mount {
            destination: destination.to_vec(),
            fs_type: fs_type.to_string(),
            source: source.to_vec(),
        });
        self
    }

    /// Append a resource limit. Use `u64::MAX` for an unlimited value.
    /// The guest init fails to start when its OS has no such resource.
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn rlimit(&mut self, resource: Resource, soft: u64, hard: u64) -> &mut Self {
        self.inner.rlimits.push(Rlimit {
            resource,
            soft,
            hard,
        });
        self
    }

    /// Enable DHCP client in the guest.
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn dhcp(&mut self, enable: bool) -> &mut Self {
        self.inner.dhcp = enable;
        self
    }

    /// Keep the guest's DHCP lease renewed, retrying lost requests, instead of
    /// configuring the interface once. Intended for guests on a physical
    /// network; requires the DHCP client to be enabled.
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn dhcp_renew(&mut self, enable: bool) -> &mut Self {
        self.inner.dhcp_renew = enable;
        self
    }

    /// Exec the workload as PID 1, replacing the guest init, instead of
    /// running it as a supervised child.
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn workload_as_pid1(&mut self, enable: bool) -> &mut Self {
        self.inner.workload_as_pid1 = enable;
        self
    }

    /// Run a control server in the guest and expose it to the host as the
    /// Unix socket `path`.
    ///
    /// The server lets the host start additional processes in the running
    /// VM ([`Controller::exec_pipes`](crate::Controller::exec_pipes),
    /// [`exec_tty`](crate::Controller::exec_tty)) and deliver signals to
    /// the workload ([`signal_entrypoint`](crate::Controller::signal_entrypoint)).
    /// [`Config::apply_with_vsock`] maps the server's vsock port to `path` on
    /// the vsock device it is given. A detached guest helper runs the server
    /// when the workload runs as PID 1.
    #[cfg(unix)]
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn control_socket(&mut self, path: &Path) -> &mut Self {
        self.control_socket = Some(path.to_path_buf());
        self
    }

    /// Override the guest vsock port of the control server.
    #[cfg(unix)]
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn control_vsock_port(&mut self, port: u32) -> &mut Self {
        self.control_vsock_port = port;
        self
    }

    /// Set the root disk to remount on boot.
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn root_disk_remount(
        &mut self,
        device: &[u8],
        fstype: Option<&str>,
        options: Option<&str>,
    ) -> &mut Self {
        self.inner.root_disk = Some(RootDisk {
            device: device.to_vec(),
            fstype: fstype.map(str::to_string),
            options: options.map(str::to_string),
        });
        self
    }

    /// Consume the builder, serialize the config, and return the
    /// finished [`Config`].
    #[cfg_attr(not(unix), allow(unused_mut))]
    pub fn build(mut self) -> Config {
        #[cfg(unix)]
        let control = self.control_socket.map(|socket_path| ControlEndpoint {
            socket_path,
            vsock_port: self.control_vsock_port,
        });
        #[cfg(unix)]
        if control.is_some() {
            self.inner.control_server = Some(ControlServerConfig {
                vsock_port: self.control_vsock_port,
            });
        }

        let config =
            serde_json::to_vec(&self.inner).expect("ConfigSchema serialization cannot fail");
        Config {
            #[cfg(unix)]
            control,
            init: GuestFile {
                path: INIT_PATH,
                data: Cow::Borrowed(super::INIT_BINARY),
                mode: 0o755,
                one_shot: true,
            },
            config: GuestFile {
                path: b"/.krun_config",
                data: Cow::Owned(config),
                mode: 0o644,
                one_shot: true,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_config_json(cfg: &Config) -> serde_json::Value {
        serde_json::from_slice(cfg.config_bytes()).unwrap()
    }

    #[test]
    fn builder_produces_valid_config() {
        let mut builder = Config::builder();
        builder
            .args(&["/usr/bin/bash", "--login"])
            .env_vars(&["HOME=/root", "TERM=xterm-256color"])
            .workdir(b"/home/user")
            .mount(b"/tmp", "tmpfs", b"tmpfs")
            .rlimit(Resource::Nofile, 0, 0);
        let cfg = builder.build();

        let json = parse_config_json(&cfg);
        assert_eq!(
            json["process"]["args"],
            serde_json::json!(["/usr/bin/bash", "--login"])
        );
        assert_eq!(json["process"]["cwd"], serde_json::json!(b"/home/user"));
        assert_eq!(json["mounts"][0]["type"], "tmpfs");
        assert_eq!(
            json["process"]["env"],
            serde_json::json!(["HOME=/root", "TERM=xterm-256color"])
        );
        assert_eq!(
            json["rlimits"],
            serde_json::json!([{"resource": "RLIMIT_NOFILE", "soft": 0, "hard": 0}])
        );
    }

    #[test]
    #[cfg(unix)]
    fn control_server_is_configured_only_with_a_socket() {
        let mut builder = Config::builder();
        builder.args(&["/bin/sh"]);
        let cfg = builder.build();
        assert!(parse_config_json(&cfg)["control_server"].is_null());
        assert!(cfg.control.is_none());

        let mut builder = Config::builder();
        builder
            .args(&["/bin/sh"])
            .control_socket(Path::new("/run/krun-init.sock"));
        let cfg = builder.build();
        assert_eq!(
            parse_config_json(&cfg)["control_server"],
            serde_json::json!({"vsock_port": DEFAULT_VSOCK_PORT})
        );
        let control = cfg.control.as_ref().unwrap();
        assert_eq!(control.socket_path, Path::new("/run/krun-init.sock"));

        let mut builder = Config::builder();
        builder
            .control_socket(Path::new("/run/krun-init.sock"))
            .control_vsock_port(1024);
        let cfg = builder.build();
        assert_eq!(
            parse_config_json(&cfg)["control_server"]["vsock_port"],
            1024
        );
        assert_eq!(cfg.control.as_ref().unwrap().vsock_port, 1024);
    }

    #[test]
    fn from_oci_json() {
        let json = r#"{"process":{"args":["/bin/sh"],"cwd":"/","user":{"uid":1000,"gid":1000,"umask":22,"additionalGids":[5]}},"hostname":"box"}"#;
        let cfg = Builder::from_oci_json(json).unwrap().build();
        let parsed = parse_config_json(&cfg);
        assert_eq!(parsed["process"]["args"], serde_json::json!(["/bin/sh"]));
        assert_eq!(parsed["process"]["user"]["uid"], 1000);
        assert_eq!(parsed["process"]["user"]["gid"], 1000);
        assert_eq!(parsed["process"]["user"]["umask"], 22);
        assert_eq!(
            parsed["process"]["user"]["additionalGids"],
            serde_json::json!([5])
        );
        assert_eq!(parsed["hostname"], "box");
        assert_eq!(parsed["process"]["cwd"], serde_json::json!(b"/"));
    }

    #[test]
    fn unknown_oci_resource_is_rejected() {
        let json = r#"{"process":{"rlimits":[{"type":"RLIMIT_INVALID","soft":1,"hard":2}]}}"#;
        assert!(matches!(
            Builder::from_oci_json(json),
            Err(ConfigError::InvalidJson(_))
        ));
    }

    #[test]
    fn oci_rlimits_are_converted() {
        let json = r#"{"process":{"rlimits":[{"type":"RLIMIT_NOFILE","soft":1024,"hard":4096}]}}"#;
        let cfg = Builder::from_oci_json(json).unwrap().build();
        assert_eq!(
            parse_config_json(&cfg)["rlimits"],
            serde_json::json!([{"resource": "RLIMIT_NOFILE", "soft": 1024, "hard": 4096}])
        );
    }

    #[test]
    fn files_contain_init_and_config() {
        let mut builder = Config::builder();
        builder.args(&["/bin/sh"]);
        let cfg = builder.build();
        assert_eq!(cfg.init.path, INIT_PATH);
        assert!(!cfg.init.data.is_empty());
        assert_eq!(cfg.config.path, b"/.krun_config");
    }

    #[test]
    fn guest_paths_round_trip_without_utf8() {
        let mut builder = Config::builder();
        builder
            .workdir(b"/work-\xff")
            .mount(b"/mnt-\xfe", "bind", b"/src-\xfd")
            .root_disk_remount(b"/dev/\xfc", None, None);
        let config: ConfigSchema = serde_json::from_slice(builder.build().config_bytes()).unwrap();
        assert_eq!(config.process.cwd.unwrap(), b"/work-\xff");
        assert_eq!(config.mounts[0].destination, b"/mnt-\xfe");
        assert_eq!(config.mounts[0].source, b"/src-\xfd");
        assert_eq!(config.root_disk.unwrap().device, b"/dev/\xfc");
    }

    #[test]
    fn root_disk_is_serialized() {
        let mut builder = Config::builder();
        builder
            .env_var("FOO=bar")
            .root_disk_remount(b"/dev/vda", Some("ext4"), None);
        let cfg = builder.build();
        let json = parse_config_json(&cfg);
        assert_eq!(
            json["root_disk"],
            serde_json::json!({"device": b"/dev/vda", "fstype": "ext4", "options": null})
        );
        assert_eq!(json["process"]["env"], serde_json::json!(["FOO=bar"]));
    }

    #[test]
    fn workload_as_pid1_is_serialized() {
        let mut builder = Config::builder();
        builder.workload_as_pid1(true);
        let json = parse_config_json(&builder.build());
        assert_eq!(json["workload_as_pid1"], serde_json::json!(true));
        let mut builder = Config::builder();
        builder.workload_as_pid1(false);
        let json = parse_config_json(&builder.build());
        assert_eq!(json["workload_as_pid1"], serde_json::json!(false));
    }

    #[test]
    fn dhcp_flags_are_serialized() {
        let mut builder = Config::builder();
        builder.dhcp(true).dhcp_renew(true);
        let json = parse_config_json(&builder.build());
        assert_eq!(json["dhcp"], serde_json::json!(true));
        assert_eq!(json["dhcp_renew"], serde_json::json!(true));

        let mut builder = Config::builder();
        builder.dhcp(false);
        let json = parse_config_json(&builder.build());
        assert_eq!(json["dhcp"], serde_json::json!(false));
        assert_eq!(json["dhcp_renew"], serde_json::json!(false));
    }
}
