// SPDX-License-Identifier: Apache-2.0
//
//! The init configuration that the host writes to `/.krun_config` and
//! the guest init reads back.
//!
//! Both sides ship together, so parsing is strict: unknown fields are
//! rejected, and every field except an `Option` must be present.

use serde::{Deserialize, Serialize};

/// Process configuration.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessConfig {
    pub args: Vec<String>,
    pub env: Vec<String>,
    pub cwd: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<User>,
}

/// OCI runtime-spec "user" object.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct User {
    pub uid: u32,
    pub gid: u32,
    #[serde(default)]
    pub additional_gids: Vec<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub umask: Option<u32>,
}

/// A mount specification.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Mount {
    pub destination: Vec<u8>,
    #[serde(rename = "type")]
    pub fs_type: String,
    pub source: Vec<u8>,
}

/// Resources supported by Linux or FreeBSD guests. Availability depends on the guest OS.
#[cfg_attr(feature = "ffi", ffier::export)]
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub enum Resource {
    #[serde(rename = "RLIMIT_AS")]
    As = 0,
    #[serde(rename = "RLIMIT_CORE")]
    Core = 1,
    #[serde(rename = "RLIMIT_CPU")]
    Cpu = 2,
    #[serde(rename = "RLIMIT_DATA")]
    Data = 3,
    #[serde(rename = "RLIMIT_FSIZE")]
    Fsize = 4,
    #[serde(rename = "RLIMIT_MEMLOCK")]
    Memlock = 5,
    #[serde(rename = "RLIMIT_NOFILE")]
    Nofile = 6,
    #[serde(rename = "RLIMIT_NPROC")]
    Nproc = 7,
    #[serde(rename = "RLIMIT_RSS")]
    Rss = 8,
    #[serde(rename = "RLIMIT_STACK")]
    Stack = 9,
    #[serde(rename = "RLIMIT_LOCKS")]
    Locks = 10,
    #[serde(rename = "RLIMIT_MSGQUEUE")]
    Msgqueue = 11,
    #[serde(rename = "RLIMIT_NICE")]
    Nice = 12,
    #[serde(rename = "RLIMIT_RTPRIO")]
    Rtprio = 13,
    #[serde(rename = "RLIMIT_RTTIME")]
    Rttime = 14,
    #[serde(rename = "RLIMIT_SIGPENDING")]
    Sigpending = 15,
    #[serde(rename = "RLIMIT_KQUEUES")]
    Kqueues = 16,
    #[serde(rename = "RLIMIT_NPTS")]
    Npts = 17,
    #[serde(rename = "RLIMIT_SBSIZE")]
    Sbsize = 18,
    #[serde(rename = "RLIMIT_SWAP")]
    Swap = 19,
    #[serde(rename = "RLIMIT_UMTXP")]
    Umtxp = 20,
    #[serde(rename = "RLIMIT_VMEM")]
    Vmem = 21,
}

/// A resource limit applied to the workload with `setrlimit(2)`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rlimit {
    pub resource: Resource,
    pub soft: u64,
    pub hard: u64,
}

/// Block device to mount and pivot into as the guest root.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RootDisk {
    pub device: Vec<u8>,
    pub fstype: Option<String>,
    pub options: Option<String>,
}

/// Control server settings (exec and signal delivery for the host).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ControlServerConfig {
    pub vsock_port: u32,
}

/// Config envelope.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigSchema {
    pub process: ProcessConfig,
    pub hostname: Option<String>,
    pub mounts: Vec<Mount>,
    pub rlimits: Vec<Rlimit>,
    pub root_disk: Option<RootDisk>,
    /// Configure the guest network interface with DHCP.
    pub dhcp: bool,
    /// Keep the guest's DHCP lease renewed, retrying lost requests, instead of
    /// configuring the interface once. Intended for guests on a physical
    /// network.
    pub dhcp_renew: bool,
    pub control_server: Option<ControlServerConfig>,
    /// Replace init with the workload instead of supervising it.
    pub workload_as_pid1: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn default_config() -> Value {
        serde_json::to_value(ConfigSchema::default()).unwrap()
    }

    fn parse(value: Value) -> serde_json::Result<ConfigSchema> {
        serde_json::from_value(value)
    }

    #[test]
    fn config_round_trips() {
        let config = ConfigSchema {
            process: ProcessConfig {
                args: vec!["/bin/sh".into()],
                env: vec!["A=1".into()],
                cwd: Some("/".into()),
                user: None,
            },
            mounts: vec![Mount {
                destination: "/tmp".into(),
                fs_type: "tmpfs".into(),
                source: "tmpfs".into(),
            }],
            dhcp: true,
            control_server: Some(ControlServerConfig { vsock_port: 7 }),
            ..Default::default()
        };
        let json = serde_json::to_vec(&config).unwrap();
        let parsed: ConfigSchema = serde_json::from_slice(&json).unwrap();
        assert_eq!(
            serde_json::to_value(parsed).unwrap(),
            serde_json::to_value(config).unwrap()
        );
    }

    #[test]
    fn unknown_top_level_field_is_rejected() {
        let mut config = default_config();
        config["Cmd"] = json!(["/bin/sh"]);
        assert!(parse(config).is_err());
    }

    #[test]
    fn unknown_nested_field_is_rejected() {
        let mut config = default_config();
        config["process"]["Cmd"] = json!(["/bin/sh"]);
        assert!(parse(config).is_err());

        let mut config = default_config();
        config["mounts"] = json!([{
            "destination": b"/tmp", "type": "tmpfs", "source": b"tmpfs", "options": "ro",
        }]);
        assert!(parse(config).is_err());

        let mut config = default_config();
        config["control_server"] = json!({"vsock_port": 1, "backlog": 2});
        assert!(parse(config).is_err());
    }

    #[test]
    fn every_required_field_must_be_present() {
        let config = default_config();
        for (key, value) in config.as_object().unwrap() {
            if value.is_null() {
                continue;
            }
            let mut config = config.clone();
            config.as_object_mut().unwrap().remove(key);
            assert!(parse(config).is_err(), "missing {key} was accepted");
        }
        let mut config = default_config();
        config["process"].as_object_mut().unwrap().remove("args");
        assert!(parse(config).is_err());
    }
}
