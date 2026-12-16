// SPDX-License-Identifier: Apache-2.0
//
//! OCI runtime-spec config.json parsing types.
//!
//! These are used by [`Builder::from_oci_json`](super::Builder::from_oci_json)
//! to accept external OCI configs. Unknown fields are silently ignored.
//! krun-specific extensions will go here rather than polluting
//! [`ConfigSchema`](krun_init_common::init_schema::ConfigSchema).

use serde::Deserialize;

use krun_init_common::init_schema::{ConfigSchema, Mount, ProcessConfig, Resource, Rlimit, User};

/// OCI runtime-spec "process" object.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct OciProcess {
    pub args: Vec<String>,
    pub env: Vec<String>,
    pub cwd: Option<String>,
    pub user: Option<User>,
    pub rlimits: Vec<OciRlimit>,
}

/// OCI runtime-spec "rlimit" object.
#[derive(Clone, Debug, Deserialize)]
pub(crate) struct OciRlimit {
    #[serde(rename = "type")]
    pub resource: Resource,
    pub soft: u64,
    pub hard: u64,
}

/// OCI runtime-spec "mount" object.
#[derive(Clone, Debug, Deserialize)]
pub(crate) struct OciMount {
    pub destination: String,
    #[serde(rename = "type", default)]
    pub fs_type: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
}

/// Subset of OCI runtime-spec config.json that we parse.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct OciSchema {
    pub process: OciProcess,
    pub hostname: Option<String>,
    pub mounts: Vec<OciMount>,
}

impl From<OciSchema> for ConfigSchema {
    fn from(oci: OciSchema) -> Self {
        Self {
            process: ProcessConfig {
                args: oci.process.args,
                env: oci.process.env,
                cwd: oci.process.cwd.map(String::into_bytes),
                user: oci.process.user,
            },
            hostname: oci.hostname,
            mounts: oci
                .mounts
                .into_iter()
                .filter_map(|m| {
                    Some(Mount {
                        destination: m.destination.into_bytes(),
                        fs_type: m.fs_type?,
                        source: m.source.unwrap_or_default().into_bytes(),
                    })
                })
                .collect(),
            rlimits: oci
                .process
                .rlimits
                .into_iter()
                .map(|r| Rlimit {
                    resource: r.resource,
                    soft: r.soft,
                    hard: r.hard,
                })
                .collect(),
            ..Default::default()
        }
    }
}
