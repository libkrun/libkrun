#[cfg(target_os = "freebsd")]
use crate::freebsd::ISO_CONFIG_PATH;
use std::env;
use std::fs;
use std::io;
#[cfg(target_os = "freebsd")]
use std::path::Path;

use anyhow::{Context, Result};
use krun_init_common::init_schema::ConfigSchema;
#[cfg(target_os = "linux")]
use krun_init_common::init_schema::Mount;

const CONFIG_FILE_PATH: &str = "/.krun_config.json";

/// Read the init configuration. Without a config file the workload comes from
/// `KRUN_INIT` or the kernel command line.
pub fn load() -> Result<ConfigSchema> {
    let path = env::var("KRUN_CONFIG").unwrap_or_else(|_| {
        #[cfg(target_os = "freebsd")]
        if Path::new(ISO_CONFIG_PATH).exists() {
            return ISO_CONFIG_PATH.to_string();
        }
        CONFIG_FILE_PATH.to_string()
    });

    let data = match fs::read(&path) {
        Ok(data) => data,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(ConfigSchema::default()),
        Err(e) => return Err(e).with_context(|| format!("read {path}")),
    };
    serde_json::from_slice(&data).with_context(|| format!("parse {path}"))
}

/// Apply the configured environment onto init's own.
pub fn apply_env(entries: &[String]) {
    for entry in entries {
        let Some((key, val)) = entry.split_once('=') else {
            continue;
        };
        let overwrite = matches!(key, "HOME" | "TERM");
        if env::var(key).is_err() || overwrite {
            // SAFETY: single-threaded at this point.
            unsafe { env::set_var(key, val) };
        }
    }
}

/// The first tmpfs mount whose destination is not already mounted.
#[cfg(target_os = "linux")]
pub fn tmpfs_destination(mounts: &[Mount], is_mount_point: impl Fn(&str) -> bool) -> Option<&str> {
    mounts
        .iter()
        .find(|m| m.fs_type == "tmpfs" && m.source == "tmpfs" && !is_mount_point(&m.destination))
        .map(|m| m.destination.as_str())
}
