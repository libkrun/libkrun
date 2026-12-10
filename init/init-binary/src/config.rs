#[cfg(target_os = "freebsd")]
use crate::freebsd::ISO_CONFIG_PATH;
use std::fs;
#[cfg(target_os = "freebsd")]
use std::path::Path;

use anyhow::{Context, Result};
use krun_init_common::init_schema::ConfigSchema;
#[cfg(target_os = "linux")]
use krun_init_common::init_schema::Mount;

const CONFIG_FILE_PATH: &str = "/.krun_config.json";

pub fn load() -> Result<ConfigSchema> {
    #[cfg(target_os = "freebsd")]
    let path = if Path::new(ISO_CONFIG_PATH).exists() {
        ISO_CONFIG_PATH
    } else {
        CONFIG_FILE_PATH
    };
    #[cfg(not(target_os = "freebsd"))]
    let path = CONFIG_FILE_PATH;

    let data = fs::read(path).with_context(|| format!("read {path}"))?;
    serde_json::from_slice(&data).with_context(|| format!("parse {path}"))
}

/// The first tmpfs mount whose destination is not already mounted.
#[cfg(target_os = "linux")]
pub fn tmpfs_destination(mounts: &[Mount], is_mount_point: impl Fn(&str) -> bool) -> Option<&str> {
    mounts
        .iter()
        .find(|m| m.fs_type == "tmpfs" && m.source == "tmpfs" && !is_mount_point(&m.destination))
        .map(|m| m.destination.as_str())
}

/// The workload's environment: the configured entries, with defaults for
/// variables they do not set.
pub fn workload_env(entries: &[String]) -> Vec<String> {
    with_default_env(dedup_env(entries))
}

/// Drop entries without `=` and let a later entry replace an earlier one with
/// the same key.
fn dedup_env(entries: &[String]) -> Vec<String> {
    let mut env: Vec<String> = Vec::new();
    for entry in entries {
        let Some((key, _)) = entry.split_once('=') else {
            continue;
        };
        let existing = env
            .iter_mut()
            .find(|e| e.split_once('=').is_some_and(|(k, _)| k == key));
        match existing {
            Some(slot) => slot.clone_from(entry),
            None => env.push(entry.clone()),
        }
    }
    env
}

/// Defaults for variables the config does not set.
const DEFAULT_ENV: [(&str, &str); 3] = [
    ("PATH", "/usr/local/bin:/usr/bin:/bin"),
    ("TERM", "xterm"),
    ("HOME", "/"),
];

fn with_default_env(mut env: Vec<String>) -> Vec<String> {
    for (key, value) in DEFAULT_ENV {
        if !env
            .iter()
            .any(|e| e.split_once('=').is_some_and(|(k, _)| k == key))
        {
            env.push(format!("{key}={value}"));
        }
    }
    env
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn later_env_entry_replaces_earlier_one() {
        let env = dedup_env(&["A=1", "NOEQUALS", "B=2", "A=3", "C="].map(String::from));
        assert_eq!(env, ["A=3", "B=2", "C="]);
    }

    #[test]
    fn default_env_fills_only_missing_variables() {
        let env = with_default_env(vec!["TERM=linux".into(), "HOME=".into()]);
        assert_eq!(
            env,
            ["TERM=linux", "HOME=", "PATH=/usr/local/bin:/usr/bin:/bin"]
        );
    }
}
