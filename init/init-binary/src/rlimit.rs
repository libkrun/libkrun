// SPDX-License-Identifier: Apache-2.0
//
//! Resource limits from the init configuration, resolved for the guest OS.

use std::io;

use anyhow::{Context, Result, bail};
use krun_init_common::init_schema::Rlimit;

#[cfg(all(target_os = "linux", target_env = "gnu"))]
type Resource = libc::__rlimit_resource_t;
#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
type Resource = libc::c_int;

/// A resource limit ready for `setrlimit(2)`.
#[derive(Clone)]
pub struct ResourceLimit {
    name: String,
    resource: Resource,
    limit: libc::rlimit,
}

impl ResourceLimit {
    /// Fails when this OS has no resource of that name or a value does not
    /// fit its `rlim_t`.
    pub fn resolve(rlimit: &Rlimit) -> Result<Self> {
        let name = &rlimit.resource;
        let resource = resource(name).with_context(|| format!("unsupported {name}"))?;
        Ok(Self {
            name: name.clone(),
            resource,
            limit: libc::rlimit {
                rlim_cur: rlim(name, rlimit.soft)?,
                rlim_max: rlim(name, rlimit.hard)?,
            },
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Apply the limit to the calling process. Async-signal-safe.
    pub fn apply(&self) -> io::Result<()> {
        if unsafe { libc::setrlimit(self.resource, &self.limit) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// OCI spells "unlimited" as `u64::MAX`, which is `RLIM_INFINITY` only where
/// `rlim_t` is unsigned.
fn rlim(name: &str, value: u64) -> Result<libc::rlim_t> {
    if value == u64::MAX {
        return Ok(libc::RLIM_INFINITY);
    }
    match libc::rlim_t::try_from(value) {
        Ok(value) => Ok(value),
        Err(_) => bail!("{name} value {value} is out of range"),
    }
}

fn resource(name: &str) -> Option<Resource> {
    let resource = match name {
        "RLIMIT_AS" => libc::RLIMIT_AS,
        "RLIMIT_CORE" => libc::RLIMIT_CORE,
        "RLIMIT_CPU" => libc::RLIMIT_CPU,
        "RLIMIT_DATA" => libc::RLIMIT_DATA,
        "RLIMIT_FSIZE" => libc::RLIMIT_FSIZE,
        "RLIMIT_MEMLOCK" => libc::RLIMIT_MEMLOCK,
        "RLIMIT_NOFILE" => libc::RLIMIT_NOFILE,
        "RLIMIT_NPROC" => libc::RLIMIT_NPROC,
        "RLIMIT_RSS" => libc::RLIMIT_RSS,
        "RLIMIT_STACK" => libc::RLIMIT_STACK,
        #[cfg(target_os = "linux")]
        "RLIMIT_LOCKS" => libc::RLIMIT_LOCKS,
        #[cfg(target_os = "linux")]
        "RLIMIT_MSGQUEUE" => libc::RLIMIT_MSGQUEUE,
        #[cfg(target_os = "linux")]
        "RLIMIT_NICE" => libc::RLIMIT_NICE,
        #[cfg(target_os = "linux")]
        "RLIMIT_RTPRIO" => libc::RLIMIT_RTPRIO,
        #[cfg(target_os = "linux")]
        "RLIMIT_RTTIME" => libc::RLIMIT_RTTIME,
        #[cfg(target_os = "linux")]
        "RLIMIT_SIGPENDING" => libc::RLIMIT_SIGPENDING,
        #[cfg(target_os = "freebsd")]
        "RLIMIT_KQUEUES" => libc::RLIMIT_KQUEUES,
        #[cfg(target_os = "freebsd")]
        "RLIMIT_NPTS" => libc::RLIMIT_NPTS,
        #[cfg(target_os = "freebsd")]
        "RLIMIT_SBSIZE" => libc::RLIMIT_SBSIZE,
        #[cfg(target_os = "freebsd")]
        "RLIMIT_SWAP" => libc::RLIMIT_SWAP,
        #[cfg(target_os = "freebsd")]
        "RLIMIT_UMTXP" => libc::RLIMIT_UMTXP,
        #[cfg(target_os = "freebsd")]
        "RLIMIT_VMEM" => libc::RLIMIT_VMEM,
        _ => return None,
    };
    Some(resource)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_names_resolve() {
        assert_eq!(resource("RLIMIT_NOFILE"), Some(libc::RLIMIT_NOFILE));
        assert_eq!(resource("NOFILE"), None);
    }

    #[test]
    fn unknown_resource_is_rejected() {
        let rlimit = Rlimit {
            resource: "NOFILE".into(),
            soft: 1,
            hard: 1,
        };
        assert!(ResourceLimit::resolve(&rlimit).is_err());
    }

    #[test]
    fn unlimited_is_infinity() {
        assert_eq!(rlim("RLIMIT_CPU", u64::MAX).unwrap(), libc::RLIM_INFINITY);
        assert_eq!(rlim("RLIMIT_CPU", 7).unwrap(), 7);
    }
}
