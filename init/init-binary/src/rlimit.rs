// SPDX-License-Identifier: Apache-2.0
//
//! Resource limits from the init configuration, resolved for the guest OS.

use std::io;

use anyhow::{Context, Result, bail};
use krun_init_common::init_schema::{Resource, Rlimit};

#[cfg(all(target_os = "linux", target_env = "gnu"))]
type NativeResource = libc::__rlimit_resource_t;
#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
type NativeResource = libc::c_int;

/// A resource limit ready for `setrlimit(2)`.
#[derive(Clone)]
pub struct ResourceLimit {
    name: Resource,
    resource: NativeResource,
    limit: libc::rlimit,
}

impl ResourceLimit {
    /// Fails when this OS has no resource of that name or a value does not
    /// fit its `rlim_t`.
    pub fn resolve(rlimit: &Rlimit) -> Result<Self> {
        let name = rlimit.resource;
        let resource = resource(name).with_context(|| format!("unsupported resource {name:?}"))?;
        Ok(Self {
            name,
            resource,
            limit: libc::rlimit {
                rlim_cur: rlim(name, rlimit.soft)?,
                rlim_max: rlim(name, rlimit.hard)?,
            },
        })
    }

    pub fn name(&self) -> Resource {
        self.name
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
fn rlim(name: Resource, value: u64) -> Result<libc::rlim_t> {
    if value == u64::MAX {
        return Ok(libc::RLIM_INFINITY);
    }
    match libc::rlim_t::try_from(value) {
        Ok(value) => Ok(value),
        Err(_) => bail!("{name:?} value {value} is out of range"),
    }
}

fn resource(name: Resource) -> Option<NativeResource> {
    let resource = match name {
        Resource::As => libc::RLIMIT_AS,
        Resource::Core => libc::RLIMIT_CORE,
        Resource::Cpu => libc::RLIMIT_CPU,
        Resource::Data => libc::RLIMIT_DATA,
        Resource::Fsize => libc::RLIMIT_FSIZE,
        Resource::Memlock => libc::RLIMIT_MEMLOCK,
        Resource::Nofile => libc::RLIMIT_NOFILE,
        Resource::Nproc => libc::RLIMIT_NPROC,
        Resource::Rss => libc::RLIMIT_RSS,
        Resource::Stack => libc::RLIMIT_STACK,
        #[cfg(target_os = "linux")]
        Resource::Locks => libc::RLIMIT_LOCKS,
        #[cfg(target_os = "linux")]
        Resource::Msgqueue => libc::RLIMIT_MSGQUEUE,
        #[cfg(target_os = "linux")]
        Resource::Nice => libc::RLIMIT_NICE,
        #[cfg(target_os = "linux")]
        Resource::Rtprio => libc::RLIMIT_RTPRIO,
        #[cfg(target_os = "linux")]
        Resource::Rttime => libc::RLIMIT_RTTIME,
        #[cfg(target_os = "linux")]
        Resource::Sigpending => libc::RLIMIT_SIGPENDING,
        #[cfg(target_os = "freebsd")]
        Resource::Kqueues => libc::RLIMIT_KQUEUES,
        #[cfg(target_os = "freebsd")]
        Resource::Npts => libc::RLIMIT_NPTS,
        #[cfg(target_os = "freebsd")]
        Resource::Sbsize => libc::RLIMIT_SBSIZE,
        #[cfg(target_os = "freebsd")]
        Resource::Swap => libc::RLIMIT_SWAP,
        #[cfg(target_os = "freebsd")]
        Resource::Umtxp => libc::RLIMIT_UMTXP,
        #[cfg(target_os = "freebsd")]
        Resource::Vmem => libc::RLIMIT_VMEM,
        #[cfg(not(target_os = "freebsd"))]
        Resource::Kqueues
        | Resource::Npts
        | Resource::Sbsize
        | Resource::Swap
        | Resource::Umtxp
        | Resource::Vmem => return None,
        #[cfg(not(target_os = "linux"))]
        Resource::Locks
        | Resource::Msgqueue
        | Resource::Nice
        | Resource::Rtprio
        | Resource::Rttime
        | Resource::Sigpending => return None,
    };
    Some(resource)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_resolves() {
        assert_eq!(resource(Resource::Nofile), Some(libc::RLIMIT_NOFILE));
    }

    #[test]
    fn unsupported_guest_resource_is_rejected() {
        let rlimit = Rlimit {
            #[cfg(not(target_os = "freebsd"))]
            resource: Resource::Kqueues,
            #[cfg(target_os = "freebsd")]
            resource: Resource::Locks,
            soft: 1,
            hard: 1,
        };
        assert!(ResourceLimit::resolve(&rlimit).is_err());
    }

    #[test]
    fn unlimited_is_infinity() {
        assert_eq!(rlim(Resource::Cpu, u64::MAX).unwrap(), libc::RLIM_INFINITY);
        assert_eq!(rlim(Resource::Cpu, 7).unwrap(), 7);
    }
}
