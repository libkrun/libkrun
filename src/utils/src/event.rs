// Copyright 2026, Red Hat Inc. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Readiness notifications for device backends.
//!
//! A backend can let the device drain a notification before re-reading the
//! backend state.

#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::os::fd::{AsFd, BorrowedFd};

#[cfg(unix)]
use nix::errno::Errno;
#[cfg(unix)]
use nix::unistd::read;

#[cfg(unix)]
const MAX_READ_SIZE: usize = 8;

/// A readiness notification that a device backend exposes to its consumer.
#[cfg(unix)]
#[derive(Debug, Clone, Copy)]
pub struct EventRx<'a> {
    fd: BorrowedFd<'a>,
    read_size: usize,
}

#[cfg_attr(feature = "ffi", ffier::export(covariant('a), cfg = "unix"))]
#[cfg_attr(not(feature = "ffi"), cfg(unix))]
impl<'a> EventRx<'a> {
    /// Wraps a descriptor that becomes readable when the event fires.
    ///
    /// The caller retains ownership and keeps the descriptor open while the
    /// returned value is in use. A positive `read_size` gives the number of
    /// bytes to request per read when draining (8 for an eventfd) and requires
    /// the descriptor to remain nonblocking. With `read_size` set to 0, the
    /// consumer only waits for readiness and the caller resets the descriptor.
    /// `flags` is reserved and must be 0.
    ///
    /// # Panics
    ///
    /// Panics if `flags` is nonzero or `read_size` exceeds 8.
    pub fn from_fd(fd: BorrowedFd<'a>, read_size: usize, flags: u64) -> Self {
        assert_eq!(flags, 0, "EventRx flags are reserved");
        assert!(
            read_size <= MAX_READ_SIZE,
            "EventRx read_size must be at most {MAX_READ_SIZE}"
        );
        Self { fd, read_size }
    }

    /// The underlying descriptor, borrowed for the caller's lifetime.
    #[cfg_attr(feature = "ffi", ffier(skip))]
    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd
    }

    /// The number of bytes requested per read, or 0 for readiness only.
    #[cfg_attr(feature = "ffi", ffier(skip))]
    pub fn read_size(&self) -> usize {
        self.read_size
    }

    /// Discards pending notifications until the descriptor would block or
    /// reaches EOF. Does nothing for readiness-only descriptors.
    #[cfg_attr(feature = "ffi", ffier(skip))]
    pub fn drain(&self) -> io::Result<()> {
        if self.read_size == 0 {
            return Ok(());
        }

        let mut buf = [0u8; MAX_READ_SIZE];
        let buf = &mut buf[..self.read_size];
        loop {
            match read(self.fd, buf) {
                Ok(0) | Err(Errno::EAGAIN) => return Ok(()),
                Ok(_) | Err(Errno::EINTR) => (),
                Err(err) => return Err(err.into()),
            }
        }
    }
}

#[cfg(unix)]
impl AsFd for EventRx<'_> {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    use crate::eventfd::{EFD_NONBLOCK, EFD_SEMAPHORE, EventFd};

    #[test]
    fn drains_an_eventfd_only_when_enabled() {
        let event = EventFd::new(EFD_NONBLOCK | EFD_SEMAPHORE).unwrap();
        // SAFETY: event owns the descriptor for the whole test.
        let fd = unsafe { BorrowedFd::borrow_raw(event.as_raw_fd()) };

        event.write(1).unwrap();
        EventRx::from_fd(fd, 0, 0).drain().unwrap();
        assert_eq!(event.read().unwrap(), 1);

        event.write(2).unwrap();
        EventRx::from_fd(fd, size_of::<u64>(), 0).drain().unwrap();
        assert_eq!(event.read().unwrap_err().kind(), io::ErrorKind::WouldBlock);
    }
}
