// Copyright 2019 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#[cfg(unix)]
pub use vmm_sys_util::{errno, tempdir, tempfile, terminal};
#[cfg(target_os = "linux")]
pub use vmm_sys_util::{eventfd, ioctl};

pub mod byte_order;
#[cfg(any(unix, feature = "ffi"))]
pub mod event;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "linux")]
pub use linux::epoll;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "macos")]
pub use macos::epoll;
#[cfg(target_os = "macos")]
pub use macos::eventfd;
#[cfg(target_os = "windows")]
pub mod windows;
#[cfg(target_os = "windows")]
pub use windows::epoll;
#[cfg(target_os = "windows")]
pub use windows::eventfd;
pub mod pollable_channel;
#[cfg(target_arch = "x86_64")]
pub mod rand;
#[cfg(target_os = "linux")]
pub mod signal;
pub mod sized_vec;
pub mod sm;
pub mod syscall;
pub mod time;
pub mod worker_message;

// Re-exports the definition-site helpers of `EventRx`, which ffier's metadata
// names by this crate's root, so another crate can register it.
#[cfg(all(feature = "ffi", unix))]
#[ffier::reexport]
pub use event::EventRx;
// The type does not exist elsewhere, but its metadata does, so re-export what
// `#[ffier::reexport]` would without the type.
#[cfg(all(feature = "ffi", not(unix)))]
#[doc(hidden)]
pub use event::__ffier_meta_EventRx;
#[cfg(all(feature = "ffi", not(unix)))]
event::__ffier_meta_EventRx!(@reexport_helpers (event::));
