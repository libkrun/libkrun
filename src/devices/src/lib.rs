// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the THIRD-PARTY file.

//! Emulates virtual and hardware devices.

#[macro_use]
extern crate log;

use std::fmt;
use std::io;

mod bus;
pub mod display;
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
pub mod fdt;
pub mod legacy;
pub mod pci;
pub mod virtio;
#[cfg(windows)]
pub mod windows_console;

pub use self::bus::{Bus, BusDevice, BusWriteAction, Error as BusError};

#[derive(Debug)]
pub enum Error {
    FailedReadingQueue {
        event_type: &'static str,
        underlying: io::Error,
    },
    FailedReadTap,
    FailedSignalingUsedQueue(io::Error),
    PayloadExpected,
    IoError(io::Error),
    NoAvailBuffers,
    SpuriousEvent,
}

/// Types of devices that can get attached to this platform.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Copy)]
pub enum DeviceType {
    /// Device Type: Virtio.
    Virtio(u32),
    /// Device Type: GPIO (PL061).
    #[cfg(target_arch = "aarch64")]
    Gpio,
    /// Device Type: Serial.
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    Serial,
    /// Device Type: RTC.
    #[cfg(target_arch = "aarch64")]
    RTC,
}

impl fmt::Display for DeviceType {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

#[cfg(all(feature = "ffi", feature = "gpu", target_os = "linux"))]
#[ffier::reexport]
pub use self::virtio::CrossDomainChannel;
#[cfg(all(feature = "ffi", not(feature = "tee")))]
#[ffier::reexport]
pub use self::virtio::balloon::FreePageReportingMode;
#[cfg(feature = "ffi")]
#[ffier::reexport]
pub use self::virtio::block::{DiskFormat, SyncMode};
#[cfg(all(feature = "ffi", not(any(feature = "tee", feature = "aws-nitro"))))]
#[ffier::reexport]
pub use self::virtio::fs::{CachePolicy, PermissionSemantics};
