// Copyright 2026, Red Hat Inc. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Common display types for EDID generation.

use virtio_bindings::virtio_gpu::VIRTIO_GPU_MAX_SCANOUTS;

pub use krun_display::{DisplayInfo, DisplayInfoEdid, EdidParams, PhysicalSize};

pub const MAX_DISPLAYS: usize = VIRTIO_GPU_MAX_SCANOUTS as usize;

use super::edid::EdidInfo;

/// The EDID the guest sees for `display`.
pub fn edid_bytes(display: &DisplayInfo) -> Box<[u8]> {
    match &display.edid {
        DisplayInfoEdid::Provided(edid_bytes) => edid_bytes.clone(),
        DisplayInfoEdid::Generated(edid_params) => {
            EdidInfo::new(display.width, display.height, edid_params).bytes()
        }
    }
}
