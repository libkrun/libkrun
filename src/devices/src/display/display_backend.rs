// Copyright 2026, Red Hat Inc. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use krun_display::{
    DisplayBackend, DisplayBackendError, DisplayBackendFactory, DisplayInfo, DisplayInfoWriter,
    Rect, ResourceFormat,
};

/// Asks the backend to describe each of its `count` displays.
pub fn query_displays(backend: &mut impl DisplayBackend, count: u32) -> Box<[DisplayInfo]> {
    (0..count)
        .map(|index| {
            let mut info = DisplayInfo::default();
            if let Err(e) = backend.display_info(index, DisplayInfoWriter::new(&mut info)) {
                log::warn!("display backend cannot describe display {index}: {e}");
                info = DisplayInfo::default();
            }
            info
        })
        .collect()
}

/// A backend that rejects every scanout operation.
///
/// Used for headless GPU acceleration, where the guest may render off-screen but
/// has no display attached.
pub struct NoopDisplayBackend;

impl DisplayBackendFactory for NoopDisplayBackend {
    type Instance = NoopDisplay;

    fn display_count(&self) -> u32 {
        0
    }

    fn create(&mut self) -> Result<NoopDisplay, DisplayBackendError> {
        Ok(NoopDisplay)
    }
}

/// The instance of [`NoopDisplayBackend`].
pub struct NoopDisplay;

impl DisplayBackend for NoopDisplay {
    fn display_info(
        &mut self,
        _index: u32,
        _info: DisplayInfoWriter<'_>,
    ) -> Result<(), DisplayBackendError> {
        Err(DisplayBackendError::InvalidParam)
    }

    fn configure_scanout(
        &mut self,
        _scanout_id: u32,
        _display_width: u32,
        _display_height: u32,
        _width: u32,
        _height: u32,
        _format: ResourceFormat,
    ) -> Result<(), DisplayBackendError> {
        Err(DisplayBackendError::InvalidScanoutId)
    }

    fn disable_scanout(&mut self, _scanout_id: u32) -> Result<(), DisplayBackendError> {
        Err(DisplayBackendError::InvalidScanoutId)
    }

    fn alloc_frame(&mut self, _scanout_id: u32) -> Result<u32, DisplayBackendError> {
        Err(DisplayBackendError::InvalidScanoutId)
    }

    fn frame_buffer(&mut self, _frame_id: u32) -> Result<&mut [u8], DisplayBackendError> {
        Err(DisplayBackendError::InvalidScanoutId)
    }

    fn present_frame(
        &mut self,
        _scanout_id: u32,
        _frame_id: u32,
        _damage_area: Option<&Rect>,
    ) -> Result<(), DisplayBackendError> {
        Err(DisplayBackendError::InvalidScanoutId)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noop_display_backend_has_no_displays() {
        let mut factory = NoopDisplayBackend;
        assert_eq!(factory.display_count(), 0);
        let mut instance = factory.create().unwrap();
        assert!(query_displays(&mut instance, 0).is_empty());
    }
}
