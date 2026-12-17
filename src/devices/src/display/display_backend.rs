// Copyright 2026, Red Hat Inc. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use krun_display::{
    DisplayBackend, DisplayBackendError, DisplayContext, DisplayFeatures, DisplayInfo,
    DisplayInfoWriter,
};

/// Asks the backend to describe each of its `count` displays.
pub fn query_displays(backend: &mut impl DisplayContext, count: u32) -> Box<[DisplayInfo]> {
    (0..count)
        .map(|index| {
            let mut info = DisplayInfo::default();
            if let Err(e) = backend.display_info(index, DisplayInfoWriter::new(&mut info)) {
                log::warn!("display backend cannot describe display {index}: {e}");
                info = DisplayInfo {
                    enabled: false,
                    ..DisplayInfo::default()
                };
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

impl DisplayBackend for NoopDisplayBackend {
    type Context = NoopDisplay;

    fn max_displays(&self) -> u32 {
        0
    }

    fn features(&self) -> DisplayFeatures {
        DisplayFeatures::empty()
    }

    fn create_context(&mut self) -> Result<NoopDisplay, DisplayBackendError> {
        Ok(NoopDisplay)
    }
}

/// The context of [`NoopDisplayBackend`].
pub struct NoopDisplay;

impl DisplayContext for NoopDisplay {
    fn display_info(
        &mut self,
        _index: u32,
        _info: DisplayInfoWriter<'_>,
    ) -> Result<(), DisplayBackendError> {
        Err(DisplayBackendError::InvalidParam)
    }

    fn disable_scanout(&mut self, _scanout_id: u32) -> Result<(), DisplayBackendError> {
        Err(DisplayBackendError::InvalidScanoutId)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noop_display_backend_has_no_displays() {
        let mut backend = NoopDisplayBackend;
        assert_eq!(backend.max_displays(), 0);
        assert!(backend.features().is_empty());
        let mut context = backend.create_context().unwrap();
        assert!(query_displays(&mut context, 0).is_empty());
    }

    #[test]
    fn omitted_scanout_callbacks_report_unsupported() {
        let mut context = NoopDisplay;
        assert!(matches!(
            context.alloc_frame(0),
            Err(DisplayBackendError::MethodNotSupported)
        ));
        assert!(matches!(
            context.present_dmabuf(0, None),
            Err(DisplayBackendError::MethodNotSupported)
        ));
    }

    #[test]
    fn failed_display_query_reports_disconnected() {
        let displays = query_displays(&mut NoopDisplay, 1);
        assert!(!displays[0].is_connected());
    }
}
