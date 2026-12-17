//! Display (monitor) properties a backend reports to the GPU device.

use crate::DisplayBackendError;

/// Physical size of a display, used to fill in the generated EDID.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum PhysicalSize {
    Dpi(u32),
    DimensionsMillimeters(u16, u16),
}

/// Parameters the device generates an EDID from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdidParams {
    pub refresh_rate: u32,
    pub physical_size: PhysicalSize,
    pub manufacturer: [u8; 3],
    pub display_name: String,
}

impl Default for EdidParams {
    fn default() -> Self {
        EdidParams {
            refresh_rate: 60,
            physical_size: PhysicalSize::Dpi(300),
            manufacturer: *b"RHT",
            display_name: "krun-display".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisplayInfoEdid {
    Generated(EdidParams),
    Provided(Box<[u8]>),
}

/// The properties of one display.
///
/// The preferred size can differ from the guest framebuffer size and
/// remains available when the display is disabled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisplayInfo {
    pub enabled: bool,
    pub width: u32,
    pub height: u32,
    pub edid: DisplayInfoEdid,
}

impl Default for DisplayInfo {
    fn default() -> Self {
        Self {
            enabled: true,
            width: 0,
            height: 0,
            edid: DisplayInfoEdid::Generated(EdidParams::default()),
        }
    }
}

impl DisplayInfo {
    pub fn is_connected(&self) -> bool {
        self.enabled
    }
}

/// Collects the properties of one display while the device queries the
/// backend with [`DisplayContext::display_info`](crate::DisplayContext::display_info).
///
/// Valid only for the duration of that call. The EDID setters other than
/// [`DisplayInfoWriter::edid`] have no effect once a raw EDID was provided.
pub struct DisplayInfoWriter<'a> {
    target: &'a mut DisplayInfo,
}

impl<'a> DisplayInfoWriter<'a> {
    pub fn new(target: &'a mut DisplayInfo) -> Self {
        Self { target }
    }

    fn edid_params(&mut self) -> Option<&mut EdidParams> {
        match &mut self.target.edid {
            DisplayInfoEdid::Generated(params) => Some(params),
            DisplayInfoEdid::Provided(_) => None,
        }
    }
}

#[ffier::export(invariant('a))]
impl<'a> DisplayInfoWriter<'a> {
    /// Sets whether the guest sees the display as connected. Defaults to true.
    /// Disabling the display preserves its preferred size and EDID.
    pub fn enabled(&mut self, enabled: bool) {
        self.target.enabled = enabled;
    }

    /// Sets the preferred width and height in pixels without changing whether
    /// the display is enabled.
    pub fn size(&mut self, width: u32, height: u32) {
        self.target.width = width;
        self.target.height = height;
    }

    /// Copies the supplied EDID bytes to replace the generated EDID.
    /// Supply one to eight complete 128-byte blocks (1024 bytes maximum).
    /// Any other length returns InvalidParam and leaves the EDID unchanged.
    /// The caller is responsible for the contents, including extension counts
    /// and checksums.
    ///
    /// Set the preferred size separately. Once a raw EDID is supplied,
    /// changes to the generated EDID parameters have no effect.
    pub fn edid(&mut self, edid: &[u8]) -> Result<(), DisplayBackendError> {
        if !(128..=1024).contains(&edid.len()) || !edid.len().is_multiple_of(128) {
            return Err(DisplayBackendError::InvalidParam);
        }
        self.target.edid = DisplayInfoEdid::Provided(edid.into());
        Ok(())
    }

    /// Sets the pixel density in dots per inch for the generated EDID.
    /// This replaces any physical dimensions set in millimeters.
    pub fn dpi(&mut self, dpi: u32) {
        if let Some(params) = self.edid_params() {
            params.physical_size = PhysicalSize::Dpi(dpi);
        }
    }

    /// Sets physical dimensions in millimeters for the generated EDID.
    /// This replaces any previously supplied pixel density.
    pub fn physical_size(&mut self, width_mm: u16, height_mm: u16) {
        if let Some(params) = self.edid_params() {
            params.physical_size = PhysicalSize::DimensionsMillimeters(width_mm, height_mm);
        }
    }

    /// Sets the refresh rate in hertz for the generated EDID. Defaults to 60.
    pub fn refresh_rate(&mut self, rate: u32) {
        if let Some(params) = self.edid_params() {
            params.refresh_rate = rate;
        }
    }

    /// Sets the PNP manufacturer ID and product name of the generated EDID.
    ///
    /// `manufacturer` must be exactly 3 ASCII uppercase letters and
    /// `display_name` must be 1 to 13 bytes. The writer validates both
    /// arguments even when a raw EDID overrides these settings.
    pub fn edid_name(
        &mut self,
        manufacturer: &str,
        display_name: &str,
    ) -> Result<(), DisplayBackendError> {
        let mfr = manufacturer.as_bytes();
        if mfr.len() != 3 || !mfr.iter().all(u8::is_ascii_uppercase) {
            return Err(DisplayBackendError::InvalidParam);
        }
        if display_name.is_empty() || display_name.len() > 13 {
            return Err(DisplayBackendError::InvalidParam);
        }
        if let Some(params) = self.edid_params() {
            params.manufacturer = [mfr[0], mfr[1], mfr[2]];
            params.display_name = display_name.to_string();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edid_accepts_one_to_eight_blocks() {
        let mut info = DisplayInfo::default();
        for blocks in 1..=8 {
            let bytes = vec![0x42; blocks * 128];
            DisplayInfoWriter::new(&mut info).edid(&bytes).unwrap();
            assert_eq!(info.edid, DisplayInfoEdid::Provided(bytes.into()));
        }
    }

    #[test]
    fn invalid_edid_length_preserves_previous_edid() {
        let mut info = DisplayInfo::default();
        let mut writer = DisplayInfoWriter::new(&mut info);
        writer.edid(&[1; 128]).unwrap();
        for len in [0, 127, 129, 1023, 1025, 1152] {
            assert!(matches!(
                writer.edid(&vec![0; len]),
                Err(DisplayBackendError::InvalidParam)
            ));
        }
        assert_eq!(info.edid, DisplayInfoEdid::Provided(Box::new([1; 128])));
    }

    #[test]
    fn enabled_is_independent_of_size_and_edid() {
        let mut info = DisplayInfo::default();
        assert!(info.is_connected());
        let mut writer = DisplayInfoWriter::new(&mut info);
        writer.edid(&[1; 128]).unwrap();
        writer.enabled(false);
        writer.size(1920, 1080);
        assert!(!info.is_connected());
        assert_eq!((info.width, info.height), (1920, 1080));
        assert_eq!(info.edid, DisplayInfoEdid::Provided(Box::new([1; 128])));

        DisplayInfoWriter::new(&mut info).enabled(true);
        assert!(info.is_connected());
        assert_eq!((info.width, info.height), (1920, 1080));
    }
}
