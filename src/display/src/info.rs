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
/// Distinct from the scanout (guest framebuffer), which may be smaller. A
/// display with a zero width or height is disconnected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisplayInfo {
    pub width: u32,
    pub height: u32,
    pub edid: DisplayInfoEdid,
}

impl Default for DisplayInfo {
    fn default() -> Self {
        Self {
            width: 0,
            height: 0,
            edid: DisplayInfoEdid::Generated(EdidParams::default()),
        }
    }
}

impl DisplayInfo {
    pub fn is_connected(&self) -> bool {
        self.width != 0 && self.height != 0
    }
}

/// Collects the properties of one display while the device queries the
/// backend with [`DisplayBackend::display_info`](crate::DisplayBackend::display_info).
///
/// Valid only for the duration of that call. A display whose size is never set
/// is reported to the guest as disconnected. The EDID setters other than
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
    /// Sets the display's preferred mode and marks it connected.
    pub fn size(&mut self, width: u32, height: u32) {
        self.target.width = width;
        self.target.height = height;
    }

    /// Reports `edid` to the guest verbatim instead of a generated EDID.
    pub fn edid(&mut self, edid: &[u8]) {
        self.target.edid = DisplayInfoEdid::Provided(edid.into());
    }

    pub fn dpi(&mut self, dpi: u32) {
        if let Some(params) = self.edid_params() {
            params.physical_size = PhysicalSize::Dpi(dpi);
        }
    }

    pub fn physical_size(&mut self, width_mm: u16, height_mm: u16) {
        if let Some(params) = self.edid_params() {
            params.physical_size = PhysicalSize::DimensionsMillimeters(width_mm, height_mm);
        }
    }

    pub fn refresh_rate(&mut self, rate: u32) {
        if let Some(params) = self.edid_params() {
            params.refresh_rate = rate;
        }
    }

    /// Sets the PNP manufacturer ID and product name of the generated EDID.
    ///
    /// `manufacturer` must be exactly 3 ASCII uppercase letters and
    /// `display_name` 1 to 13 bytes, matching the EDID descriptor limits.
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
