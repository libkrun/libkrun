//! The input backend vocabulary. Input devices are not supported on Windows:
//! there the crate only provides the exported metadata, so a library that
//! registers the vocabulary still builds, and the C header leaves it out.

#[cfg(unix)]
use std::cmp::max;
#[cfg(unix)]
pub use utils::event::EventRx;

use thiserror::Error;

#[derive(Error, Debug, ffier::FfiError)]
#[non_exhaustive]
pub enum InputBackendError {
    #[error("Unspecified backend error")]
    #[ffier(code = 1)]
    UnspecifiedError,
    #[error("Method not supported")]
    #[ffier(code = 2)]
    MethodNotSupported,
    #[error("Invalid parameter")]
    #[ffier(code = 3)]
    InvalidParam,
}

/// Input event types matching Linux input event types
#[ffier::export(cfg = "unix")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum InputEventType {
    Syn = 0x00, // EV_SYN
    Key = 0x01, // EV_KEY
    Rel = 0x02, // EV_REL
    Abs = 0x03, // EV_ABS
    Msc = 0x04, // EV_MSC
    Sw = 0x05,  // EV_SW
    Led = 0x11, // EV_LED
    Snd = 0x12, // EV_SND
    Rep = 0x14, // EV_REP
}

#[cfg(unix)]
impl TryFrom<u16> for InputEventType {
    type Error = ();

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            0x00 => Ok(Self::Syn),
            0x01 => Ok(Self::Key),
            0x02 => Ok(Self::Rel),
            0x03 => Ok(Self::Abs),
            0x04 => Ok(Self::Msc),
            0x05 => Ok(Self::Sw),
            0x11 => Ok(Self::Led),
            0x12 => Ok(Self::Snd),
            0x14 => Ok(Self::Rep),
            _ => Err(()),
        }
    }
}

#[cfg(unix)]
impl From<InputEventType> for u16 {
    fn from(val: InputEventType) -> Self {
        val as u16
    }
}

#[ffier::export(cfg = "unix")]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct InputEvent {
    pub type_: u16,
    pub code: u16,
    pub value: i32,
}

#[ffier::export(cfg = "unix")]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct InputDeviceIds {
    pub bustype: u16,
    pub vendor: u16,
    pub product: u16,
    pub version: u16,
}

#[ffier::export(cfg = "unix")]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct InputAbsInfo {
    pub min: i32,
    pub max: i32,
    pub fuzz: i32,
    pub flat: i32,
    pub res: i32,
}

/// Configuration queries are serialized but may run on different vCPU threads.
/// Buffer queries return the number of bytes written. Bitmaps use the least
/// significant bit of the first byte for code zero.
#[ffier::export(cfg = "unix")]
pub trait InputBackend: Send {
    type EventSource: InputEventSource;

    #[ffier(index = 0)]
    fn device_name(&self, name_buf: &mut [u8]) -> Result<u8, InputBackendError>;

    #[ffier(index = 1)]
    fn serial_number(&self, name_buf: &mut [u8]) -> Result<u8, InputBackendError>;

    #[ffier(index = 2)]
    fn device_ids(&self, ids: &mut InputDeviceIds) -> Result<(), InputBackendError>;

    #[ffier(index = 3)]
    fn event_capabilities(
        &self,
        event_type: u8,
        bitmap_buf: &mut [u8],
    ) -> Result<u8, InputBackendError>;

    #[ffier(index = 4)]
    fn abs_info(&self, abs_axis: u8, abs_info: &mut InputAbsInfo) -> Result<(), InputBackendError>;

    #[ffier(index = 5)]
    fn properties(&self, properties: &mut [u8]) -> Result<u8, InputBackendError>;

    /// Called on the input worker once per activation. The worker drops the
    /// source before another activation. Configuration queries may continue
    /// while the source is active.
    #[ffier(index = 6)]
    fn create_event_source(&mut self) -> Result<Self::EventSource, InputBackendError>;
}

#[ffier::export(cfg = "unix")]
pub trait InputEventSource {
    /// Return a readiness-only event (read_size = 0). The descriptor must
    /// remain valid until the source is dropped. The source clears readiness
    /// as events are consumed.
    #[ffier(index = 0)]
    fn notification_event(&self) -> Result<EventRx<'_>, InputBackendError>;

    /// Returns immediately, with None when no events are available.
    #[ffier(index = 1)]
    fn next_event(&mut self) -> Result<Option<InputEvent>, InputBackendError>;
}

/// Writes the specific bits in bitmap, given the indices of the bits
/// Return the "length" of the newly constructed bitmap
#[cfg(unix)]
pub fn write_bitmap(bitmap: &mut [u8], active_bits: &[u16]) -> u8 {
    let mut max_byte: u8 = 0;
    for idx in active_bits {
        let byte_pos = (idx / 8).try_into().unwrap();
        let additional_bit = 1 << (idx % 8);
        if byte_pos as usize > bitmap.len() {
            panic!("Bit index {idx} out of bounds");
        }
        bitmap[byte_pos as usize] |= additional_bit;
        max_byte = max(max_byte, byte_pos);
    }
    max_byte.checked_add(1).unwrap()
}
