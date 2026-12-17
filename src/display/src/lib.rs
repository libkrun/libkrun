//! Display backends receive scanout configuration and pixels from GPU devices.
//!
//! The device queries each display through [`DisplayContext::display_info`].
//! For basic framebuffers it configures the scanout, allocates a frame, writes its
//! pixels and presents or releases it. On Unix a backend can also import
//! DMA-BUFs and present them repeatedly without copying pixels into writable frames.
//!
//! Frame IDs and DMA-BUF IDs identify separate resources. Several of each
//! can be live at once.

#[cfg(unix)]
use std::os::fd::OwnedFd;
use thiserror::Error;

mod info;

pub use info::{DisplayInfo, DisplayInfoEdid, EdidParams, PhysicalSize};
// Re-exports the definition-site helpers of `DisplayInfoWriter`, which ffier's
// metadata names by this crate's root, so libkrun can register it.
#[ffier::reexport]
pub use info::DisplayInfoWriter;

/// Errors a display backend reports to its consumer.
#[derive(Error, Debug, ffier::FfiError)]
#[non_exhaustive]
pub enum DisplayBackendError {
    #[error("Unspecified backend error")]
    #[ffier(code = 1)]
    UnspecifiedError,
    #[error("Method not supported")]
    #[ffier(code = 2)]
    MethodNotSupported,
    #[error("Invalid scanout id")]
    #[ffier(code = 3)]
    InvalidScanoutId,
    #[error("Invalid parameter")]
    #[ffier(code = 4)]
    InvalidParam,
    #[error("Maximum number of buffers has been allocated")]
    #[ffier(code = 5)]
    OutOfBuffers,
}

/// Four-byte pixel formats with the numeric values used by virtio-gpu.
/// Names give the byte order in memory. Each channel occupies one byte.
/// Ignore the padding byte in formats with `X`.
#[ffier::export]
#[allow(clippy::upper_case_acronyms)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum ResourceFormat {
    BGRA = 1,
    BGRX = 2,
    ARGB = 3,
    XRGB = 4,
    RGBA = 67,
    XBGR = 68,
    ABGR = 121,
    RGBX = 134,
}

impl ResourceFormat {
    pub const BYTES_PER_PIXEL: usize = 4;
}

impl TryFrom<u32> for ResourceFormat {
    type Error = ();

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::BGRA),
            2 => Ok(Self::BGRX),
            3 => Ok(Self::ARGB),
            4 => Ok(Self::XRGB),
            67 => Ok(Self::RGBA),
            68 => Ok(Self::XBGR),
            121 => Ok(Self::ABGR),
            134 => Ok(Self::RGBX),
            _ => Err(()),
        }
    }
}

impl From<ResourceFormat> for u32 {
    fn from(value: ResourceFormat) -> Self {
        value as u32
    }
}

/// A rectangle in pixels.
#[ffier::export]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// Layout of one DMA-BUF plane. `stride` is the row pitch in bytes and
/// `offset` is the byte offset of the plane within its buffer.
#[ffier::export]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct DmabufPlane {
    pub stride: u32,
    pub offset: u32,
}

/// Layout of an imported DMA-BUF. Width and height are in pixels.
/// `fourcc` is the DRM pixel format and `modifier` is the DRM layout modifier.
/// Zero means linear. Use `DRM_FORMAT_MOD_INVALID` for an unspecified layout.
///
/// Each supplied descriptor corresponds to the plane at the same index.
/// Layout entries without a descriptor are ignored.
#[ffier::export]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct DmabufInfo {
    pub planes: [DmabufPlane; 4],
    pub width: u32,
    pub height: u32,
    pub fourcc: u32,
    pub modifier: u64,
}

ffier::export_bitflags! {
    bitflags::bitflags! {
        /// Scanout paths supported by a display backend.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct DisplayFeatures: u64 {
            /// The device writes pixels into frames supplied by the backend.
            const BASIC_FRAMEBUFFER = 1;
            /// The backend imports DMA-BUFs for presentation on Unix.
            const DMABUF_FRAMEBUFFER = 2;
        }
    }
}

/// The device creates, uses and drops this context on one thread.
///
/// Implement the callbacks for each path advertised by `DisplayBackend::features`.
/// Both paths share `display_info` and `disable_scanout`. Release any remaining
/// resources when the context is destroyed.
#[ffier::export]
pub trait DisplayContext {
    /// Describes the display at zero-based `index` through `info`.
    /// Displays default to enabled. Use the writer's `enabled` setter to
    /// report a disconnected display. If this call fails, the device discards
    /// the supplied properties and reports the display as disconnected.
    ///
    /// The backend may use the writer only during this call. A C backend
    /// must call `krun_display_info_writer_destroy(info)` exactly once before
    /// returning, including on error. Rust drops the writer automatically.
    #[ffier(index = 0)]
    fn display_info(
        &mut self,
        index: u32,
        info: DisplayInfoWriter<'_>,
    ) -> Result<(), DisplayBackendError>;

    /// Configures a writable framebuffer for `scanout_id`.
    ///
    /// Use `width` and `height` in pixels for the frame layout. The preferred
    /// display size reported by `display_info` may differ.
    /// `format` specifies the order of the four bytes in each pixel.
    #[ffier(index = 1)]
    fn configure_scanout_frame(
        &mut self,
        scanout_id: u32,
        width: u32,
        height: u32,
        format: ResourceFormat,
    ) -> Result<(), DisplayBackendError> {
        let _ = (scanout_id, width, height, format);
        Err(DisplayBackendError::MethodNotSupported)
    }

    /// Stops displaying `scanout_id` and releases its scanout state.
    /// Imported DMA-BUF IDs have a separate lifetime managed by `release_dmabuf`.
    #[ffier(index = 2)]
    fn disable_scanout(&mut self, scanout_id: u32) -> Result<(), DisplayBackendError>;

    /// Allocates a writable frame for `scanout_id`. Return an ID distinct
    /// from all other live frame IDs. The device uses this ID to access
    /// the buffer and to present or release the frame.
    ///
    /// A backend with no free frames can return `OutOfBuffers`.
    #[ffier(index = 3)]
    fn alloc_frame(&mut self, scanout_id: u32) -> Result<u32, DisplayBackendError> {
        let _ = scanout_id;
        Err(DisplayBackendError::MethodNotSupported)
    }

    /// Lends the device exclusive write access to the pixels of `frame_id`.
    /// The backend owns the storage. The device must finish using the buffer
    /// before calling the backend again. C callers must never free it.
    ///
    /// Provide at least `width * height * 4` bytes in the configured format,
    /// with tightly packed rows of `width * 4` bytes. A partial update writes
    /// only the affected pixels. For partial updates, the backend must
    /// preserve the previous image outside the updated region.
    #[ffier(index = 4)]
    fn frame_buffer(&mut self, frame_id: u32) -> Result<&mut [u8], DisplayBackendError> {
        let _ = frame_id;
        Err(DisplayBackendError::MethodNotSupported)
    }

    /// Presents `frame_id` on the scanout for which it was allocated.
    /// The call consumes the frame ID even if presentation fails. The backend
    /// can recycle the storage once it finishes reading the frame.
    ///
    /// `damage_area` is an optional hint in pixels. Without a hint, refresh
    /// the whole frame. Copy the rectangle if needed after the call.
    #[ffier(index = 5)]
    fn present_frame(
        &mut self,
        scanout_id: u32,
        frame_id: u32,
        damage_area: Option<&Rect>,
    ) -> Result<(), DisplayBackendError> {
        let _ = (scanout_id, frame_id, damage_area);
        Err(DisplayBackendError::MethodNotSupported)
    }

    /// Releases a frame ID without presenting its pixels.
    ///
    /// Implement this callback if an abandoned frame would keep a buffer
    /// or an allocation slot in use. The default does nothing.
    #[ffier(index = 6)]
    fn release_frame(&mut self, _frame_id: u32) {}

    /// Imports a DMA-BUF. Return an ID distinct from all other live imports.
    /// The device can present the same import repeatedly until `release_dmabuf`.
    ///
    /// The backend takes ownership of all supplied descriptors and must close
    /// them when no longer needed, including on import failure.
    ///
    /// Supply one to four independently owned descriptors in plane order,
    /// starting at index zero with no gaps. Fill remaining slots with `None`
    /// (-1 in C). All four slots may be occupied.
    ///
    /// A C backend can iterate the active planes with
    /// `for (int i = 0; i < 4 && fds[i] != -1; ++i)`.
    #[cfg(unix)]
    #[ffier(index = 7)]
    fn import_dmabuf(
        &mut self,
        fds: [Option<OwnedFd>; 4],
        dmabuf_info: DmabufInfo,
    ) -> Result<u32, DisplayBackendError> {
        let _ = (fds, dmabuf_info);
        Err(DisplayBackendError::MethodNotSupported)
    }

    /// Releases the device's reference to `dmabuf_id`. The backend must
    /// keep any resources needed by pending presentations alive until those
    /// presentations finish.
    #[ffier(index = 8)]
    fn release_dmabuf(&mut self, dmabuf_id: u32) -> Result<(), DisplayBackendError> {
        let _ = dmabuf_id;
        Err(DisplayBackendError::MethodNotSupported)
    }

    /// Attaches an existing import to `scanout_id`. `src_rect` selects a
    /// region of the imported image in pixels. If omitted, use the whole image.
    ///
    /// Copy the rectangle if needed after the call. Attaching an import
    /// does not consume its ID.
    #[ffier(index = 9)]
    fn configure_scanout_dmabuf(
        &mut self,
        scanout_id: u32,
        dmabuf_id: u32,
        src_rect: Option<&Rect>,
    ) -> Result<(), DisplayBackendError> {
        let _ = (scanout_id, dmabuf_id, src_rect);
        Err(DisplayBackendError::MethodNotSupported)
    }

    /// Presents the DMA-BUF attached to `scanout_id` without releasing it.
    /// `damage_area` is an optional hint in pixels. Without a hint, refresh
    /// the whole image. Copy the rectangle if needed after the call.
    #[ffier(index = 10)]
    fn present_dmabuf(
        &mut self,
        scanout_id: u32,
        damage_area: Option<&Rect>,
    ) -> Result<(), DisplayBackendError> {
        let _ = (scanout_id, damage_area);
        Err(DisplayBackendError::MethodNotSupported)
    }
}

/// The device moves the backend to the thread that drives its context.
#[ffier::export]
pub trait DisplayBackend: Send {
    type Context: DisplayContext;

    /// Returns the fixed number of display slots, from 0 to 16. Zero means
    /// headless. Individual slots may be disconnected.
    #[ffier(index = 0)]
    fn max_displays(&self) -> u32;

    /// Returns the supported scanout paths. The built-in GPU requires
    /// `BASIC_FRAMEBUFFER` for non-headless displays. A vhost-user GPU can
    /// use either path. Headless backends may return an empty set.
    #[ffier(index = 1)]
    fn features(&self) -> DisplayFeatures;

    /// Creates a context on the thread that will use and drop it.
    #[ffier(index = 2)]
    fn create_context(&mut self) -> Result<Self::Context, DisplayBackendError>;
}
