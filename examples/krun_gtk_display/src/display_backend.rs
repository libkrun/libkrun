#[cfg(target_os = "linux")]
use crate::display_worker::SharedDmabuf;
use crossbeam_channel::{Receiver, Sender, TrySendError, bounded};
use gtk::{gdk::MemoryFormat, glib::Bytes};
#[cfg(target_os = "linux")]
use krun::DmabufInfo;
use krun::{
    DisplayBackend, DisplayBackendError, DisplayContext, DisplayFeatures, DisplayInfoWriter, Rect,
    ResourceFormat,
};
use log::error;
use std::collections::HashMap;
use std::mem;
#[cfg(target_os = "linux")]
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::sync::mpsc::{SyncSender, sync_channel};
use utils::pollable_channel::PollableChannelSender;

/// Matches `VIRTIO_GPU_MAX_SCANOUTS`, the most scanouts a guest can ask for.
const MAX_DISPLAYS: usize = 16;

/// Every supported [`ResourceFormat`] is 32 bits per pixel.
const BYTES_PER_PIXEL: usize = 4;

// We try to push the maximum amount of data to the GTK thread. Currently, we want the display thread
// deal with dropping the frames if they are coming too quickly to render. If we set this to a lower
// number could slow down the libkrun thread, by making it wait for the display thread when calling
// DisplayBackendBasicFramebuffer::alloc_frame.
const MAX_DISPLAY_BUFFERS: usize = 4;
const _: () = {
    if MAX_DISPLAY_BUFFERS < 2 {
        panic!("At least 2 buffers are required")
    }
};

#[derive(Debug, Clone)]
pub enum DisplayEvent {
    #[cfg(target_os = "linux")]
    ImportDmabuf {
        dmabuf_id: u32,
        dmabuf: SharedDmabuf,
    },
    #[cfg(target_os = "linux")]
    ReleaseDmabuf {
        dmabuf_id: u32,
    },
    ConfigureScanout {
        scanout_id: u32,
        display_width: u32,
        display_height: u32,
        width: u32,
        height: u32,
        format: MemoryFormat,
    },
    #[cfg(target_os = "linux")]
    ConfigureScanoutDmabuf {
        scanout_id: u32,
        display_width: u32,
        display_height: u32,
        dmabuf_id: u32,
    },
    DisableScanout {
        scanout_id: u32,
    },
    UpdateScanout {
        scanout_id: u32,
        buffer: Bytes,
        rect: Option<Rect>,
    },
    #[cfg(target_os = "linux")]
    UpdateScanoutDmabuf {
        scanout_id: u32,
        rect: Option<Rect>,
        /// Response channel - signals when texture build completes (not when painted!)
        response_tx: SyncSender<bool>,
    },
}

#[derive(Debug, Copy, Clone)]
pub enum PhysicalSize {
    Dpi(u32),
    DimensionsMillimeters(u16, u16),
}

/// The properties of one display the backend reports to libkrun.
#[derive(Debug, Copy, Clone)]
pub struct DisplaySettings {
    pub width: u32,
    pub height: u32,
    pub refresh_rate: Option<u32>,
    pub physical_size: Option<PhysicalSize>,
}

// Implements libkrun traits (callbacks) to provide a display implementation, by forwarding the
// events to the `DisplayWorker`
pub struct GtkDisplayBackend {
    channel: PollableChannelSender<DisplayEvent>,
    displays: Arc<[DisplaySettings]>,
}

pub struct GtkDisplayContext {
    channel: PollableChannelSender<DisplayEvent>,
    displays: Arc<[DisplaySettings]>,
    scanouts: [Option<Scanout>; MAX_DISPLAYS],
    /// Frames handed out by `alloc_frame` and not yet presented or released.
    frames: HashMap<u32, FrameState>,
    next_frame_id: u32,
    #[cfg(target_os = "linux")]
    next_dmabuf_id: u32,
}

struct FrameState {
    scanout_id: u32,
}

impl GtkDisplayBackend {
    pub fn new(
        channel: PollableChannelSender<DisplayEvent>,
        displays: Arc<[DisplaySettings]>,
    ) -> Self {
        Self { channel, displays }
    }
}

impl DisplayBackend for GtkDisplayBackend {
    type Context = GtkDisplayContext;
    fn max_displays(&self) -> u32 {
        self.displays.len() as u32
    }

    fn features(&self) -> DisplayFeatures {
        #[cfg(target_os = "linux")]
        {
            DisplayFeatures::BASIC_FRAMEBUFFER | DisplayFeatures::DMABUF_FRAMEBUFFER
        }
        #[cfg(not(target_os = "linux"))]
        {
            DisplayFeatures::BASIC_FRAMEBUFFER
        }
    }

    fn create_context(&mut self) -> Result<GtkDisplayContext, DisplayBackendError> {
        Ok(GtkDisplayContext {
            channel: self.channel.clone(),
            displays: self.displays.clone(),
            scanouts: Default::default(),
            frames: HashMap::new(),
            next_frame_id: 1,
            #[cfg(target_os = "linux")]
            next_dmabuf_id: 1,
        })
    }
}

impl DisplayContext for GtkDisplayContext {
    fn display_info(
        &mut self,
        index: u32,
        mut info: DisplayInfoWriter<'_>,
    ) -> Result<(), DisplayBackendError> {
        let display = self
            .displays
            .get(index as usize)
            .ok_or(DisplayBackendError::InvalidParam)?;
        info.size(display.width, display.height);
        if let Some(refresh_rate) = display.refresh_rate {
            info.refresh_rate(refresh_rate);
        }
        match display.physical_size {
            None => {}
            Some(PhysicalSize::Dpi(dpi)) => info.dpi(dpi),
            Some(PhysicalSize::DimensionsMillimeters(width_mm, height_mm)) => {
                info.physical_size(width_mm, height_mm)
            }
        }
        Ok(())
    }

    fn configure_scanout_frame(
        &mut self,
        scanout_id: u32,
        width: u32,
        height: u32,
        format: ResourceFormat,
    ) -> Result<(), DisplayBackendError> {
        let display = &self.displays[scanout_id as usize];
        let required_buffer_size = width as usize * height as usize * BYTES_PER_PIXEL;
        if let Some(ref mut scanout) = self.scanouts[scanout_id as usize] {
            scanout.required_buffer_size = required_buffer_size;
        } else {
            let (buffer_tx, buffer_rx) = bounded(MAX_DISPLAY_BUFFERS);

            for _ in 0..MAX_DISPLAY_BUFFERS {
                // We initialize the buffers as empty in case we don't end up using them, the buffers
                // are always resized on `alloc_frame`
                buffer_tx
                    .try_send(Vec::new())
                    .expect("Failed to prefill the channel for buffers");
            }

            self.scanouts[scanout_id as usize] = Some(Scanout {
                required_buffer_size,
                buffer_rx,
                buffer_tx,
                current_buffer: Vec::new(),
                #[cfg(target_os = "linux")]
                has_dmabuf: false,
            });
        }

        self.channel
            .send(DisplayEvent::ConfigureScanout {
                scanout_id,
                display_width: display.width,
                display_height: display.height,
                width,
                height,
                format: resource_format_into_gdk(format),
            })
            .unwrap();
        Ok(())
    }

    fn disable_scanout(&mut self, scanout_id: u32) -> Result<(), DisplayBackendError> {
        self.scanouts[scanout_id as usize] = None;
        self.channel
            .send(DisplayEvent::DisableScanout { scanout_id })
            .unwrap();
        Ok(())
    }

    fn alloc_frame(&mut self, scanout_id: u32) -> Result<u32, DisplayBackendError> {
        let Some(scanout) = &mut self.scanouts[scanout_id as usize] else {
            return Err(DisplayBackendError::InvalidScanoutId);
        };

        // One buffer stays "in-flight" per scanout until it is presented.
        if !scanout.current_buffer.is_empty() {
            return Err(DisplayBackendError::OutOfBuffers);
        }

        scanout.current_buffer = scanout.buffer_rx.recv().unwrap();
        scanout
            .current_buffer
            .resize(scanout.required_buffer_size, 0);

        let frame_id = self.next_frame_id;
        self.next_frame_id += 1;
        self.frames.insert(frame_id, FrameState { scanout_id });
        Ok(frame_id)
    }

    fn frame_buffer(&mut self, frame_id: u32) -> Result<&mut [u8], DisplayBackendError> {
        let Some(state) = self.frames.get(&frame_id) else {
            return Err(DisplayBackendError::InvalidParam);
        };
        let Some(scanout) = self.scanouts[state.scanout_id as usize].as_mut() else {
            return Err(DisplayBackendError::InvalidScanoutId);
        };
        Ok(scanout.current_buffer.as_mut())
    }

    fn present_frame(
        &mut self,
        scanout_id: u32,
        frame_id: u32,
        rect: Option<&Rect>,
    ) -> Result<(), DisplayBackendError> {
        let Some(state) = self.frames.remove(&frame_id) else {
            return Err(DisplayBackendError::InvalidParam);
        };
        if state.scanout_id != scanout_id {
            return Err(DisplayBackendError::InvalidScanoutId);
        }

        let Some(scanout) = &mut self.scanouts[scanout_id as usize] else {
            return Err(DisplayBackendError::InvalidScanoutId);
        };

        let buffer = scanout.take_buffer();
        let rect = rect.copied();

        self.channel
            .send(DisplayEvent::UpdateScanout {
                scanout_id,
                buffer,
                rect,
            })
            .unwrap();
        Ok(())
    }

    fn release_frame(&mut self, frame_id: u32) {
        let Some(state) = self.frames.remove(&frame_id) else {
            return;
        };
        if let Some(scanout) = self.scanouts[state.scanout_id as usize].as_mut() {
            scanout.current_buffer.clear();
        }
    }
    #[cfg(target_os = "linux")]
    fn import_dmabuf(
        &mut self,
        fds: [Option<OwnedFd>; 4],
        dmabuf_info: DmabufInfo,
    ) -> Result<u32, DisplayBackendError> {
        let dmabuf = SharedDmabuf::new(fds, dmabuf_info)?;
        let dmabuf_id = self.next_dmabuf_id;
        self.next_dmabuf_id += 1;

        self.channel
            .send(DisplayEvent::ImportDmabuf { dmabuf_id, dmabuf })
            .map_err(|_| DisplayBackendError::UnspecifiedError)?;

        Ok(dmabuf_id)
    }

    #[cfg(target_os = "linux")]
    fn release_dmabuf(&mut self, dmabuf_id: u32) -> Result<(), DisplayBackendError> {
        self.channel
            .send(DisplayEvent::ReleaseDmabuf { dmabuf_id })
            .unwrap();

        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn configure_scanout_dmabuf(
        &mut self,
        scanout_id: u32,
        dmabuf_id: u32,
        _src_rect: Option<&Rect>,
    ) -> Result<(), DisplayBackendError> {
        let display = &self.displays[scanout_id as usize];
        // Create scanout if it doesn't exist (DMABUF-only path)
        if self.scanouts[scanout_id as usize].is_none() {
            let (buffer_tx, buffer_rx) = bounded(MAX_DISPLAY_BUFFERS);

            for _ in 0..MAX_DISPLAY_BUFFERS {
                buffer_tx
                    .try_send(Vec::new())
                    .expect("Failed to prefill the channel for buffers");
            }

            self.scanouts[scanout_id as usize] = Some(Scanout {
                required_buffer_size: 0,
                buffer_rx,
                buffer_tx,
                current_buffer: Vec::new(),
                has_dmabuf: true,
            });
        } else {
            self.scanouts[scanout_id as usize]
                .as_mut()
                .unwrap()
                .has_dmabuf = true;
        }

        self.channel
            .send(DisplayEvent::ConfigureScanoutDmabuf {
                scanout_id,
                display_width: display.width,
                display_height: display.height,
                dmabuf_id,
            })
            .unwrap();
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn present_dmabuf(
        &mut self,
        scanout_id: u32,
        rect: Option<&Rect>,
    ) -> Result<(), DisplayBackendError> {
        if self.scanouts[scanout_id as usize]
            .as_ref()
            .is_none_or(|scanout| !scanout.has_dmabuf)
        {
            return Err(DisplayBackendError::InvalidScanoutId);
        };

        // Synchronously wait for texture build to complete
        let (response_tx, response_rx) = sync_channel(0);

        self.channel
            .send(DisplayEvent::UpdateScanoutDmabuf {
                scanout_id,
                rect: rect.copied(),
                response_tx,
            })
            .unwrap();

        match response_rx.recv() {
            Ok(true) => Ok(()),
            Ok(false) => Err(DisplayBackendError::UnspecifiedError),
            Err(_) => Err(DisplayBackendError::UnspecifiedError),
        }
    }
}

fn resource_format_into_gdk(format: ResourceFormat) -> MemoryFormat {
    match format {
        // Map formats with alpha channel to X variants - the guest treats alpha
        // as opaque (0xff), but GTK blends it with the background, making content
        // invisible. Ignoring alpha fixes white-on-white rendering issues.
        ResourceFormat::BGRA => MemoryFormat::B8g8r8x8,
        ResourceFormat::BGRX => MemoryFormat::B8g8r8x8,
        ResourceFormat::ARGB => MemoryFormat::X8r8g8b8,
        ResourceFormat::XRGB => MemoryFormat::X8r8g8b8,
        ResourceFormat::RGBA => MemoryFormat::R8g8b8x8,
        ResourceFormat::XBGR => MemoryFormat::X8b8g8r8,
        ResourceFormat::ABGR => MemoryFormat::X8b8g8r8,
        ResourceFormat::RGBX => MemoryFormat::R8g8b8x8,
    }
}

struct Scanout {
    buffer_tx: Sender<Vec<u8>>,
    buffer_rx: Receiver<Vec<u8>>,
    required_buffer_size: usize,
    current_buffer: Vec<u8>,
    #[cfg(target_os = "linux")]
    has_dmabuf: bool,
}

impl Scanout {
    fn take_buffer(&mut self) -> Bytes {
        Bytes::from_owned(BufferReturner {
            return_tx: self.buffer_tx.clone(),
            buf: mem::take(&mut self.current_buffer),
        })
    }
}

struct BufferReturner {
    return_tx: Sender<Vec<u8>>,
    buf: Vec<u8>,
}

impl AsRef<[u8]> for BufferReturner {
    fn as_ref(&self) -> &[u8] {
        &self.buf
    }
}

impl Drop for BufferReturner {
    fn drop(&mut self) {
        match self.return_tx.try_send(mem::take(&mut self.buf)) {
            Ok(_) => (),
            // We can just drop the buffer if the other party doesn't exist anymore.
            Err(TrySendError::Disconnected(_)) => (),
            Err(TrySendError::Full(_)) => {
                error!(
                    "Either the channel is too small or we have more than MAX_DISPLAY_BUFFERS buffers!?"
                );
            }
        }
    }
}
