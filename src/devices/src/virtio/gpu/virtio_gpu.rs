use std::collections::BTreeMap;
#[cfg(target_os = "linux")]
use std::env;
#[cfg(target_os = "linux")]
use std::ffi::OsString;
use std::io::IoSliceMut;
use std::os::fd::OwnedFd;
#[cfg(target_os = "linux")]
use std::os::fd::{AsFd, AsRawFd};
#[cfg(target_os = "linux")]
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use super::super::Queue as VirtQueue;
use super::protocol::GpuResponse::*;
use super::protocol::{
    GpuResponse, GpuResponsePlaneInfo, VIRTIO_GPU_BLOB_FLAG_CREATE_GUEST_HANDLE,
    VIRTIO_GPU_BLOB_MEM_HOST3D, VIRTIO_GPU_MAX_SCANOUTS, VirtioGpuResult,
};
#[cfg(target_os = "linux")]
use crate::virtio::CrossDomainChannel;
#[cfg(target_os = "macos")]
use crossbeam_channel::{Sender, unbounded};
use krun_display::{DisplayBackend, DisplayBackendFactory, Rect, ResourceFormat};
use libc::c_void;
#[cfg(any(
    all(target_os = "linux", feature = "virgl_resource_map2"),
    target_os = "macos"
))]
use rutabaga_gfx::RUTABAGA_HANDLE_TYPE_MEM_DMABUF;
#[cfg(all(not(feature = "virgl_resource_map2"), target_os = "linux"))]
use rutabaga_gfx::RUTABAGA_HANDLE_TYPE_MEM_OPAQUE_FD;
#[cfg(all(feature = "virgl_resource_map2", target_os = "linux"))]
use rutabaga_gfx::RUTABAGA_HANDLE_TYPE_MEM_SHM;
#[cfg(target_os = "linux")]
use rutabaga_gfx::{
    RUTABAGA_CAPSET_CROSS_DOMAIN, RUTABAGA_MAP_ACCESS_MASK, RUTABAGA_MAP_ACCESS_READ,
    RUTABAGA_MAP_ACCESS_RW, RUTABAGA_MAP_ACCESS_WRITE, RUTABAGA_PATH_TYPE_GPU, RutabagaPath,
};
use rutabaga_gfx::{
    RUTABAGA_CAPSET_VENUS, RUTABAGA_MAP_CACHE_MASK, ResourceCreate3D, ResourceCreateBlob, Rutabaga,
    RutabagaBuilder, RutabagaComponentType, RutabagaDescriptor, RutabagaFence,
    RutabagaFenceHandler, RutabagaIovec, RutabagaResult, Transfer3D, VirtioFsLookup,
};
#[cfg(target_os = "macos")]
use utils::worker_message::WorkerMessage;
use vm_memory::{GuestAddress, GuestMemoryBackend, GuestMemoryMmap};

use super::{GpuError, Result};
use crate::display::{DisplayInfo, edid_bytes, query_displays};
use crate::virtio::fs::ExportTable;
use crate::virtio::gpu::protocol::VIRTIO_GPU_FLAG_INFO_RING_IDX;
use crate::virtio::{InterruptTransport, VirtioShmRegion};

#[derive(Default)]
pub struct GpuBackendConfig {
    pub(crate) capset_mask: u64,
    use_egl: bool,
    use_gles: bool,
    use_surfaceless: bool,
    use_render_server: bool,
    render_server_fd: Option<OwnedFd>,
    #[cfg(target_os = "linux")]
    paths: Vec<RutabagaPath>,
}

impl GpuBackendConfig {
    pub fn new(capset_mask: u64) -> Self {
        Self {
            capset_mask,
            ..Self::default()
        }
    }

    pub fn set_use_egl(&mut self, enable: bool) {
        self.use_egl = enable;
    }

    pub fn set_use_gles(&mut self, enable: bool) {
        self.use_gles = enable;
    }

    pub fn set_use_surfaceless(&mut self, enable: bool) {
        self.use_surfaceless = enable;
    }

    pub fn set_render_server(&mut self, enable: bool) {
        self.use_render_server = enable;
    }

    pub fn set_render_server_fd(&mut self, fd: Option<OwnedFd>) {
        self.render_server_fd = fd;
    }

    #[cfg(target_os = "linux")]
    pub fn set_cross_domain_channel_path(
        &mut self,
        channel: CrossDomainChannel,
        path: Option<PathBuf>,
    ) -> Result<()> {
        let path = path.filter(|path| !path.as_os_str().is_empty());
        if path.is_some() && !self.cross_domain_enabled() {
            return Err(GpuError::CrossDomainRequired);
        }
        self.set_rutabaga_path(channel as u32, path);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub fn set_cross_domain_channel_from_env(&mut self, channel: CrossDomainChannel) -> Result<()> {
        if !self.cross_domain_enabled() {
            return Err(GpuError::CrossDomainRequired);
        }
        let path = discover_cross_domain_channel_path(channel)
            .ok_or(GpuError::CrossDomainPathUnavailable)?;
        self.set_cross_domain_channel_path(channel, Some(path))
    }

    #[cfg(target_os = "linux")]
    pub fn set_drm_render_node(&mut self, path: Option<PathBuf>) -> Result<()> {
        let path = path.filter(|path| !path.as_os_str().is_empty());
        // Rutabaga advertises all configured paths as guest channels with CrossDomain enabled.
        if path.is_some() && self.cross_domain_enabled() {
            return Err(GpuError::DrmRenderNodeWithCrossDomain);
        }
        self.set_rutabaga_path(RUTABAGA_PATH_TYPE_GPU, path);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn cross_domain_enabled(&self) -> bool {
        self.capset_mask & (1 << RUTABAGA_CAPSET_CROSS_DOMAIN) != 0
    }

    #[cfg(target_os = "linux")]
    fn set_rutabaga_path(&mut self, path_type: u32, path: Option<PathBuf>) {
        self.paths.retain(|entry| entry.path_type != path_type);
        if let Some(path) = path {
            self.paths.push(RutabagaPath { path, path_type });
        }
    }

    #[cfg(target_os = "linux")]
    fn rutabaga_paths(&self) -> Option<Vec<RutabagaPath>> {
        (!self.paths.is_empty()).then(|| self.paths.clone())
    }
}

#[cfg(target_os = "linux")]
fn discover_cross_domain_channel_path(channel: CrossDomainChannel) -> Option<PathBuf> {
    let get_var = |variable: &str| env::var_os(variable).filter(|value| !value.is_empty());
    let socket_name = |variable, fallback: &str| {
        PathBuf::from(get_var(variable).unwrap_or_else(|| OsString::from(fallback)))
    };
    let (socket, runtime_variables): (PathBuf, &[&str]) = match channel {
        CrossDomainChannel::Wayland => (
            socket_name("WAYLAND_DISPLAY", "wayland-0"),
            &["XDG_RUNTIME_DIR"],
        ),
        CrossDomainChannel::X11 => {
            let display = get_var("DISPLAY")?;
            let local = display.to_str()?.strip_prefix(':')?;
            let (display, screen) = local.split_once('.').unwrap_or((local, "0"));
            if !display.bytes().all(|byte| byte.is_ascii_digit())
                || !screen.bytes().all(|byte| byte.is_ascii_digit())
            {
                return None;
            }
            let display = display.parse::<u32>().ok()?;
            screen.parse::<u32>().ok()?;
            return Some(PathBuf::from(format!("/tmp/.X11-unix/X{display}")));
        }
        CrossDomainChannel::PipeWire => (
            socket_name("PIPEWIRE_REMOTE", "pipewire-0"),
            &["PIPEWIRE_RUNTIME_DIR", "XDG_RUNTIME_DIR", "USERPROFILE"],
        ),
        CrossDomainChannel::DbusSession | CrossDomainChannel::DbusSystem => return None,
    };

    if socket.is_absolute() {
        Some(socket)
    } else {
        let runtime_dir = runtime_variables
            .iter()
            .find_map(|variable| get_var(variable))?;
        Some(PathBuf::from(runtime_dir).join(socket))
    }
}

struct ExportTableLookup {
    table: ExportTable,
}

impl ExportTableLookup {
    fn new(table: ExportTable) -> Self {
        Self { table }
    }
}

impl VirtioFsLookup for ExportTableLookup {
    fn get_exported_descriptor(
        &self,
        fs_id: u64,
        handle: u64,
    ) -> RutabagaResult<RutabagaDescriptor> {
        let table = self.table.lock().unwrap();
        let file = table
            .get(&(fs_id, handle))
            .ok_or(rutabaga_gfx::RutabagaError::InvalidResourceId)?
            .try_clone()
            .map_err(|_| rutabaga_gfx::RutabagaError::InvalidResourceId)?;

        Ok(file.into())
    }
}

fn sglist_to_rutabaga_iovecs(
    vecs: &[(GuestAddress, usize)],
    mem: &GuestMemoryMmap,
) -> Result<Vec<RutabagaIovec>> {
    if vecs
        .iter()
        .any(|&(addr, len)| mem.get_slice(addr, len).is_err())
    {
        return Err(GpuError::GuestMemory);
    }

    let mut rutabaga_iovecs: Vec<RutabagaIovec> = Vec::new();
    for &(addr, len) in vecs {
        let slice = mem.get_slice(addr, len).unwrap();
        rutabaga_iovecs.push(RutabagaIovec {
            base: slice.ptr_guard_mut().as_ptr() as *mut c_void,
            len,
        });
    }
    Ok(rutabaga_iovecs)
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub enum VirtioGpuRing {
    Global,
    ContextSpecific { ctx_id: u32, ring_idx: u8 },
}

struct FenceDescriptor {
    ring: VirtioGpuRing,
    fence_id: u64,
    desc_index: u16,
    len: u32,
}

#[derive(Default)]
pub struct FenceState {
    descs: Vec<FenceDescriptor>,
    completed_fences: BTreeMap<VirtioGpuRing, u64>,
}

#[derive(Copy, Clone, Debug, Default)]
struct AssociatedScanouts(u32);

impl AssociatedScanouts {
    fn enable(&mut self, scanout_id: u32) {
        self.0 |= 1 << scanout_id;
    }

    fn disable(&mut self, scanout_id: u32) {
        self.0 ^= 1 << scanout_id;
    }

    const fn has_any_enabled(self) -> bool {
        self.0 != 0
    }

    fn iter_enabled(self) -> impl Iterator<Item = u32> {
        (0..VIRTIO_GPU_MAX_SCANOUTS).filter(move |i| ((self.0 >> i) & 1) == 1)
    }
}

#[derive(Copy, Clone)]
struct VirtioGpuResource {
    id: u32,
    width: u32,
    height: u32,
    scanouts: AssociatedScanouts,
    format: Option<ResourceFormat>,
    size: u64, // only for blob resources
    shmem_offset: Option<u64>,
    rutabaga_external_mapping: bool,
}

impl VirtioGpuResource {
    /// Creates a new VirtioGpuResource with the given metadata.  Width and height are used by the
    /// display, while size is useful for hypervisor mapping.
    pub fn new(
        resource_id: u32,
        width: u32,
        height: u32,
        format: Option<ResourceFormat>,
        size: u64,
    ) -> VirtioGpuResource {
        VirtioGpuResource {
            id: resource_id,
            width,
            height,
            scanouts: Default::default(),
            size,
            format,
            shmem_offset: None,
            rutabaga_external_mapping: false,
        }
    }
}

pub struct VirtioGpuScanout {
    resource_id: u32,
    width: u32,
    height: u32,
}

/// The GPU state on the worker thread, which creates the display backend `B`
/// and keeps it there.
pub struct VirtioGpu<B> {
    rutabaga: Rutabaga,
    resources: BTreeMap<u32, VirtioGpuResource>,
    fence_state: Arc<Mutex<FenceState>>,
    #[cfg(target_os = "macos")]
    map_sender: Sender<WorkerMessage>,
    scanouts: [Option<VirtioGpuScanout>; VIRTIO_GPU_MAX_SCANOUTS as usize],
    displays: Box<[DisplayInfo]>,
    display_backend: B,
}

impl<B: DisplayBackend> VirtioGpu<B> {
    fn create_fence_handler(
        mem: GuestMemoryMmap,
        queue_ctl: Arc<Mutex<VirtQueue>>,
        fence_state: Arc<Mutex<FenceState>>,
        interrupt: InterruptTransport,
    ) -> RutabagaFenceHandler {
        RutabagaFenceHandler::new(move |completed_fence: RutabagaFence| {
            debug!(
                "XXX - fence called: id={}, ring_idx={}",
                completed_fence.fence_id, completed_fence.ring_idx
            );

            let mut queue = queue_ctl.lock().unwrap();
            let mut fence_state = fence_state.lock().unwrap();
            let mut i = 0;

            let ring = match completed_fence.flags & VIRTIO_GPU_FLAG_INFO_RING_IDX {
                0 => VirtioGpuRing::Global,
                _ => VirtioGpuRing::ContextSpecific {
                    ctx_id: completed_fence.ctx_id,
                    ring_idx: completed_fence.ring_idx,
                },
            };

            while i < fence_state.descs.len() {
                debug!("XXX - fence_id: {}", fence_state.descs[i].fence_id);
                if fence_state.descs[i].ring == ring
                    && fence_state.descs[i].fence_id <= completed_fence.fence_id
                {
                    let completed_desc = fence_state.descs.remove(i);
                    debug!(
                        "XXX - found fence: desc_index={}",
                        completed_desc.desc_index
                    );

                    if let Err(e) =
                        queue.add_used(&mem, completed_desc.desc_index, completed_desc.len)
                    {
                        error!("failed to add used elements to the queue: {e:?}");
                    }

                    interrupt.signal_used_queue();
                } else {
                    i += 1;
                }
            }
            // Update the last completed fence for this context.
            // Use max() to avoid a race where an out-of-order completion
            // (e.g., immediate-retire for fence N+1 followed by timeline
            // signal for fence N) would overwrite a higher fence_id with
            // a lower one, causing fence N+1 to be stuck forever.
            let entry = fence_state.completed_fences.entry(ring).or_insert(0);
            *entry = (*entry).max(completed_fence.fence_id);
        })
    }

    pub fn create_rutabaga(
        mem: GuestMemoryMmap,
        queue_ctl: Arc<Mutex<VirtQueue>>,
        interrupt: InterruptTransport,
        fence_state: Arc<Mutex<FenceState>>,
        config: GpuBackendConfig,
        export_table: Option<ExportTable>,
    ) -> Option<Rutabaga> {
        let fence =
            Self::create_fence_handler(mem, queue_ctl.clone(), fence_state.clone(), interrupt);

        let venus = config.capset_mask & (1 << RUTABAGA_CAPSET_VENUS) != 0;
        let use_render_server =
            config.use_render_server || venus || config.render_server_fd.is_some();
        // Rutabaga selects the renderer and sets NO_VIRGL for nonempty masks.
        // Select 2D by default so an empty mask advertises zero capsets.
        let mut builder = RutabagaBuilder::new(config.capset_mask, fence)
            .set_default_component(RutabagaComponentType::Rutabaga2D)
            .set_use_egl(config.use_egl)
            .set_use_gles(config.use_gles)
            .set_use_surfaceless(config.use_surfaceless)
            .set_use_render_server(use_render_server);

        #[cfg(target_os = "linux")]
        {
            builder = builder
                .set_use_external_blob(true)
                .set_rutabaga_paths(config.rutabaga_paths());
        }

        builder = builder.set_server_descriptor(config.render_server_fd.map(Into::into));

        if let Some(export_table) = export_table {
            let lookup: Arc<dyn VirtioFsLookup> = Arc::new(ExportTableLookup::new(export_table));
            builder = builder.set_virtiofs_lookup(lookup);
        }

        builder.build().ok()
    }

    pub fn create_fallback_rutabaga(
        mem: GuestMemoryMmap,
        queue_ctl: Arc<Mutex<VirtQueue>>,
        interrupt: InterruptTransport,
        fence_state: Arc<Mutex<FenceState>>,
    ) -> Option<Rutabaga> {
        let fence =
            Self::create_fence_handler(mem, queue_ctl.clone(), fence_state.clone(), interrupt);

        RutabagaBuilder::new(0, fence)
            .set_default_component(RutabagaComponentType::Rutabaga2D)
            .build()
            .ok()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        mem: GuestMemoryMmap,
        queue_ctl: Arc<Mutex<VirtQueue>>,
        interrupt: InterruptTransport,
        config: GpuBackendConfig,
        #[cfg(target_os = "macos")] map_sender: Sender<WorkerMessage>,
        export_table: Option<ExportTable>,
        num_scanouts: u32,
        display_backend: &mut impl DisplayBackendFactory<Instance = B>,
    ) -> Self {
        let fence_state = Arc::new(Mutex::new(Default::default()));

        let rutabaga = match Self::create_rutabaga(
            mem.clone(),
            queue_ctl.clone(),
            interrupt.clone(),
            fence_state.clone(),
            config,
            export_table.clone(),
        ) {
            Some(rutabaga) => rutabaga,
            None => {
                warn!(
                    "Failed to create virtio_gpu backend with the requested parameters. Falling back to safe defaults."
                );
                Self::create_fallback_rutabaga(
                    mem.clone(),
                    queue_ctl.clone(),
                    interrupt.clone(),
                    fence_state.clone(),
                )
                .expect("Fallback rutabaga initialization failed")
            }
        };

        let mut display_backend = display_backend
            .create()
            .expect("Failed to create display backend instance!");
        let displays = query_displays(&mut display_backend, num_scanouts);

        Self {
            rutabaga,
            resources: Default::default(),
            fence_state,
            scanouts: Default::default(),
            displays,
            display_backend,
            #[cfg(target_os = "macos")]
            map_sender,
        }
    }

    // Non-public function -- no doc comment needed!
    fn result_from_query(&mut self, resource_id: u32) -> GpuResponse {
        match self.rutabaga.resource3d_info(resource_id) {
            Ok(query) => {
                let mut plane_info = Vec::with_capacity(4);
                for plane_index in 0..4 {
                    plane_info.push(GpuResponsePlaneInfo {
                        stride: query.strides[plane_index],
                        offset: query.offsets[plane_index],
                    });
                }
                let format_modifier = query.modifier;
                OkResourcePlaneInfo {
                    format_modifier,
                    plane_info,
                }
            }
            Err(_) => OkNoData,
        }
    }

    pub fn force_ctx_0(&self) {
        self.rutabaga.force_ctx_0()
    }

    /// Creates a 3D resource with the given properties and resource_id.
    pub fn resource_create_3d(
        &mut self,
        resource_id: u32,
        resource_create_3d: ResourceCreate3D,
    ) -> VirtioGpuResult {
        self.rutabaga
            .resource_create_3d(resource_id, resource_create_3d)?;

        let format = ResourceFormat::try_from(resource_create_3d.format).ok();
        if format.is_none() {
            debug!(
                "Unknown format {} for resource {}",
                resource_create_3d.format, resource_id
            );
        }

        let resource = VirtioGpuResource::new(
            resource_id,
            resource_create_3d.width,
            resource_create_3d.height,
            format,
            0,
        );

        // Rely on rutabaga to check for duplicate resource ids.
        self.resources.insert(resource_id, resource);
        Ok(self.result_from_query(resource_id))
    }

    /// Releases guest kernel reference on the resource.
    pub fn unref_resource(&mut self, resource_id: u32) -> VirtioGpuResult {
        let resource = self
            .resources
            .remove(&resource_id)
            .ok_or(ErrInvalidResourceId)?;

        if resource.scanouts.has_any_enabled() {
            warn!(
                "The driver requested unref_resource, but resource {resource_id} has \
                     associated scanouts, refusing to delete the resource."
            );
            return Err(ErrUnspec);
        }

        if resource.rutabaga_external_mapping {
            self.rutabaga.unmap(resource_id)?;
        }

        self.rutabaga.unref_resource(resource_id)?;
        Ok(OkNoData)
    }

    pub fn set_scanout(
        &mut self,
        scanout_id: u32,
        resource_id: u32,
        width: u32,
        height: u32,
    ) -> VirtioGpuResult {
        let scanout = self
            .scanouts
            .get_mut(scanout_id as usize)
            .ok_or(ErrInvalidScanoutId)?;

        // If a resource is already associated with this scanout, make sure to disable
        // this scanout for that resource
        if let Some(resource_id) = scanout.as_ref().map(|scanout| scanout.resource_id) {
            let resource = self
                .resources
                .get_mut(&resource_id)
                .ok_or(ErrInvalidResourceId)?;

            resource.scanouts.disable(scanout_id);
        }

        // Virtio spec: "The driver can use resource_id = 0 to disable a scanout."
        if resource_id == 0 {
            debug!("Disabling scanout {scanout_id:?}");
            *scanout = None;
            self.display_backend.disable_scanout(scanout_id)?;
            return Ok(OkNoData);
        }

        // Enable the scanout
        let resource = self
            .resources
            .get_mut(&resource_id)
            .ok_or(ErrInvalidResourceId)?;
        resource.scanouts.enable(scanout_id);

        let Some(format) = resource.format else {
            warn!("Cannot use resource {resource_id} with unknown format for scanout");
            return Err(ErrUnspec);
        };

        let display_info = self
            .displays
            .get(scanout_id as usize)
            .ok_or(ErrInvalidScanoutId)?;

        self.display_backend.configure_scanout(
            scanout_id,
            display_info.width,
            display_info.height,
            width,
            height,
            format,
        )?;

        *scanout = Some(VirtioGpuScanout {
            resource_id,
            width,
            height,
        });
        Ok(OkNoData)
    }

    // The resource can be larger than the scanout, but the frame only holds
    // the scanout.
    fn read_2d_resource(
        rutabaga: &mut Rutabaga,
        resource: VirtioGpuResource,
        scanout: &VirtioGpuScanout,
        output: &mut [u8],
    ) -> RutabagaResult<()> {
        let transfer = Transfer3D {
            x: 0,
            y: 0,
            z: 0,
            w: scanout.width.min(resource.width),
            h: scanout.height.min(resource.height),
            d: 1,
            level: 0,
            stride: scanout.width * ResourceFormat::BYTES_PER_PIXEL as u32,
            layer_stride: 0,
            offset: 0,
        };

        rutabaga.transfer_read(0, resource.id, transfer, Some(IoSliceMut::new(output)))
    }

    /// If the resource is the scanout resource, flush it to the display.
    pub fn flush_resource(&mut self, resource_id: u32, rect: Rect) -> VirtioGpuResult {
        if resource_id == 0 {
            return Ok(OkNoData);
        }

        let resource = *self
            .resources
            .get(&resource_id)
            .ok_or(ErrInvalidResourceId)?;

        for scanout_id in resource.scanouts.iter_enabled() {
            let Some(Some(scanout)) = self.scanouts.get(scanout_id as usize) else {
                continue;
            };
            let frame_id = self.display_backend.alloc_frame(scanout_id)?;
            let read = {
                let buffer = self.display_backend.frame_buffer(frame_id)?;
                Self::read_2d_resource(&mut self.rutabaga, resource, scanout, buffer)
            };
            if read.is_err() {
                // Release the frame instead of presenting a half-written
                // buffer; the backend is free to ignore this and reclaim the
                // frame on the next allocation.
                self.display_backend.discard_frame(frame_id);
            } else {
                self.display_backend
                    .present_frame(scanout_id, frame_id, Some(&rect))?;
            }
            if let Err(e) = read {
                log::error!("Failed to read resource {resource_id} for scanout {scanout_id}: {e}");
                return Err(ErrUnspec);
            }
        }

        #[cfg(windows)]
        match self.rutabaga.resource_flush(resource_id) {
            Ok(_) => return Ok(OkNoData),
            Err(RutabagaError::Unsupported) => {}
            Err(e) => return Err(ErrRutabaga(e)),
        }

        Ok(OkNoData)
    }

    pub fn display_info(&self) -> VirtioGpuResult {
        let display_info = self
            .displays
            .iter()
            .map(|d| (d.width, d.height, d.is_connected()))
            .collect();

        Ok(OkDisplayInfo(display_info))
    }

    pub fn get_edid(&self, scanout_id: u32) -> VirtioGpuResult {
        let display = self
            .displays
            .get(scanout_id as usize)
            .ok_or(ErrInvalidScanoutId)?;

        Ok(OkEdid(edid_bytes(display)))
    }

    /// Copies data to host resource from the attached iovecs. Can also be used to flush caches.
    pub fn transfer_write(
        &mut self,
        ctx_id: u32,
        resource_id: u32,
        transfer: Transfer3D,
    ) -> VirtioGpuResult {
        self.rutabaga
            .transfer_write(ctx_id, resource_id, transfer, None)?;
        Ok(OkNoData)
    }

    /// Copies data from the host resource to:
    ///    1) To the optional volatile slice
    ///    2) To the host resource's attached iovecs
    ///
    /// Can also be used to invalidate caches.
    pub fn transfer_read(
        &mut self,
        ctx_id: u32,
        resource_id: u32,
        transfer: Transfer3D,
    ) -> VirtioGpuResult {
        self.rutabaga
            .transfer_read(ctx_id, resource_id, transfer, None)?;
        Ok(OkNoData)
    }

    /// Attaches backing memory to the given resource, represented by a `Vec` of `(address, size)`
    /// tuples in the guest's physical address space. Converts to RutabagaIovec from the memory
    /// mapping.
    pub fn attach_backing(
        &mut self,
        resource_id: u32,
        mem: &GuestMemoryMmap,
        vecs: Vec<(GuestAddress, usize)>,
    ) -> VirtioGpuResult {
        let rutabaga_iovecs = sglist_to_rutabaga_iovecs(&vecs[..], mem).map_err(|_| ErrUnspec)?;
        self.rutabaga.attach_backing(resource_id, rutabaga_iovecs)?;
        Ok(OkNoData)
    }

    /// Detaches any previously attached iovecs from the resource.
    pub fn detach_backing(&mut self, resource_id: u32) -> VirtioGpuResult {
        self.rutabaga.detach_backing(resource_id)?;
        Ok(OkNoData)
    }

    /// Returns a uuid for the resource.
    pub fn resource_assign_uuid(&self, resource_id: u32) -> VirtioGpuResult {
        if !self.resources.contains_key(&resource_id) {
            return Err(ErrInvalidResourceId);
        }

        // TODO(stevensd): use real uuids once the virtio wayland protocol is updated to
        // handle more than 32 bits. For now, the virtwl driver knows that the uuid is
        // actually just the resource id.
        let mut uuid: [u8; 16] = [0; 16];
        for (idx, byte) in resource_id.to_be_bytes().iter().enumerate() {
            uuid[12 + idx] = *byte;
        }
        Ok(OkResourceUuid { uuid })
    }

    /// Gets rutabaga's capset information associated with `index`.
    pub fn get_capset_info(&self, index: u32) -> VirtioGpuResult {
        let (capset_id, version, size) = self.rutabaga.get_capset_info(index)?;
        Ok(OkCapsetInfo {
            capset_id,
            version,
            size,
        })
    }

    /// Gets a capset from rutabaga.
    pub fn get_capset(&self, capset_id: u32, version: u32) -> VirtioGpuResult {
        let capset = self.rutabaga.get_capset(capset_id, version)?;
        Ok(OkCapset(capset))
    }

    /// Creates a rutabaga context.
    pub fn create_context(
        &mut self,
        ctx_id: u32,
        context_init: u32,
        context_name: Option<&str>,
    ) -> VirtioGpuResult {
        self.rutabaga
            .create_context(ctx_id, context_init, context_name)?;
        Ok(OkNoData)
    }

    /// Destroys a rutabaga context.
    pub fn destroy_context(&mut self, ctx_id: u32) -> VirtioGpuResult {
        self.rutabaga.destroy_context(ctx_id)?;
        Ok(OkNoData)
    }

    /// Attaches a resource to a rutabaga context.
    pub fn context_attach_resource(&mut self, ctx_id: u32, resource_id: u32) -> VirtioGpuResult {
        self.rutabaga.context_attach_resource(ctx_id, resource_id)?;
        Ok(OkNoData)
    }

    /// Detaches a resource from a rutabaga context.
    pub fn context_detach_resource(&mut self, ctx_id: u32, resource_id: u32) -> VirtioGpuResult {
        self.rutabaga.context_detach_resource(ctx_id, resource_id)?;
        Ok(OkNoData)
    }

    /// Submits a command buffer to a rutabaga context.
    pub fn submit_command(
        &mut self,
        ctx_id: u32,
        commands: &mut [u8],
        fence_ids: &[u64],
    ) -> VirtioGpuResult {
        self.rutabaga.submit_command(ctx_id, commands, fence_ids)?;
        Ok(OkNoData)
    }

    /// Creates a fence with the RutabagaFence that can be used to determine when the previous
    /// command completed.
    pub fn create_fence(&mut self, rutabaga_fence: RutabagaFence) -> VirtioGpuResult {
        self.rutabaga.create_fence(rutabaga_fence)?;
        Ok(OkNoData)
    }

    /// Returns the last fence on `ring` that hasn't completed, or 0.
    pub fn last_pending_fence(&self, ring: &VirtioGpuRing) -> u64 {
        let fence_state = self.fence_state.lock().unwrap();
        fence_state
            .descs
            .iter()
            .filter(|desc| desc.ring == *ring)
            .map(|desc| desc.fence_id)
            .max()
            .unwrap_or(0)
    }

    pub fn process_fence(
        &mut self,
        ring: VirtioGpuRing,
        fence_id: u64,
        desc_index: u16,
        len: u32,
    ) -> bool {
        // In case the fence is signaled immediately after creation, don't add a return
        // FenceDescriptor.
        let mut fence_state = self.fence_state.lock().unwrap();
        if fence_id > *fence_state.completed_fences.get(&ring).unwrap_or(&0) {
            fence_state.descs.push(FenceDescriptor {
                ring,
                fence_id,
                desc_index,
                len,
            });

            false
        } else {
            true
        }
    }

    /// Creates a blob resource using rutabaga.
    pub fn resource_create_blob(
        &mut self,
        ctx_id: u32,
        resource_id: u32,
        resource_create_blob: ResourceCreateBlob,
        vecs: Vec<(GuestAddress, usize)>,
        mem: &GuestMemoryMmap,
    ) -> VirtioGpuResult {
        let mut rutabaga_iovecs = None;

        if resource_create_blob.blob_flags & VIRTIO_GPU_BLOB_FLAG_CREATE_GUEST_HANDLE != 0 {
            panic!("GUEST_HANDLE unimplemented");
        } else if resource_create_blob.blob_mem != VIRTIO_GPU_BLOB_MEM_HOST3D {
            rutabaga_iovecs =
                Some(sglist_to_rutabaga_iovecs(&vecs[..], mem).map_err(|_| ErrUnspec)?);
        }

        self.rutabaga.resource_create_blob(
            ctx_id,
            resource_id,
            resource_create_blob,
            rutabaga_iovecs,
            None,
        )?;

        let resource = VirtioGpuResource::new(resource_id, 0, 0, None, resource_create_blob.size);

        // Rely on rutabaga to check for duplicate resource ids.
        self.resources.insert(resource_id, resource);
        Ok(self.result_from_query(resource_id))
    }

    /// Uses the hypervisor to map the rutabaga blob resource.
    ///
    /// When sandboxing is disabled, external_blob is unset and opaque fds are mapped by
    /// rutabaga as ExternalMapping.
    /// When sandboxing is enabled, external_blob is set and opaque fds must be mapped in the
    /// hypervisor process by Vulkano using metadata provided by Rutabaga::vulkan_info().
    #[cfg(all(not(feature = "virgl_resource_map2"), target_os = "linux"))]
    pub fn resource_map_blob(
        &mut self,
        resource_id: u32,
        shm_region: &VirtioShmRegion,
        offset: u64,
    ) -> VirtioGpuResult {
        let resource = self
            .resources
            .get_mut(&resource_id)
            .ok_or(ErrInvalidResourceId)?;

        let map_info = self.rutabaga.map_info(resource_id).map_err(|_| ErrUnspec)?;

        if let Ok(export) = self.rutabaga.export_blob(resource_id)
            && let Some(mesa_handle) = export.as_mesa_handle()
        {
            if mesa_handle.handle_type != RUTABAGA_HANDLE_TYPE_MEM_OPAQUE_FD {
                let prot = match map_info & RUTABAGA_MAP_ACCESS_MASK {
                    RUTABAGA_MAP_ACCESS_READ => libc::PROT_READ,
                    RUTABAGA_MAP_ACCESS_WRITE => libc::PROT_WRITE,
                    RUTABAGA_MAP_ACCESS_RW => libc::PROT_READ | libc::PROT_WRITE,
                    _ => return Err(ErrUnspec),
                };

                let addr = checked_blob_map_addr(
                    shm_region.host_addr,
                    offset,
                    resource.size,
                    shm_region.size as u64,
                )
                .ok_or(ErrUnspec)?;
                debug!(
                    "mapping: host_addr={:x}, addr={:x}, size={}",
                    shm_region.host_addr, addr, resource.size
                );
                let ret = unsafe {
                    libc::mmap(
                        addr as *mut libc::c_void,
                        resource.size as usize,
                        prot,
                        libc::MAP_SHARED | libc::MAP_FIXED,
                        mesa_handle.os_handle.as_fd().as_raw_fd(),
                        0 as libc::off_t,
                    )
                };
                if ret == libc::MAP_FAILED {
                    return Err(ErrUnspec);
                }
            } else {
                return Err(ErrUnspec);
            }
        } else {
            return Err(ErrUnspec);
        }

        resource.shmem_offset = Some(offset);
        // Access flags not a part of the virtio-gpu spec.
        Ok(OkMapInfo {
            map_info: map_info & RUTABAGA_MAP_CACHE_MASK,
        })
    }
    #[cfg(all(feature = "virgl_resource_map2", target_os = "linux"))]
    pub fn resource_map_blob(
        &mut self,
        resource_id: u32,
        shm_region: &VirtioShmRegion,
        offset: u64,
    ) -> VirtioGpuResult {
        let resource = self
            .resources
            .get_mut(&resource_id)
            .ok_or(ErrInvalidResourceId)?;

        let map_info = self.rutabaga.map_info(resource_id).map_err(|_| ErrUnspec)?;

        let prot = match map_info & RUTABAGA_MAP_ACCESS_MASK {
            RUTABAGA_MAP_ACCESS_READ => libc::PROT_READ,
            RUTABAGA_MAP_ACCESS_WRITE => libc::PROT_WRITE,
            RUTABAGA_MAP_ACCESS_RW => libc::PROT_READ | libc::PROT_WRITE,
            _ => return Err(ErrUnspec),
        };

        let addr = checked_blob_map_addr(
            shm_region.host_addr,
            offset,
            resource.size,
            shm_region.size as u64,
        )
        .ok_or(ErrUnspec)?;

        if let Ok(export) = self.rutabaga.export_blob(resource_id) {
            if let Some(mesa_handle) = export.as_mesa_handle() {
                if mesa_handle.handle_type == RUTABAGA_HANDLE_TYPE_MEM_SHM
                    || mesa_handle.handle_type == RUTABAGA_HANDLE_TYPE_MEM_DMABUF
                {
                    let ret = unsafe {
                        libc::mmap(
                            addr as *mut libc::c_void,
                            resource.size as usize,
                            prot,
                            libc::MAP_SHARED | libc::MAP_FIXED,
                            mesa_handle.os_handle.as_fd().as_raw_fd(),
                            0 as libc::off_t,
                        )
                    };
                    if ret == libc::MAP_FAILED {
                        error!(
                            "failed to mmap resource in shm region(handle_type={:#x})",
                            mesa_handle.handle_type
                        );
                        return Err(ErrUnspec);
                    }
                } else {
                    self.rutabaga.resource_map(
                        resource_id,
                        addr,
                        resource.size,
                        prot,
                        libc::MAP_SHARED | libc::MAP_FIXED,
                    )?;
                }
            } else {
                return Err(ErrUnspec);
            }
        }

        resource.shmem_offset = Some(offset);
        // Access flags not a part of the virtio-gpu spec.
        Ok(OkMapInfo {
            map_info: map_info & RUTABAGA_MAP_CACHE_MASK,
        })
    }
    #[cfg(target_os = "macos")]
    pub fn resource_map_blob(
        &mut self,
        resource_id: u32,
        shm_region: &VirtioShmRegion,
        offset: u64,
    ) -> VirtioGpuResult {
        let resource = self
            .resources
            .get_mut(&resource_id)
            .ok_or(ErrInvalidResourceId)?;

        let map_info = self.rutabaga.map_info(resource_id).map_err(|_| ErrUnspec)?;
        let map_ptr = self.rutabaga.map(resource_id).map_err(|_| ErrUnspec)?.ptr;

        if let Ok(export) = self.rutabaga.export_blob(resource_id)
            && let Some(mesa_handle) = export.as_mesa_handle()
        {
            if mesa_handle.handle_type == RUTABAGA_HANDLE_TYPE_MEM_DMABUF {
                let guest_addr = checked_blob_map_addr(
                    shm_region.guest_addr,
                    offset,
                    resource.size,
                    shm_region.size as u64,
                )
                .ok_or(ErrUnspec)?;
                debug!(
                    "mapping: map_ptr={:x}, guest_addr={:x}, size={}",
                    map_ptr, guest_addr, resource.size
                );

                let (reply_sender, reply_receiver) = unbounded();
                self.map_sender
                    .send(WorkerMessage::GpuAddMapping(
                        reply_sender,
                        map_ptr,
                        guest_addr,
                        resource.size,
                        true,
                    ))
                    .unwrap();
                if !reply_receiver.recv().unwrap() {
                    return Err(ErrUnspec);
                }
            } else {
                return Err(ErrUnspec);
            }
        } else {
            return Err(ErrUnspec);
        }

        resource.shmem_offset = Some(offset);
        // Access flags not a part of the virtio-gpu spec.
        Ok(OkMapInfo {
            map_info: map_info & RUTABAGA_MAP_CACHE_MASK,
        })
    }

    /// Uses the hypervisor to unmap the blob resource.
    #[cfg(target_os = "linux")]
    pub fn resource_unmap_blob(
        &mut self,
        resource_id: u32,
        shm_region: &VirtioShmRegion,
    ) -> VirtioGpuResult {
        let resource = self
            .resources
            .get_mut(&resource_id)
            .ok_or(ErrInvalidResourceId)?;

        // The guest unmaps a blob it asked to map even when the mapping
        // failed, and there's nothing in the window to take back.
        let Some(shmem_offset) = resource.shmem_offset else {
            return Ok(OkNoData);
        };

        let addr = shm_region.host_addr + shmem_offset;

        let ret = unsafe {
            libc::mmap(
                addr as *mut libc::c_void,
                resource.size as usize,
                libc::PROT_NONE,
                libc::MAP_ANONYMOUS | libc::MAP_PRIVATE | libc::MAP_FIXED,
                -1,
                0_i64,
            )
        };
        if ret == libc::MAP_FAILED {
            error!("failed to unmap blob resource");
            return Err(ErrUnspec);
        }

        resource.shmem_offset = None;

        Ok(OkNoData)
    }
    #[cfg(target_os = "macos")]
    pub fn resource_unmap_blob(
        &mut self,
        resource_id: u32,
        shm_region: &VirtioShmRegion,
    ) -> VirtioGpuResult {
        let resource = self
            .resources
            .get_mut(&resource_id)
            .ok_or(ErrInvalidResourceId)?;

        debug!("resource_unmap_blob");
        // The guest unmaps a blob it asked to map even when the mapping
        // failed, and there's nothing in the window to take back.
        let Some(shmem_offset) = resource.shmem_offset else {
            return Ok(OkNoData);
        };

        let guest_addr = shm_region.guest_addr + shmem_offset;
        debug!(
            "unmapping: guest_addr={:x}, size={}",
            guest_addr, resource.size
        );

        let (reply_sender, reply_receiver) = unbounded();
        self.map_sender
            .send(WorkerMessage::GpuRemoveMapping(
                reply_sender,
                guest_addr,
                resource.size,
            ))
            .unwrap();
        if !reply_receiver.recv().unwrap() {
            return Err(ErrUnspec);
        }

        resource.shmem_offset = None;

        Ok(OkNoData)
    }
}

// A guest-controlled `offset` that wraps `offset + size` or `base + offset` would
// otherwise pass the size guard and place the mmap(MAP_FIXED) out of bounds.
fn checked_blob_map_addr(base: u64, offset: u64, size: u64, shm_size: u64) -> Option<u64> {
    if offset.checked_add(size)? > shm_size {
        return None;
    }
    base.checked_add(offset)
}

#[cfg(test)]
mod test {
    use crate::virtio::gpu::protocol::VIRTIO_GPU_MAX_SCANOUTS;

    #[cfg(target_os = "linux")]
    #[test]
    fn rutabaga_paths_follow_capset_selection() {
        use super::{CrossDomainChannel, GpuBackendConfig, GpuError};
        use rutabaga_gfx::{
            RUTABAGA_CAPSET_CROSS_DOMAIN, RUTABAGA_PATH_TYPE_GPU, RUTABAGA_PATH_TYPE_WAYLAND,
        };
        use std::path::PathBuf;

        let mut config = GpuBackendConfig::default();
        let wayland = CrossDomainChannel::Wayland;
        assert!(matches!(
            config.set_cross_domain_channel_path(wayland, Some("/run/wayland-0".into())),
            Err(GpuError::CrossDomainRequired)
        ));
        assert!(matches!(
            config.set_cross_domain_channel_from_env(CrossDomainChannel::DbusSystem),
            Err(GpuError::CrossDomainRequired)
        ));
        config.set_cross_domain_channel_path(wayland, None).unwrap();
        assert!(config.rutabaga_paths().is_none());

        let render_node = PathBuf::from("/dev/dri/renderD128");
        config
            .set_drm_render_node(Some(render_node.clone()))
            .unwrap();
        let paths = config.rutabaga_paths().unwrap();
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].path_type, RUTABAGA_PATH_TYPE_GPU);
        assert_eq!(paths[0].path, render_node);
        config.set_drm_render_node(None).unwrap();
        assert!(config.rutabaga_paths().is_none());

        let mut config = GpuBackendConfig::new(1 << RUTABAGA_CAPSET_CROSS_DOMAIN);
        let wayland_socket = PathBuf::from("/run/wayland-1");
        config
            .set_cross_domain_channel_path(wayland, Some("/run/wayland-0".into()))
            .unwrap();
        config
            .set_cross_domain_channel_path(wayland, Some(wayland_socket.clone()))
            .unwrap();
        assert!(matches!(
            config.set_drm_render_node(Some(render_node)),
            Err(GpuError::DrmRenderNodeWithCrossDomain)
        ));
        config.set_drm_render_node(None).unwrap();

        let paths = config.rutabaga_paths().unwrap();
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].path_type, RUTABAGA_PATH_TYPE_WAYLAND);
        assert_eq!(paths[0].path, wayland_socket);

        config
            .set_cross_domain_channel_path(wayland, Some(PathBuf::new()))
            .unwrap();
        assert!(config.rutabaga_paths().is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unsupported_discovery_keeps_configured_path() {
        use super::{CrossDomainChannel, GpuBackendConfig, GpuError};
        use rutabaga_gfx::{RUTABAGA_CAPSET_CROSS_DOMAIN, RUTABAGA_PATH_TYPE_DBUS_SYSTEM};
        use std::path::PathBuf;

        let mut config = GpuBackendConfig::new(1 << RUTABAGA_CAPSET_CROSS_DOMAIN);
        let channel = CrossDomainChannel::DbusSystem;
        let socket = PathBuf::from("/run/dbus/system_bus_socket");
        config
            .set_cross_domain_channel_path(channel, Some(socket.clone()))
            .unwrap();
        assert!(matches!(
            config.set_cross_domain_channel_from_env(channel),
            Err(GpuError::CrossDomainPathUnavailable)
        ));
        let paths = config.rutabaga_paths().unwrap();
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].path_type, RUTABAGA_PATH_TYPE_DBUS_SYSTEM);
        assert_eq!(paths[0].path, socket);
    }

    #[test]
    fn checked_blob_map_addr_rejects_out_of_range_and_wrapping_offsets() {
        use super::checked_blob_map_addr;

        let base = 0x1_0000_u64;
        let shm = 0x1_0000_u64;

        assert_eq!(
            checked_blob_map_addr(base, 0x1000, 0x2000, shm),
            Some(base + 0x1000)
        );
        assert_eq!(checked_blob_map_addr(base, 0, shm, shm), Some(base));
        assert!(checked_blob_map_addr(base, shm, 1, shm).is_none());

        let size = 0x1000_u64;
        let wrapping_offset = u64::MAX - size + 1;
        assert!(wrapping_offset.wrapping_add(size) <= shm);
        assert!(checked_blob_map_addr(base, wrapping_offset, size, shm).is_none());

        assert!(checked_blob_map_addr(u64::MAX - 5, 10, 0, u64::MAX).is_none());
    }

    #[test]
    fn test_virtio_gpu_associated_scanouts() {
        use super::AssociatedScanouts;

        let mut scanouts = AssociatedScanouts::default();

        assert!(!scanouts.has_any_enabled());
        assert_eq!(scanouts.iter_enabled().next(), None);

        scanouts.enable(1);
        assert!(scanouts.has_any_enabled());
        scanouts.disable(1);
        assert!(!scanouts.has_any_enabled());

        (0..VIRTIO_GPU_MAX_SCANOUTS).for_each(|scanout| scanouts.enable(scanout));
        assert!(scanouts.has_any_enabled());
        assert_eq!(
            scanouts.iter_enabled().collect::<Vec<u32>>(),
            (0..VIRTIO_GPU_MAX_SCANOUTS).collect::<Vec<u32>>()
        );

        (0..VIRTIO_GPU_MAX_SCANOUTS)
            .filter(|&i| i % 2 == 0)
            .for_each(|scanout| scanouts.disable(scanout));
        assert_eq!(
            scanouts.iter_enabled().collect::<Vec<u32>>(),
            (1..VIRTIO_GPU_MAX_SCANOUTS)
                .step_by(2)
                .collect::<Vec<u32>>()
        );

        (0..VIRTIO_GPU_MAX_SCANOUTS)
            .filter(|&i| i % 2 != 0)
            .for_each(|scanout| scanouts.disable(scanout));
        assert!(!scanouts.has_any_enabled());
    }

    #[test]
    fn test_read_2d_resource_larger_than_scanout() {
        use super::{VirtioGpu, VirtioGpuResource, VirtioGpuScanout};
        use rutabaga_gfx::{
            RUTABAGA_PIPE_BIND_RENDER_TARGET, RUTABAGA_PIPE_TEXTURE_2D, ResourceCreate3D,
            RutabagaBuilder, RutabagaComponentType, RutabagaFenceHandler, RutabagaIovec,
            Transfer3D,
        };

        let mut rutabaga = RutabagaBuilder::new(0, RutabagaFenceHandler::new(|_| {}))
            .set_default_component(RutabagaComponentType::Rutabaga2D)
            .build()
            .unwrap();
        let (width, height) = (4, 2);
        rutabaga
            .resource_create_3d(
                1,
                ResourceCreate3D {
                    target: RUTABAGA_PIPE_TEXTURE_2D,
                    format: 0,
                    bind: RUTABAGA_PIPE_BIND_RENDER_TARGET,
                    width,
                    height,
                    depth: 1,
                    array_size: 1,
                    last_level: 0,
                    nr_samples: 0,
                    flags: 0,
                },
            )
            .unwrap();
        let mut guest: Vec<u8> = (0..width * height * 4).map(|b| b as u8).collect();
        rutabaga
            .attach_backing(
                1,
                vec![RutabagaIovec {
                    base: guest.as_mut_ptr().cast(),
                    len: guest.len(),
                }],
            )
            .unwrap();
        rutabaga
            .transfer_write(0, 1, Transfer3D::new_2d(0, 0, width, height, 0), None)
            .unwrap();

        let resource = VirtioGpuResource::new(1, width, height, None, 0);
        let scanout = VirtioGpuScanout {
            resource_id: 1,
            width: 2,
            height: 2,
        };
        let mut frame = [0u8; 2 * 2 * 4];
        VirtioGpu::<crate::display::NoopDisplay>::read_2d_resource(
            &mut rutabaga,
            resource,
            &scanout,
            &mut frame,
        )
        .unwrap();

        let row = |y: usize| &guest[y * 4 * 4..][..2 * 4];
        assert_eq!(frame[..2 * 4], *row(0));
        assert_eq!(frame[2 * 4..], *row(1));
    }
}
