#![cfg(unix)]

use ffier_rt::{FFIER_RESULT_SUCCESS, FfierMutBytes, FfierResult, IntoC};
use libkrun_via_cdylib::{
    self as krun, DisplayBackend, DisplayBackendError, DisplayBackendFactory, DisplayInfoWriter,
    GpuCapset, GpuDevice, Rect, ResourceFormat,
};
use libloading::os::unix::{Library, RTLD_GLOBAL, RTLD_NOW};
use std::ffi::c_void;
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

static LIBRARY: OnceLock<Library> = OnceLock::new();

/// A backend that fills frames with a recognisable pattern and counts calls.
struct Backend {
    pixels: Vec<u8>,
    frame_allocated: bool,
    presented: usize,
    discarded: usize,
}

impl Backend {
    fn new(width: u32, height: u32) -> Self {
        Self {
            pixels: vec![0; width as usize * height as usize * 4],
            frame_allocated: false,
            presented: 0,
            discarded: 0,
        }
    }
}

impl DisplayBackend for Backend {
    fn display_info(
        &mut self,
        index: u32,
        mut info: DisplayInfoWriter<'_>,
    ) -> Result<(), DisplayBackendError> {
        assert_eq!(index, 0);
        info.size(2, 2);
        Ok(())
    }

    fn configure_scanout(
        &mut self,
        scanout_id: u32,
        _display_width: u32,
        _display_height: u32,
        width: u32,
        height: u32,
        format: ResourceFormat,
    ) -> Result<(), DisplayBackendError> {
        assert_eq!(scanout_id, 0);
        assert_eq!(format, ResourceFormat::BlueGreenRedPad);
        self.pixels = vec![0; width as usize * height as usize * 4];
        Ok(())
    }

    fn disable_scanout(&mut self, scanout_id: u32) -> Result<(), DisplayBackendError> {
        assert_eq!(scanout_id, 0);
        Ok(())
    }

    fn alloc_frame(&mut self, scanout_id: u32) -> Result<u32, DisplayBackendError> {
        assert_eq!(scanout_id, 0);
        if self.frame_allocated {
            return Err(DisplayBackendError::OutOfBuffers);
        }
        self.frame_allocated = true;
        Ok(7)
    }

    fn frame_buffer(&mut self, frame_id: u32) -> Result<&mut [u8], DisplayBackendError> {
        assert_eq!(frame_id, 7);
        assert!(self.frame_allocated);
        Ok(self.pixels.as_mut_slice())
    }

    fn present_frame(
        &mut self,
        scanout_id: u32,
        frame_id: u32,
        damage_area: Option<&Rect>,
    ) -> Result<(), DisplayBackendError> {
        assert_eq!(scanout_id, 0);
        assert_eq!(frame_id, 7);
        assert!(damage_area.is_some_and(|r| r.width == 2 && r.height == 2));
        assert!(self.frame_allocated);
        self.frame_allocated = false;
        self.presented += 1;
        Ok(())
    }

    fn discard_frame(&mut self, frame_id: u32) {
        assert_eq!(frame_id, 7);
        assert!(self.frame_allocated);
        self.frame_allocated = false;
        self.discarded += 1;
    }
}

/// The factory must survive being moved into the library and be dropped there.
struct Factory {
    width: u32,
    height: u32,
    created: Arc<AtomicUsize>,
    dropped: Arc<AtomicUsize>,
}

impl DisplayBackendFactory for Factory {
    type Instance = Backend;

    fn display_count(&self) -> u32 {
        1
    }

    fn create(&mut self) -> Result<Backend, DisplayBackendError> {
        self.created.fetch_add(1, Ordering::SeqCst);
        Ok(Backend::new(self.width, self.height))
    }
}

impl Drop for Factory {
    fn drop(&mut self) {
        self.dropped.fetch_add(1, Ordering::SeqCst);
    }
}

type Error = *mut *mut c_void;
type Repr<T> = krun::ffi::__FfierCRepr<T>;
type ConfigureScanout =
    unsafe extern "C" fn(*mut c_void, u32, u32, u32, u32, u32, u32, Error) -> FfierResult;
type AllocFrame = unsafe extern "C" fn(*mut c_void, u32, *mut u32, Error) -> FfierResult;
type FrameBuffer = unsafe extern "C" fn(*mut c_void, u32, *mut FfierMutBytes, Error) -> FfierResult;
type PresentFrame =
    unsafe extern "C" fn(*mut c_void, u32, u32, *const Repr<Rect>, Error) -> FfierResult;
type DiscardFrame = unsafe extern "C" fn(*mut c_void, u32);

#[test]
#[ignore = "requires libkrun built with FFI=1 GPU=1; set KRUN_DISPLAY_TEST_LIBRARY to override its path"]
fn generated_callbacks_cross_the_native_display_abi() {
    let library = LIBRARY.get_or_init(|| {
        let path = std::env::var_os("KRUN_DISPLAY_TEST_LIBRARY")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("../../target/debug")
                    .join(if cfg!(target_os = "macos") {
                        "libkrun.dylib"
                    } else {
                        "libkrun.so"
                    })
            });
        unsafe { Library::open(Some(&path), RTLD_NOW | RTLD_GLOBAL) }
            .unwrap_or_else(|error| panic!("failed to load {}: {error}", path.display()))
    });
    krun::ffier::require(&[
        krun::ffier::Symbol::KrunErrorNew,
        krun::ffier::Symbol::KrunErrorDestroy,
        krun::ffier::Symbol::KrunDisplayBackendFactoryDestroy,
        krun::ffier::Symbol::KrunDisplayBackendDestroy,
        krun::ffier::Symbol::KrunGpuDeviceNew,
        krun::ffier::Symbol::KrunGpuDeviceSetDisplayBackend,
        krun::ffier::Symbol::KrunGpuDeviceDestroy,
    ])
    .unwrap();

    // `set_display_backend` hands the factory to the library across the C ABI,
    // which is the path a real embedder takes. The library drops it once, with
    // the device; nothing creates an instance before the VM starts.
    let created = Arc::new(AtomicUsize::new(0));
    let dropped = Arc::new(AtomicUsize::new(0));
    let mut gpu = GpuDevice::new(GpuCapset::empty()).unwrap();
    gpu.set_display_backend(Factory {
        width: 2,
        height: 2,
        created: created.clone(),
        dropped: dropped.clone(),
    });
    drop(gpu);
    assert_eq!(created.load(Ordering::SeqCst), 0);
    assert_eq!(dropped.load(Ordering::SeqCst), 1);

    // The library drives the instance through its vtable; call the same
    // dispatch functions the GPU device's worker reaches.
    let configure =
        unsafe { library.get::<ConfigureScanout>(b"krun_display_backend_configure_scanout\0") }
            .unwrap();
    let alloc =
        unsafe { library.get::<AllocFrame>(b"krun_display_backend_alloc_frame\0") }.unwrap();
    let buffer =
        unsafe { library.get::<FrameBuffer>(b"krun_display_backend_frame_buffer\0") }.unwrap();
    let present =
        unsafe { library.get::<PresentFrame>(b"krun_display_backend_present_frame\0") }.unwrap();
    let discard =
        unsafe { library.get::<DiscardFrame>(b"krun_display_backend_discard_frame\0") }.unwrap();

    let backend = Backend::new(2, 2).__into_callback_handle();
    let handle = backend.as_raw();
    let mut error = ptr::null_mut();
    let format = ResourceFormat::BlueGreenRedPad as u32;
    let status = unsafe { configure(handle, 0, 2, 2, 2, 2, format, &mut error) };
    assert_eq!(status, FFIER_RESULT_SUCCESS);

    let mut frame_id = 0;
    assert_eq!(
        unsafe { alloc(handle, 0, &mut frame_id, &mut error) },
        FFIER_RESULT_SUCCESS
    );
    assert_eq!(frame_id, 7);
    let mut pixels = FfierMutBytes {
        data: ptr::null_mut(),
        len: 0,
    };
    assert_eq!(
        unsafe { buffer(handle, frame_id, &mut pixels, &mut error) },
        FFIER_RESULT_SUCCESS
    );
    assert_eq!(pixels.len, 2 * 2 * 4);
    unsafe { std::slice::from_raw_parts_mut(pixels.data, pixels.len) }.fill(0x5a);
    let damage = Rect {
        x: 0,
        y: 0,
        width: 2,
        height: 2,
    }
    .into_c();
    assert_eq!(
        unsafe { present(handle, 0, frame_id, &damage, &mut error) },
        FFIER_RESULT_SUCCESS
    );

    // The release path: a frame that is never presented must be discardable.
    assert_eq!(
        unsafe { alloc(handle, 0, &mut frame_id, &mut error) },
        FFIER_RESULT_SUCCESS
    );
    unsafe { discard(handle, frame_id) };

    // A second allocation while one is outstanding is an error, not an abort.
    assert_eq!(
        unsafe { alloc(handle, 0, &mut frame_id, &mut error) },
        FFIER_RESULT_SUCCESS
    );
    let status = unsafe { alloc(handle, 0, &mut frame_id, &mut error) };
    assert_ne!(status, FFIER_RESULT_SUCCESS);
    assert!(matches!(
        unsafe { DisplayBackendError::from_ffi(status, error) },
        DisplayBackendError::OutOfBuffers
    ));
}
