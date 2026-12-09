pub mod device_builders;
pub mod error;
pub mod logging;
pub mod payload;
pub mod vmm_builder;

#[cfg(feature = "ffi")]
pub(crate) use ffier::export_bitflags;

#[cfg(not(feature = "ffi"))]
#[allow(unused_macros)]
macro_rules! export_bitflags {
    ($(#[cfg($($cfg:tt)*)])? bitflags::bitflags! { $($body:tt)* }) => {
        $(#[cfg($($cfg)*)])?
        bitflags::bitflags! { $($body)* }
    };
}
#[cfg(not(feature = "ffi"))]
pub(crate) use export_bitflags;

#[cfg(feature = "aws-nitro")]
pub use crate::NitroConfig;
#[cfg(not(feature = "tee"))]
pub use device_builders::BalloonDevice;
#[cfg(feature = "blk")]
pub use device_builders::BlockDevice;
#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
pub use device_builders::CachePolicy;
#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
pub use device_builders::FsDevice;
#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
pub use device_builders::FsOverlay;
#[cfg(all(unix, feature = "input"))]
pub use device_builders::InputDevice;
#[cfg(feature = "net")]
pub use device_builders::NetDevice;
#[cfg(feature = "net")]
pub use device_builders::NetFlags;
#[cfg(all(
    target_arch = "x86_64",
    any(target_os = "linux", target_os = "windows")
))]
pub use device_builders::PciDeviceManager;
#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
pub use device_builders::PermissionSemantics;
#[cfg(not(feature = "tee"))]
pub use device_builders::RngDevice;
#[cfg(target_os = "linux")]
pub use device_builders::RtcDevice;
#[cfg(all(feature = "vhost-user", target_os = "linux"))]
pub use device_builders::VhostUserDevice;
pub use device_builders::{
    AttachContext, AttachDevice, DeviceManager, DeviceRequirements, MmioDeviceManager,
    ResolvedShmRegion, TsiFlags, VsockDevice,
};
pub use device_builders::{ConsoleBuilder, ConsoleDevice, TermSize};
#[cfg(feature = "gpu")]
pub use device_builders::{GpuCapset, GpuDevice};
#[cfg(all(feature = "gpu", target_os = "linux"))]
pub use devices::virtio::CrossDomainChannel;
#[cfg(not(feature = "tee"))]
pub use devices::virtio::balloon::FreePageReportingMode;
#[cfg(feature = "blk")]
pub use devices::virtio::block::{DiskFormat, SyncMode};
pub use error::{
    ConfigurationError, ConflictDetails, InvalidArgDetails, LogError, PayloadError, StartError,
    VmControlError,
};
pub use logging::{LogLevel, LogOptions, LogStyle, init_log};
pub use payload::{KernelFormat, Payload};
pub use vmm_builder::{Vmm, VmmBuilder, VmmHandle, check_nested_virt};

#[cfg(feature = "net")]
pub use devices::virtio::net::device::VirtioNetBackend;
pub use devices::virtio::port_io;

// Compiled whenever the FFI bridge is built, because the callback vocabulary
// is part of the exported C ABI; `input` additionally builds the device.
// Workaround for the pinned ffier: defaulted trait methods bake
// `$crate::__ffier_default_<Trait>_<method>` into the vtable mapping, and
// `$crate` resolves at this registration site rather than in the crate that
// owns the helpers. See ffier task `cross-crate-default-methods.md`; drop this
// block once that lands.
#[cfg(feature = "ffi")]
pub use krun_display::{
    __ffier_default_DisplayBackend_configure_scanout_dmabuf,
    __ffier_default_DisplayBackend_discard_frame, __ffier_default_DisplayBackend_import_dmabuf,
    __ffier_default_DisplayBackend_present_dmabuf, __ffier_default_DisplayBackend_unref_dmabuf,
};

// Compiled whenever the FFI bridge is built, because the callback vocabulary
// is part of the exported C ABI; `gpu`/`vhost-user` additionally build the
// devices.
#[cfg(any(feature = "gpu", feature = "vhost-user", feature = "ffi"))]
pub use krun_display::{
    DisplayBackend, DisplayBackendError, DisplayBackendFactory, DisplayInfoWriter, DmabufExport,
    DmabufPlane, Rect, ResourceFormat,
};

#[cfg(any(feature = "input", feature = "ffi"))]
pub use krun_input::InputBackendError;
// Input devices are not supported on Windows.
#[cfg(all(unix, any(feature = "input", feature = "ffi")))]
pub use krun_input::{
    InputAbsInfo, InputDeviceIds, InputEvent, InputEventType, InputEventsImpl, InputQueryConfig,
};

// Register the local re-exports so the pinned ffier can collect metadata even
// when the input traits are unavailable.
#[cfg(feature = "ffi")]
#[doc(hidden)]
pub use krun_input::{__ffier_meta_InputEventsImpl, __ffier_meta_InputQueryConfig};

#[cfg(feature = "ffi")]
ffier::library_definition!("krun", library_tag = 1,
    primitives_prefix = "krun",
    // Tag 1 belonged to the former catch-all VmmError. Tags 19 and 22 belonged
    // to DisplayInfoBuilder and the DisplayBackend wrapper.
    crate::api::error::ConfigurationError = 32,
    crate::api::error::PayloadError = 33,
    crate::api::error::StartError = 34,
    crate::api::error::VmControlError = 35,
    crate::api::error::LogError = 36,
    crate::api::device_builders::MmioDeviceManager<'_> = 2,
    #[cfg(all(target_arch = "x86_64", any(target_os = "linux", target_os = "windows")))]
    crate::api::device_builders::PciDeviceManager<'_> = 25,
    trait crate::api::device_builders::DeviceManager = 26,
    crate::api::device_builders::DeviceManager
        for crate::api::device_builders::MmioDeviceManager,
    #[cfg(all(target_arch = "x86_64", any(target_os = "linux", target_os = "windows")))]
    crate::api::device_builders::DeviceManager
        for crate::api::device_builders::PciDeviceManager,
    #[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
    crate::api::device_builders::FsDevice<'_> = 3,
    crate::api::device_builders::ConsoleDevice<'_> = 4,
    crate::api::device_builders::ConsoleBuilder<'_> = 5,
    value crate::api::device_builders::TermSize,
    #[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
    crate::api::device_builders::FsOverlay<'_> = 6,
    crate::api::payload::Payload = 8,
    #[cfg(feature = "aws-nitro")]
    crate::NitroConfig = 9,
    crate::api::vmm_builder::VmmBuilder<'_> = 10,
    crate::api::vmm_builder::Vmm<'_> = 11,
    crate::api::vmm_builder::VmmHandle = 21,
    #[cfg(not(feature = "tee"))]
    crate::api::device_builders::BalloonDevice = 14,
    #[cfg(not(feature = "tee"))]
    crate::api::device_builders::RngDevice = 15,
    #[cfg(target_os = "linux")]
    crate::api::device_builders::RtcDevice = 27,
    #[cfg(target_os = "linux")]
    crate::api::device_builders::AttachDevice for crate::api::device_builders::RtcDevice,
    #[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
    crate::api::device_builders::AttachDevice for crate::api::device_builders::FsDevice,
    crate::api::device_builders::AttachDevice for crate::api::device_builders::ConsoleDevice,
    crate::api::device_builders::VsockDevice = 16,
    #[cfg(feature = "blk")]
    crate::api::device_builders::BlockDevice = 17,
    #[cfg(feature = "blk")]
    crate::api::device_builders::AttachDevice for crate::api::device_builders::BlockDevice,
    #[cfg(feature = "net")]
    crate::api::device_builders::NetDevice = 18,
    #[cfg(feature = "net")]
    crate::api::device_builders::AttachDevice for crate::api::device_builders::NetDevice,
    #[cfg(all(feature = "vhost-user", target_os = "linux"))]
    crate::api::device_builders::VhostUserDevice = 20,
    #[cfg(feature = "gpu")]
    crate::api::device_builders::GpuDevice = 23,
    #[cfg(feature = "gpu")]
    crate::api::device_builders::AttachDevice for crate::api::device_builders::GpuDevice,
    #[cfg(all(unix, feature = "input"))]
    crate::api::device_builders::InputDevice = 24,
    #[cfg(all(unix, feature = "input"))]
    crate::api::device_builders::AttachDevice
        for crate::api::device_builders::InputDevice,
    #[cfg(all(feature = "vhost-user", target_os = "linux"))]
    crate::api::device_builders::AttachDevice for crate::api::device_builders::VhostUserDevice,
    #[cfg(not(feature = "tee"))]
    crate::api::device_builders::AttachDevice for crate::api::device_builders::BalloonDevice,
    #[cfg(not(feature = "tee"))]
    crate::api::device_builders::AttachDevice for crate::api::device_builders::RngDevice,
    crate::api::device_builders::AttachDevice for crate::api::device_builders::VsockDevice,
    // The display callback vocabulary is part of the C ABI whenever the bridge
    // is built, independent of whether the GPU or vhost-user devices are
    // compiled in.
    krun_display::DisplayBackendError = 37,
    Error for krun_display::DisplayBackendError,
    trait krun_display::DisplayBackendFactory = 38,
    trait krun_display::DisplayBackend = 39,
    value krun_display::Rect,
    value krun_display::DmabufPlane,
    value krun_display::DmabufExport,
    enum krun_display::ResourceFormat,
    krun_display::DisplayInfoWriter<'_> = 40,
    // On Unix, the ABI includes the input callbacks even without the device.
    krun_input::InputBackendError = 29,
    Error for krun_input::InputBackendError,
    #[cfg(unix)]
    trait crate::api::InputQueryConfig = 30,
    #[cfg(unix)]
    trait crate::api::InputEventsImpl = 31,
    #[cfg(unix)]
    value krun_input::InputEvent,
    #[cfg(unix)]
    value krun_input::InputDeviceIds,
    #[cfg(unix)]
    value krun_input::InputAbsInfo,
    #[cfg(unix)]
    enum krun_input::InputEventType,
    trait crate::api::device_builders::AttachDevice = 28,
    trait ffier_builtins::PushStr = 12,
    trait ffier_builtins::Error = 13,
    Error for crate::api::error::ConfigurationError,
    Error for crate::api::error::PayloadError,
    Error for crate::api::error::StartError,
    Error for crate::api::error::VmControlError,
    Error for crate::api::error::LogError,
    enum crate::vmm::vmm_config::external_kernel::KernelFormat,
    #[cfg(feature = "blk")]
    enum devices::virtio::block::DiskFormat,
    #[cfg(feature = "blk")]
    enum devices::virtio::block::SyncMode,
    #[cfg(all(feature = "gpu", target_os = "linux"))]
    enum devices::virtio::CrossDomainChannel,
    #[cfg(not(feature = "tee"))]
    enum devices::virtio::balloon::FreePageReportingMode,
    enum crate::api::logging::LogLevel,
    enum crate::api::logging::LogStyle,
    #[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
    enum devices::virtio::fs::PermissionSemantics,
    #[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
    enum devices::virtio::fs::CachePolicy,
    fn crate::api::logging::init_log_fn::init_log,
    fn crate::api::vmm_builder::check_nested_virt,
    bitflags crate::api::logging::LogOptions,
    bitflags crate::api::device_builders::TsiFlags,
    #[cfg(feature = "net")]
    bitflags crate::api::device_builders::NetFlags,
    #[cfg(feature = "gpu")]
    bitflags crate::api::device_builders::GpuCapset,
);
