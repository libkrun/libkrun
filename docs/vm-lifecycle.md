# VM Lifecycle

In libkrun 2.0, the VM lifecycle is structured around explicit configuration objects: **Payload**, **MmioDeviceManager**, **FsOverlay**, **krun_init_blob::Config**, and **VmmBuilder**.

---

## Lifecycle Overview

1. **Payload Definition**: Configure the boot source (`load_krunfw`, `load_external`, `load_firmware`, `nitro_enclave`, `load_krunfw_tee`, ...).
2. If you are using krun-init, construct `krun_init_blob::Config` (args, env, rlimits, workdir, OCI spec) and apply it to an `FsOverlay`.
3. **Device Setup**: Populate `MmioDeviceManager` with devices (`ConsoleDevice`, `FsDevice`, `NetDevice`, `BlockDevice`, `VsockDevice`, etc.).
4. **VMM Assembly**: Configure `VmmBuilder` (vCPUs, RAM size, payload, MMIO devices, irqchip).
5. **Execution & Control**: Build `Vmm` and call `vmm.run_and_exit()` (or manage via `VmmHandle`).

---

## 1. Payload

The `Payload` specifies what kernel or firmware image the VM boots into:

- **`Payload::load_krunfw()`** (C API: `krun_payload_load_krunfw`): Boots using the kernel bundled via `libkrunfw`.
- **`Payload::load_external(kernel_path, format, initrd_path, cmdline)`** (C API: `krun_payload_load_external`): Boots a kernel from a host path. `format` is a `KernelFormat` and `initrd_path` is an `Option<&Path>`.
- **`Payload::load_firmware(path, cmdline)`** (C API: `krun_payload_load_firmware`): Boots UEFI firmware (e.g. OVMF / EDK2).
- **`Payload::nitro_enclave(...)`**: Boots an AWS Nitro Enclave image.

## 2. Guest Init & Filesystem Overlay

When running container or process-isolation workloads:
1. Create an `FsOverlay` (C API: `krun_fs_overlay_new()`).
2. Build a `krun_init_blob::Config` using `krun_init_blob::Builder` (or `Builder::from_oci_json()`). The C API represents it with a `KrunInitConfig` handle.
3. Call `config.apply(&mut overlay, &mut payload)` (C API: `krun_init_config_apply()`).
   - Injects the compiled `init.krun` binary into `/init.krun`.
   - Injects `.krun_config` containing argv, env, rlimits, mounts, etc.
   - Appends `init=/init.krun` to the kernel command line in `Payload`.
4. Attach `FsOverlay` to the root `FsDevice` (C API: `krun_fs_device_set_overlay()`).

## 3. Devices & MMIO Device Manager

Create an `MmioDeviceManager` with `MmioDeviceManager::new()` (C API: `krun_mmio_device_manager_new()`). Construct devices individually, then add them with `MmioDeviceManager::add()` (C API: `krun_mmio_device_manager_add()`):

- **Console**: `ConsoleBuilder` configures standard or multiport virtio-console streams.
- **Filesystem**: `FsDevice` exposes host directories via virtiofs with optional overlays.
  Call `set_cache_policy()` before attaching it to select `CachePolicy::Auto` (the default),
  `Never`, `Always` or `KeepUnchanged`. Use `Never` for files modified outside the guest; reserve
  `Always` for directories accessed exclusively through this filesystem. `KeepUnchanged` is `Auto`
  that keeps cached data while the host file's mtime, ctime and size stay the same, so it misses
  writes through a host shared mapping until they are flushed.
  `set_cache_timeouts()` sets how long lookups and attributes are cached (5000 ms by
  default); use 0 for directories the host modifies while the guest uses them.
  On Windows hosts, `PermissionSemantics::LinuxComplete` stores each entry's Linux owner
  and mode in the `$LXUID`, `$LXGID` and `$LXMOD` extended attributes, the format WSL
  uses for DrvFs metadata, and its other xattrs packed together in `$KRUNXATTR`, with
  `security.capability` kept separately in `$KRUNCAP`. A security context the guest sends
  when it creates an entry is stored with its xattrs. `LinuxSimplified` stores the mode
  alone, in `$LXMOD`, and leaves ownership dynamic. The shared directory must be on a
  volume that supports NTFS extended attributes; on a volume that does not, entries have
  no stored Linux owner, mode or xattrs.
- **Network**:
  - **TSI (Transparent Socket Impersonation)**: Built into `VsockDevice` with `TsiFlags::HIJACK_INET` and port forwarding.
  - **Virtio-net**: `NetDevice` connected via Unix stream or datagram socket (e.g. to `passt` or `gvproxy`).
- **Storage**: `BlockDevice` backed by raw or qcow2 disk images.
- **Acceleration & GUI**: `GpuDevice` (Venus / native context) and `InputDevice` (mouse/keyboard).
- **vhost-user**: `VhostUserDevice` for external virtio backends (RNG, RTC, GPU, Sound, CAN, Media).
- **Utilities**: `RngDevice` (virtio-rng) and `BalloonDevice` (virtio-balloon page reporting).
- **RTC**: on x86_64 and aarch64 Linux/KVM, add `RtcDevice::new()?` to the device manager to
  enable virtio-rtc. It offers a UTC clock with an alarm, a TAI clock and a
  monotonic clock, which a compatible guest driver exposes as PTP clocks and
  an RTC. Cross-timestamping is not supported. Adding this device suppresses
  the legacy PL031 RTC on aarch64. Without it, the legacy RTC remains in use.
  On x86_64/Linux, CMOS only supplies memory configuration and remains present.
  On riscv64, which has no legacy RTC, the VMM adds virtio-rtc implicitly unless
  an RTC device is already supplied through the device manager.

```rust
let mut devices = MmioDeviceManager::new();
devices.add(RtcDevice::new()?);
```

The C API provides `krun_rtc_device_new()`; pass its handle to
`krun_mmio_device_manager_add()` or `krun_pci_device_manager_add()`.
The caller must ensure its guest kernel supports virtio-rtc before enabling it.

## 4. VMM Builder

`VmmBuilder` (C API: `krun_vmm_builder_new()`) combines all configuration components:

- `vcpus(count)`: Number of virtual CPUs.
- `ram_mib(size_mib)`: Guest physical memory size in MiB.
- `payload(payload)`: The configured boot payload.
- `devices(device_manager)`: The registered MMIO devices.
- `split_irqchip(enabled)`: Configures interrupt controller mode on x86_64.
- `invariant_tsc(enabled)`: Exposes the host's invariant TSC capability to x86_64
  guests when supported by KVM or WHP. Disabled by default, allowing Linux guests
  to prefer a paravirtual clock. Opt in with `invariant_tsc(true)?` (C API:
  `krun_vmm_builder_invariant_tsc()`) to allow the guest to select TSC as its
  clocksource. This controls CPUID.80000007H:EDX[8]; it does not stop the TSC
  during a VM pause. Enabling it on other architectures returns `ConfigurationError`.

## 5. Execution & Control

Building the `VmmBuilder` produces a `Vmm` instance:

- **Foreground Execution**. Building a microVM starts its vCPUs.
  Run the event loop with `vmm.run_and_exit()` in Rust or `krun_vmm_run_and_exit(vmm, &err)` in C.
  Guest shutdown exits the host process with the guest's exit status.
  A fatal event loop error runs the VM's exit observers and exits the host process with status 1, even if the guest already reported an exit status.
  `vmm.run_and_exit()` returns a `StartError` only if the VM fails to start, for example when launching a Nitro enclave.
- **Background Control**. Call `vmm.handle()` (`krun_vmm_handle` in C) on the built `Vmm` before `vmm.run_and_exit()` consumes it, then move the `VmmHandle` to another thread.
  Pause and resume are supported on macOS and Linux, except for SEV and TDX guests and with a split irqchip, where they return `VmControlError::Unsupported`.
  A successful call queues the request for asynchronous processing, and the VMM logs any execution failures.
  Requests return `VmControlError::Disconnected` after the VMM is dropped or its event loop fails.
  The guest's clock is held while paused. On x86_64 Linux this applies to kvmclock, so a guest timing with the TSC sees the pause.
  Shutdown is supported on aarch64 macOS when `VmmBuilder::shutdown_support(true)` was enabled, and returns `VmControlError::Unsupported` elsewhere.
