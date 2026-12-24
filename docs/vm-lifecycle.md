# VM Lifecycle

In libkrun 2.0, a `VmmBuilder` combines a boot payload, devices and machine
settings into a VM. Guests using krun-init also need an init configuration.

## Porting from 1.x

The 2.0 C API replaces the numeric context ID with separate handles for the
VM builder, boot payload and devices. Rebuild your application against
[libkrun.h](../include/libkrun.h). If you use krun-init, also include
[libkrun_init.h](../include/libkrun_init.h) and link with `-lkrun_init`.

| 1.x call | 2.0 equivalent |
| --- | --- |
| `krun_create_ctx` | Create a builder with `krun_vmm_builder_new` and a device manager with `krun_mmio_device_manager_new`. |
| `krun_set_vm_config` | Set `krun_vmm_builder_vcpus` and `krun_vmm_builder_ram_mib` separately. |
| `krun_set_kernel`, `krun_set_firmware` | Use `krun_payload_load_external` or `krun_payload_load_firmware`. For the bundled kernel, call `krun_payload_load_krunfw` explicitly. |
| `krun_set_root`, `krun_add_disk` | Create a filesystem with `krun_fs_device_new` or a disk with `krun_block_device_new`. Add it to the device manager with `krun_mmio_device_manager_add`. |
| `krun_set_exec`, `krun_set_env`, `krun_set_workdir` | Use `krun_init_config_builder` to configure the process. Pass the executable as the first argument, build the configuration and apply it to the filesystem overlay and payload. |
| `krun_start_enter` | Pass the payload and devices to the VM builder, call `krun_vmm_builder_build`, then call `krun_vmm_run_and_exit`. |

Add the console and vsock devices explicitly if the guest needs them.
The [chroot_vm example](../examples/chroot_vm.c) shows the complete setup,
including how to check `KrunError` and `KrunInitError` after fallible calls.
Follow the ownership annotations in the headers. A call can consume a handle
even on failure. Keep the applied `KrunInitConfig` alive for the lifetime
of the VM because the overlay borrows its contents.

For the bundled kernel, upgrade to [libkrunfw ABI 6](building.md). If you
use TSI with an external kernel, the kernel must support TSIv4.

---

## Lifecycle Overview

1. **Payload Definition**: Configure the boot source (`load_krunfw`, `load_external`, `load_firmware`, `nitro_enclave`, `load_krunfw_tee`, ...).
2. If you are using krun-init, construct `krun_init::Config` (args, env, rlimits, workdir, OCI spec) and apply it to an `FsOverlay` and the payload.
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
2. Build a `krun_init::Config` using `krun_init::Config::builder()` or `krun_init::Builder::from_oci_json()`. The C API represents it with a `KrunInitConfig` handle.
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
  `pause()` and `resume()` queue the request for asynchronous processing, and the VMM logs any execution failures.
  `pause_wait()` and `resume_wait()` block the calling thread until the request has completed. To make other requests meanwhile, clone the handle in Rust, or call `krun_vmm_handle()` a second time in C.
  A request that does not start within their timeout is withdrawn, has no effect, and returns `VmControlError::TimedOut`.
  On Linux, a pause that fails because a vCPU does not stop leaves the VM running.
  Requests return `VmControlError::Disconnected` after the VMM is dropped or its event loop fails.
  The guest's clock is held while paused. On x86_64 Linux this applies to kvmclock, so a guest timing with the TSC sees the pause.
  Shutdown is supported on aarch64 macOS when `VmmBuilder::shutdown_support(true)` was enabled, and returns `VmControlError::Unsupported` elsewhere.
