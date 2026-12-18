# Common Workload Models & Use Cases

Over time, `libkrun`'s scope has grown from a specialized container isolation library into a versatile microVM engine supporting diverse virtualization workloads. With the 2.0 architecture, `libkrun` is designed to be fully modular, replacing monolithic VM context setup with explicit, composable primitives (`Payload`, `MmioDeviceManager`, `FsOverlay`, `krun_init_blob::Config`, and individual virtio device models).

This allows callers to combine and configure components independently. This document describes the primary use-case patterns and downstream consumers that `libkrun` actively supports. This list is **non-exhaustive** — these building blocks can be mixed and matched to suit new or custom virtualization workloads.

---

## Container Process Isolation (`crun` / Podman `krun` runtime)

Provides virtualization-based isolation for standard OCI container workloads (e.g. running containers via `podman --runtime=krun`, `crun --krun`, or OCI annotations).

- **Boot Source**: `Payload::load_krunfw()` (bundled Linux kernel provided by `libkrunfw`).
- **Guest PID 1**: Statically-linked guest binary (`init/init-binary`) embedded directly in the host crate `krun-init-blob`.
- **Configuration**: Guest parameters (argv, environment, working directory, rlimits, mounts) constructed using `krun_init_blob::Builder` or parsed directly from OCI `config.json` via `Builder::from_oci_json()`.
- **Filesystem**: Root filesystem mapped via `FsDevice` (virtiofs) with in-memory injection of the init binary (`/init.krun`) and configuration (`/.krun_config`) via `FsOverlay`.
- **Networking**: Transparent Socket Impersonation (TSI) via `VsockDevice` (zero-configuration host network sharing) or virtual network interface via `NetDevice` paired with `passt` or `gvproxy`.
- **Running-container control (Unix hosts)**: A runtime can configure `Builder::control_socket`, apply the init configuration with `Config::apply_with_vsock`, and connect with `Controller::open`. `Controller::exec_pipes` or `exec_tty` supplies the process and terminal operations needed for `podman exec` and health checks; `Controller::signal_entrypoint` supplies the workload signal needed for `podman stop`. The runtime must retain the control socket path and wire these calls into its container lifecycle. With `Builder::workload_as_pid1(true)`, a detached helper serves the channel after init execs the workload.
- **Consumers**: Podman / [`crun --krun`](https://github.com/containers/crun/blob/main/krun.1.md), `examples/chroot_vm.c`.

---

## UEFI Virtual Machines (`krunkit` / macOS Podman Machine)

Boots standard operating system disk images (e.g. Fedora CoreOS, Ubuntu, Debian) using UEFI firmware.

- **Boot Source**: `Payload::load_firmware(path, cmdline)` / `krun_payload_load_firmware` (UEFI firmware binary, such as OVMF or EDK2).
- **Guest Operating System**: Standard guest OS kernel, initrd, and init system (e.g. `systemd`) loaded directly from the disk image by EFI firmware. Neither `krun-init` nor `libkrunfw` are involved in this model.
- **Storage**: Primary OS disk attached via `BlockDevice` (raw or qcow2 format).
- **Networking**: Virtual network interface via `NetDevice` (typically connected to `gvproxy` on macOS).
- **Consumers**: [`krunkit`](https://github.com/containers/krunkit) (used by Podman machine on macOS for GPU-enabled VM virtualization).

---

## Direct Kernel Boot (External Kernel & Initramfs)

Boots user-provided host kernel binaries and optional initramfs images directly, without using `libkrunfw`.

- **Boot Source**: `Payload::load_external(kernel_path, format, initrd_path, cmdline)` / `krun_payload_load_external`.
- **Supported Formats**: ELF (`KernelFormat::Elf`), raw binary (`KernelFormat::Raw`), and compressed images (`KernelFormat::PeGz`, `ImageBz2`, `ImageGz`, or `ImageZstd`).
- **Container Runtimes (`crun`)**: `crun` supports booting custom guest kernels via OCI annotations (`run.oci.krun.kernel_path` and `run.oci.krun.initrd_path`).
- **FreeBSD Workloads**: Used by projects like `anylinuxfs` to boot upstream FreeBSD kernel images.
- **Consumers**: `crun` custom kernel workloads, `anylinuxfs`, FreeBSD integration tests, `examples/external_kernel.c`.

---

## Confidential Computing (AMD SEV & Intel TDX)

Runs microVMs with hardware-encrypted memory isolated from the host and hypervisor using AMD SEV or Intel TDX.

- **Boot Source**: `Payload::load_krunfw_tee(tee_config_path, firmware_path)` paired with `libkrunfw-sev.so` or `libkrunfw-tdx.so`.
- **Build Variants**:
  - `make SEV=1` produces `libkrun-sev.so` for AMD SEV.
  - `make TDX=1` produces `libkrun-tdx.so` for Intel TDX.
- **TEE Configuration**: A JSON file supplying hardware TEE parameters (CPU generation, platform data, and optional Key Broker Service / KBS attestation endpoint).
- **Storage**: Encrypted root and data disk images attached via `BlockDevice`.
- **Consumers**: Confidential containers in `crun`, `examples/launch-tee.c`.

---

## Parallel Storage I/O (Multiqueue Block Devices)

Multi-vCPU workloads that issue concurrent storage I/O (databases, CI runners, batch processing) can spread their requests over several virtio-blk queues instead of funneling them through a single ring and one host worker thread.

- **Configuration**: `BlockDevice::set_num_queues(n)` / `krun_block_device_set_num_queues` negotiates `VIRTIO_BLK_F_MQ`: the device offers `n` request virtqueues, each served by its own host worker thread, and the PCI transport gives each queue its own MSI-X vector so completions land on the submitting vCPU.
- **Limits & default**: values are clamped to 1..=63; the default of 1 queue preserves the previous single-queue behavior. Only guests whose drivers negotiate multiqueue (Linux since v3.17) use more than the first queue; guests such as FreeBSD `virtio_blk(4)` keep working through queue 0.
- **Design**: [`virtio-blk-multiqueue.md`](virtio-blk-multiqueue.md).

---

## AWS Nitro Enclaves

AWS Nitro Enclaves do not allow virtual devices to be controlled by the VMM (there is no virtio-net, virtio-block, or virtio-fs). The only available interface is the provided built-in vsock device. Because the architecture is so different, this uses a completely separate init implementation.

- **Boot Source**: `Payload::nitro_enclave(config)` compiled with `make AWS_NITRO=1` (produces `libkrun-awsnitro.so`).
- **Guest PID 1**: Dedicated enclave init located in `init/aws-nitro/` (separate from the standard `init-binary` / `init-blob` workflow).
- **Communication**: Interacts with the parent EC2 host exclusively over `AF_VSOCK`.
- **Consumers**: `krun` / `podman` Nitro Enclave workloads, `examples/nitro.c`.

---

## 4K-Page Workloads & Wayland GPU Passthrough (`muvm`)

The Linux kernel does not support mixed page sizes within a single kernel instance. On 16 KiB-page hosts (such as Apple Silicon running Asahi Linux), x86 emulators like **FEX-Emu** cannot run binaries that require 4 KiB memory page semantics.

`libkrun` solves this by running a 4 KiB-page guest Linux kernel inside a lightweight microVM where FEX-Emu executes, while providing hardware-accelerated graphics:

- **Graphics & Display**: `GpuDevice` provides 3D acceleration via virglrenderer (DRM native-context) paired with host Wayland socket forwarding (e.g. via `sommelier`).
- **Filesystem**: Host filesystem shared into the guest via `FsDevice` (virtiofs).
- **Consumers**: [`muvm`](https://github.com/AsahiLinux/muvm).

On Linux, include `CROSS_DOMAIN` in the GPU capset mask to enable host socket forwarding.
Host channels start unset. Call `GpuDevice::set_cross_domain_channel_path(channel, Some(path))`
with a `CrossDomainChannel` and a socket path. Pass `None` to clear a channel.

Call `GpuDevice::set_cross_domain_channel_from_env(channel)` to discover one host socket.

- **Wayland** uses an absolute `WAYLAND_DISPLAY` or resolves a relative name under
  `XDG_RUNTIME_DIR`. The default name is `wayland-0`.
- **X11** maps local `DISPLAY` values such as `:0` and `:0.1` to `/tmp/.X11-unix/X0`.
- **PipeWire** uses an absolute `PIPEWIRE_REMOTE` or resolves a relative name under the first
  available directory from `PIPEWIRE_RUNTIME_DIR`, `XDG_RUNTIME_DIR`, and `USERPROFILE`.
  The default name is `pipewire-0`.

Discovery returns an error when required environment settings are missing. Set D-Bus socket
paths explicitly.

Use `GpuDevice::set_drm_render_node(Some(path))` to select a DRM render node.
Pass `None` to clear the render node.

---

## Headless GPU Acceleration

For workloads that need GPU compute without display output (off-screen rendering, EGL surfaceless, machine learning), attach a `GpuDevice` with its default no-op display backend. The backend exposes no scanouts and rejects display operations. Use `GpuDevice::set_display_backend()` to supply a display backend that reports displays.

- **Example**: `examples/chroot_vm.c` (`--gpu` flag).

---

## Embedded GUI MicroVMs (Display & Input Backends)

`libkrun` does not depend on any specific GUI toolkit. Instead, it exposes low-level display scanout and input event interfaces, allowing embedders to integrate graphical microVMs into their own UI frameworks or window managers. This can run in-process or out-of-process (where the embedder provides their own IPC mechanism to transport scanout buffers and input events).

- **Display** — A `DisplayBackend` reports a fixed number of display slots through `max_displays()`. Its `create_context()` method runs on the thread that will use the `DisplayContext`. The context reports which displays are connected and handles scanouts and frames. C implementations return an owned handle with `KRUN_DISPLAY_CONTEXT_TYPE_TAG`.
- **Input** — Use `InputDevice::new_from_fd` for Linux evdev or pass one `InputBackend` to `InputDevice::new`. Configuration queries are serialized across vCPU threads. Each activation creates an `InputEventSource` on the input worker, which drops it on shutdown. The source returns `EventRx::from_fd(fd, 0, 0)` so the worker waits without consuming input. The source owns the descriptor and clears readiness in `next_event()`.
- **Examples**: `examples/gui_vm` demonstrates in-process GTK4 embedding using the unstable helper crate in `examples/krun_gtk_display`.
