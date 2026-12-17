# Guest Init Subsystem

libkrun provides guest initialization through the `init/` subsystem. In a standard container/microVM workload, the guest init runs as PID 1, mounts runtime filesystems, configures networking and environment variables, and launches the target process.

> **Note**: `krun-init` (paired with `libkrunfw`) is designed for lightweight container workloads (e.g. `crun`'s `krun` runtime). It is not used when booting full VM images with EFI firmware (such as Podman machine on macOS via `krunkit`) or when booting an external kernel with its own rootfs/initramfs.

## Subsystem Components

- **`init/init-binary`**: Guest PID 1 binary compiled statically for the target guest OS/arch.
- **`init/init-blob`**: Host-side configuration builder (`Config`), OCI spec ingestion. This embeds init binary.
- **`init/aws-nitro`**: Standalone enclave init implementation for AWS Nitro Enclaves (`AWS_NITRO=1`).

### 1. `init/init-binary` (Guest PID 1)

`init-binary` is the binary executed by the guest kernel at boot. It is statically compiled for the guest target (e.g. `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, or `x86_64-unknown-freebsd`).

The Rust API accepts host filesystem paths as `&Path`. Guest overlay names, working directories, mount sources and destinations, and root disk device names use `&[u8]`. Pass the bytes without a terminating NUL. The internal configuration stores these paths as byte arrays. OCI input still uses JSON strings, which the builder converts to their UTF-8 bytes.

The guest init follows these steps at startup.
1. Ensures standard I/O descriptors (stdin, stdout, stderr) are open.
2. On Linux, mounts the TEE root disk when applicable, then mounts essential pseudofilesystems (`/proc`, `/sys`, `/dev`, `/dev/pts`, `/dev/shm`, `/sys/fs/cgroup`).
3. Reads `/.krun_config` from the initial root filesystem. On FreeBSD, the `KRUN_CONFIG_MOUNTFROM=<fstype>:<device>` kernel argument names a disk that init mounts at `/mnt`, and the file is `/mnt/krun_config`. Without the argument it reads `/.krun_config` from the root filesystem.
4. Checks that a workload command is present and resolves resource limits for the guest OS. On Linux, mounts the block device and pivots root if requested through `Builder::root_disk_remount`.
5. Sets up guest networking (DHCP or TSI dummy interface).
6. Applies the hostname and changes working directory.
7. Rewires stdio to configured virtio-console ports (`krun-stdin`, `krun-stdout`, `krun-stderr`).
8. Spawns and supervises the workload (capturing its exit code to notify the VMM via virtiofs ioctl and shutting down the VM), or directly execs as PID 1 if `Builder::workload_as_pid1` is set. The workload runs the configured argv, which is required, with the configured resource limits (`rlimit`) and exactly the configured environment plus defaults for `PATH`, `TERM` and `HOME`. Environment entries without `=` are dropped, and a later entry replaces an earlier one with the same name. A program name without `/` is searched in the workload's `PATH` only. Control-channel processes get the same resource limits.

While the virtio-fs root is available, init reports exit code 127 if the command is missing, empty or cannot be found, and 126 if the command cannot be invoked. Other setup failures, such as a resource unsupported by the guest OS, return 125.

### 2. `init/init-blob` (Host Configuration & Embedding)

The `krun-init-blob` package uses the matching `krun-init` package as a
build dependency. Cargo supplies the guest sources from the checkout or
the registry. The build script compiles the guest binary for the Linux
musl target matching the VMM architecture, using the guest package's
lockfile. Install the [musl target and linker](building.md) before building.
To embed a prebuilt guest init, set `KRUN_INIT_BINARY_PATH` to its absolute
path. Use a binary built for the same architecture and release.

When publishing, release `krun-init-common` first, then `krun-init`.
Publish `krun-init-blob` once those packages, `libkrun` and
`libkrun-via-cdylib` are available at the versions in its manifest.
Keep the lockfile in the `krun-init` package for the guest build.

`init-blob` is the host-side manager and configuration builder:

- **Host Payload Ownership**: The host `init-blob` crate owns the embedded guest binary data and the serialized configuration buffer (`Config`).
- **Filesystem Overlay Injection (`Config::apply`)**: When `config.apply(&mut overlay, &mut payload)` is invoked, it writes the embedded init binary (at `/init.krun`) and the configuration file (`/.krun_config`) as in-memory files into `FsOverlay` (the virtio-fs overlay), enables the overlay's exit-code ioctl (`set_exit_code_ioctl(true)`), and appends `init=/init.krun` to the kernel command line in `Payload`.
- **Lifetime Requirement**: Because `apply` passes borrowed memory pointers into `FsOverlay` that are read when the guest boots and executes `/init.krun`, the Rust `Config` (or C `KrunInitConfig` handle) **must remain allocated for the entire lifetime of the VM**.
- **OCI Spec Ingestion**: Provides `Builder::from_oci_json()` to convert standard container `config.json` specifications into guest initialization structures.
- **FFI Bridge**: Exports the `libkrun_init` C ABI using ffier (`ffier::library_definition!("krun_init", ...)`).

### Control channel for a running workload

The optional Unix control channel lets a container runtime start another process in
the guest or signal the main workload. Set `Builder::control_socket(path)` on
the init configuration, then call `Config::apply_with_vsock(overlay, payload,
vsock)` with the VM's `VsockDevice`. The call maps the configured host Unix
socket to the guest init's vsock port. `Config::apply` returns an error when a
control socket was configured without a vsock device. Keep the `Config` alive
for the VM's lifetime, as with other overlay files. When
`Builder::workload_as_pid1(true)` is set, init forks a detached helper to
serve the port before replacing itself with the workload. A workload running
as PID 1 must handle `SIGTERM` or wait for it explicitly to respond to a stop
request. Windows builds do not expose the control channel API.

The executable and working directory in `ExecRequest` are guest path bytes. Arguments and environment variables are UTF-8 strings.

On the host, `Controller::open(path, timeout_ms)` waits for guest init to answer
on that socket. `Controller::exec_pipes` starts a process with duplicated stdio
descriptors; pass `None` for stdin to give the process immediate EOF.
`Controller::exec_tty` starts it with a pseudo-terminal. Call `Process::wait`
to relay stdio and receive the exit code. A signal self-pipe passed to `wait`
forwards signals and terminal size changes. `Controller::signal_entrypoint`
signals the main workload, including the `SIGTERM` used by a container stop
request. Each operation uses a separate connection.

Place the host socket in a private directory and restrict access to that
directory. Any local process that can connect to the socket can request an
exec in the guest; the default identity is guest root unless the request sets
another UID and GID. The guest accepts the host vsock CID for this channel,
and the VMM's TSI guard prevents guest-initiated connections to the mapped
host listening socket. See [Security Model](security-model.md).

The current relay writes guest output synchronously to the caller's stdout or
stderr descriptor. If that consumer stops draining output, the relay also
stops reading the control socket. Signal forwarding, including Ctrl-C, resumes
when the consumer drains output. If the consumer closes the descriptor, the
relay ends and the guest process receives SIGHUP.

When terminal input reaches EOF, queued terminal input is discarded and the
guest process receives SIGHUP. Pipe input is drained before EOF.

### 3. Cross-Crate Symbol Resolution

When `krun-init-blob` is consumed as a standalone shared library (`libkrun_init.so`) or built with `feature = "ffi"`:
- It interacts with `libkrun` without compile-time linkage by using foreign handle types (`FsOverlay`, `Payload`) from `libkrun-via-cdylib`.
- In `Config::apply`, `init-blob` dynamically resolves required `libkrun` functions (such as `krun_fs_overlay_add_file` and `krun_payload_append_cmdline`) from the process's global symbol table by default using `libkrun_via_cdylib::ffi::require()`.
- When built with `feature = "krun"` (the default, e.g. in-tree static Rust builds), `init-blob` links directly against `krun::FsOverlay` and `krun::Payload` types without dynamic symbol lookups.

The `krun` and `ffi` backends are mutually exclusive; shared-library builds use `--no-default-features` to disable `krun`.

### 4. `bindings/init-blob-via-cdylib` (Rust Client)

Provides a Rust client for `libkrun_init.so`, generated at build time from `bindings/init-blob-via-cdylib/ffier-krun_init.json` using `ffier-gen-rust-client`. With `ffier-strong`, the library must be available at link time and runtime; `ffier-dynlookup` resolves its symbols at runtime.

### 5. `init/aws-nitro` (AWS Nitro Enclaves Init)

> **Important**: `init/aws-nitro` is an entirely separate, standalone init implementation. It is **unrelated** to the `init-binary` / `init-blob` architecture described above.

`NitroConfig` accepts host paths as `&Path` and guest paths as `&[u8]`. The current Nitro backend requires UTF-8 for `rootfs` and `exec_path`. Guest init launches the first argument in `args` and measures `exec_path` separately. The backend ignores `workdir` and `rlimits`.
