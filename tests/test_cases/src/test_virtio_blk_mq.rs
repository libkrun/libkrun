use macros::{guest, host};

pub struct TestVirtioBlkMq;

#[host]
mod host {
    use super::*;
    #[cfg(feature = "dynamic-linking")]
    use krun::{DeviceManager, ffi::Symbol};

    use std::fs::File;
    use std::os::fd::AsFd;

    use crate::common::{build_init_config, setup_rootfs};
    use crate::{ShouldRun, Test, TestSetup};

    const DISK_SIZE: u64 = 1024 * 1024 * 1024;
    const NUM_QUEUES: usize = 4;

    impl Test for TestVirtioBlkMq {
        fn should_run(&self) -> ShouldRun {
            #[cfg(feature = "dynamic-linking")]
            if !Symbol::KrunBlockDeviceNew.is_available()
                || !Symbol::KrunBlockDeviceSetNumQueues.is_available()
            {
                return ShouldRun::No("feature not enabled in this libkrun build");
            }
            ShouldRun::Yes
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            let disk_path = test_setup.tmp_dir.join("disk.raw");
            File::create(&disk_path)?.set_len(DISK_SIZE)?;

            let root_dir = setup_rootfs(&test_setup)?;
            let init_config = build_init_config(&test_setup.test_case, &[]);
            let mut rootfs = krun::FsDevice::new("/dev/root", root_dir.to_str().unwrap())
                .map_err(|err| anyhow::anyhow!("FsDevice::new: {err:?}"))?;
            let mut payload = krun::Payload::load_krunfw()
                .map_err(|err| anyhow::anyhow!("load_krunfw: {err:?}"))?;
            let mut overlay = krun::FsOverlay::new();
            init_config
                .apply(&mut overlay, &mut payload)
                .map_err(|err| anyhow::anyhow!("Config::apply: {err}"))?;
            rootfs.set_overlay(overlay);

            let stdin = std::io::stdin();
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut console_builder = krun::ConsoleDevice::builder();
            console_builder
                .add_default_console(
                    Some(stdin.as_fd()),
                    Some(stdout.as_fd()),
                    Some(stderr.as_fd()),
                )
                .map_err(|err| anyhow::anyhow!("add_default_console: {err:?}"))?;
            let console = console_builder
                .build()
                .map_err(|err| anyhow::anyhow!("ConsoleDevice::build: {err:?}"))?;

            let mut data_disk =
                krun::BlockDevice::new("vda", disk_path.to_str().unwrap(), krun::DiskFormat::Raw)
                    .map_err(|e| anyhow::anyhow!("BlockDevice: {e:?}"))?;
            data_disk.set_num_queues(NUM_QUEUES);

            let mut devices = krun::PciDeviceManager::new();
            devices.add(rootfs);
            devices.add(console);
            devices.add(data_disk);
            devices
                .add(krun::RngDevice::new().map_err(|err| anyhow::anyhow!("RngDevice: {err:?}"))?);

            let vmm = krun::VmmBuilder::new()
                .vcpus(NUM_QUEUES as u8)
                .map_err(|e| anyhow::anyhow!("vcpus: {e:?}"))?
                .ram_mib(512)
                .map_err(|e| anyhow::anyhow!("ram_mib: {e:?}"))?
                .acpi(true)
                .map_err(|e| anyhow::anyhow!("acpi: {e:?}"))?
                .payload(payload)
                .devices(devices)
                .build()
                .map_err(|e| anyhow::anyhow!("build: {e:?}"))?;

            vmm.run();
            unreachable!()
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;

    use std::alloc::{Layout, alloc_zeroed, dealloc, handle_alloc_error};
    use std::fs::{self, OpenOptions};
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::{Path, PathBuf};
    use std::slice;
    use std::thread;

    const NUM_QUEUES: usize = 4;
    // The device's MSI-X table holds one config vector plus one per queue.
    const NUM_MSIX_VECTORS: usize = 1 + NUM_QUEUES;
    const CHUNK_SIZE: usize = 128 * 1024;
    const CHUNKS_PER_REGION: usize = 64;
    const REGION_SIZE: u64 = CHUNK_SIZE as u64 * CHUNKS_PER_REGION as u64;

    impl Test for TestVirtioBlkMq {
        fn in_guest(self: Box<Self>) {
            // VIRTIO_BLK_F_MQ negotiated: the guest maps each request
            // virtqueue to one blk-mq hardware context.
            let hw_queues = fs::read_dir("/sys/block/vda/mq")
                .expect("/sys/block/vda/mq is missing")
                .count();
            assert_eq!(
                hw_queues, NUM_QUEUES,
                "guest driver did not negotiate multiqueue"
            );

            // The driver programs one config vector plus one vector per
            // request queue into the device's MSI-X table.
            let pci_device = pci_device_of("/sys/block/vda");
            let msix_irqs = msix_irqs(&pci_device);
            assert!(
                msix_irqs.len() >= NUM_MSIX_VECTORS,
                "expected at least {} MSI-X vectors for vda, got {} in {}",
                NUM_MSIX_VECTORS,
                msix_irqs.len(),
                pci_device.display()
            );

            // One writer per vCPU, each pinned to its own CPU so the block
            // layer spreads the I/O over the hardware queues.
            let handles: Vec<_> = (0..NUM_QUEUES)
                .map(|region| thread::spawn(move || exercise_region(region)))
                .collect();
            for handle in handles {
                handle.join().expect("I/O worker thread panicked");
            }

            // Completions arrived on more than one queue's vector, so the
            // requests above did flow through multiple queues.
            let active = count_active_irqs(&msix_irqs);
            assert!(
                active >= 2,
                "only {active} of vda's {} MSI-X vectors handled interrupts",
                msix_irqs.len()
            );

            println!("OK");
        }
    }

    fn exercise_region(region: usize) {
        pin_to_cpu(region);
        let base = region as u64 * REGION_SIZE;

        // Buffered write of a recognizable pattern, then fsync so the data
        // reaches the device.
        {
            let mut disk = OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/vda")
                .expect("open /dev/vda buffered");
            disk.seek(SeekFrom::Start(base)).expect("seek /dev/vda");
            let mut chunk = vec![0u8; CHUNK_SIZE];
            for index in 0..CHUNKS_PER_REGION {
                fill_chunk(&mut chunk, region, index, 0);
                disk.write_all(&chunk).expect("buffered write to /dev/vda");
            }
            disk.sync_all().expect("fsync /dev/vda");
        }

        let (ptr, layout) = aligned_buffer(CHUNK_SIZE);
        let chunk = unsafe { slice::from_raw_parts_mut(ptr, CHUNK_SIZE) };

        // Read the buffered data back with O_DIRECT and verify it.
        {
            let mut disk = OpenOptions::new()
                .read(true)
                .custom_flags(nix::libc::O_DIRECT)
                .open("/dev/vda")
                .expect("open /dev/vda direct read");
            disk.seek(SeekFrom::Start(base)).expect("seek /dev/vda");
            for index in 0..CHUNKS_PER_REGION {
                disk.read_exact(chunk).expect("direct read from /dev/vda");
                verify_chunk(chunk, region, index, 0);
            }
        }

        // Overwrite the region with O_DIRECT and verify the new contents.
        {
            let mut disk = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(nix::libc::O_DIRECT)
                .open("/dev/vda")
                .expect("open /dev/vda direct write");
            disk.seek(SeekFrom::Start(base)).expect("seek /dev/vda");
            for index in 0..CHUNKS_PER_REGION {
                fill_chunk(chunk, region, index, 1);
                disk.write_all(chunk).expect("direct write to /dev/vda");
            }
            disk.seek(SeekFrom::Start(base)).expect("seek /dev/vda");
            for index in 0..CHUNKS_PER_REGION {
                disk.read_exact(chunk)
                    .expect("direct read-back from /dev/vda");
                verify_chunk(chunk, region, index, 1);
            }
        }

        unsafe { dealloc(ptr, layout) };
    }

    /// Pins the calling thread to `cpu`, so its requests flow through that
    /// CPU's blk-mq hardware queue.
    fn pin_to_cpu(cpu: usize) {
        // SAFETY: `set` is a zeroed cpu_set_t large enough for any CPU index
        // libkrun guests have, and `cpu` is a valid bit inside it.
        unsafe {
            let mut set: nix::libc::cpu_set_t = std::mem::zeroed();
            nix::libc::CPU_SET(cpu, &mut set);
            let size = std::mem::size_of::<nix::libc::cpu_set_t>();
            assert_eq!(
                nix::libc::sched_setaffinity(0, size, &set),
                0,
                "sched_setaffinity to CPU {cpu} failed"
            );
        }
    }

    /// The chunk marker is unique per region, chunk and pass.
    fn chunk_marker(region: usize, chunk: usize, pass: u32) -> u32 {
        (region as u32) << 28 | (chunk as u32) << 8 | pass
    }

    fn fill_chunk(buf: &mut [u8], region: usize, chunk: usize, pass: u32) {
        let marker = chunk_marker(region, chunk, pass);
        for (i, word) in buf.chunks_exact_mut(4).enumerate() {
            let value = marker.wrapping_add((i as u32).wrapping_mul(0x9e37_79b9));
            word.copy_from_slice(&value.to_le_bytes());
        }
    }

    fn verify_chunk(buf: &[u8], region: usize, chunk: usize, pass: u32) {
        let marker = chunk_marker(region, chunk, pass);
        for (i, word) in buf.chunks_exact(4).enumerate() {
            let expected = marker.wrapping_add((i as u32).wrapping_mul(0x9e37_79b9));
            let actual = u32::from_le_bytes(word.try_into().unwrap());
            assert_eq!(
                actual, expected,
                "data mismatch in region {region}, chunk {chunk}, word {i}"
            );
        }
    }

    fn aligned_buffer(len: usize) -> (*mut u8, Layout) {
        let layout = Layout::from_size_align(len, 4096).unwrap();
        let ptr = unsafe { alloc_zeroed(layout) };
        if ptr.is_null() {
            handle_alloc_error(layout);
        }
        (ptr, layout)
    }

    /// Follows the block device's sysfs path up to the PCI device backing it.
    fn pci_device_of(block_sysfs: &str) -> PathBuf {
        let mut path =
            fs::canonicalize(block_sysfs).expect("failed to resolve the block device sysfs path");
        loop {
            if path.join("msi_irqs").exists() {
                return path;
            }
            if !path.pop() {
                panic!("no PCI device with MSI-X vectors found above {block_sysfs}");
            }
        }
    }

    /// The IRQ numbers the kernel allocated for the device's MSI-X vectors.
    fn msix_irqs(pci_device: &Path) -> Vec<u32> {
        fs::read_dir(pci_device.join("msi_irqs"))
            .expect("vda's PCI device has no msi_irqs directory")
            .map(|entry| {
                entry
                    .expect("failed to read msi_irqs entry")
                    .file_name()
                    .to_string_lossy()
                    .parse::<u32>()
                    .expect("msi_irqs entry is not an IRQ number")
            })
            .collect()
    }

    /// How many of `irqs` have handled interrupts, per /proc/interrupts.
    fn count_active_irqs(irqs: &[u32]) -> usize {
        let interrupts =
            fs::read_to_string("/proc/interrupts").expect("failed to read /proc/interrupts");
        let num_cpus = interrupts
            .lines()
            .next()
            .expect("/proc/interrupts is empty")
            .split_whitespace()
            .count();

        let mut active = 0;
        for line in interrupts.lines() {
            let Some((irq_str, counts)) = line.split_once(':') else {
                continue;
            };
            let Ok(irq) = irq_str.trim().parse::<u32>() else {
                continue;
            };
            if !irqs.contains(&irq) {
                continue;
            }
            let total: u64 = counts
                .split_whitespace()
                .take(num_cpus)
                .map(|count| {
                    count
                        .parse::<u64>()
                        .expect("malformed count in /proc/interrupts")
                })
                .sum();
            if total > 0 {
                active += 1;
            }
        }
        active
    }
}
