#![cfg(any(feature = "host", target_os = "linux"))]

use macros::{guest, host};

pub struct TestVirtioFsMisc;

/// Name of the file created on the host before VM boot, used by the
/// uid_gid_mapping_preexisting guest subtest.
const HOST_OWNED_FILE: &str = "host_owned_file";

#[host]
mod host {
    use super::*;

    use crate::common::setup_and_run_with_env;
    use crate::{Test, TestOutcome, TestSetup};
    use std::io::Read;
    use std::os::unix::ffi::OsStrExt;

    impl Test for TestVirtioFsMisc {
        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            // Create a host-owned file in the rootfs before entering the VM.
            let root_dir = test_setup.tmp_dir.join("rootfs");
            std::fs::create_dir_all(&root_dir)?;
            std::fs::write(root_dir.join(HOST_OWNED_FILE), b"host-data")?;

            let mut guest_env: Vec<&str> = Vec::new();
            if cfg!(target_os = "macos") {
                guest_env.push("KRUN_TEST_MACOS_HOST=1");
            }
            if std::env::var_os("KRUN_NO_UNSHARE").is_some() {
                guest_env.push("KRUN_NO_UNSHARE=1");
            }
            setup_and_run_with_env(1, 1024, test_setup, &guest_env)
        }

        fn check(self: Box<Self>, stdout: Vec<u8>, test_setup: TestSetup) -> TestOutcome {
            let output = String::from_utf8(stdout).unwrap();
            if output != "OK\n" {
                return TestOutcome::Fail(format!(
                    "expected exactly {:?}, got {:?}",
                    "OK\n", output
                ));
            }

            let root = test_setup.tmp_dir.join("rootfs");

            // Verify fallocate basic: file should be at least 4096 bytes
            let meta = std::fs::metadata(root.join("test_fallocate_basic")).unwrap();
            assert!(
                meta.len() >= 4096,
                "host: file size after allocate: {} (expected >= 4096)",
                meta.len()
            );

            // Verify punch hole: read the file and check the hole is zeroed
            let mut f = std::fs::File::open(root.join("test_fallocate_punch_hole")).unwrap();
            let mut contents = Vec::new();
            f.read_to_end(&mut contents).unwrap();

            assert_eq!(contents.len(), 16384, "host: punch hole file should be 16K");
            assert!(
                contents[..4096].iter().all(|&b| b == 0xAA),
                "host: data before hole should be 0xAA"
            );
            assert!(
                contents[4096..8192].iter().all(|&b| b == 0),
                "host: punched hole region should be zeroed"
            );
            assert!(
                contents[8192..].iter().all(|&b| b == 0xAA),
                "host: data after hole should be 0xAA"
            );

            // Verify non-UTF-8 names: the guest's bytes reach the host directory
            // as they are on Linux; macOS rewrites the invalid byte to U+FFFD.
            let expected: &[u8] = if cfg!(target_os = "macos") {
                "non_utf8_\u{FFFD}".as_bytes()
            } else {
                b"non_utf8_\xff"
            };
            let path = root
                .join("test_non_utf8_names")
                .join(std::ffi::OsStr::from_bytes(expected));
            assert!(path.is_file(), "host: {} missing", path.display());

            TestOutcome::Pass
        }

        fn timeout_secs(&self) -> u64 {
            30
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;

    use std::collections::HashSet;
    use std::ffi::{CStr, CString};
    use std::fs;
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::AsRawFd;
    use std::panic::catch_unwind;

    use nix::fcntl::{FallocateFlags, fallocate};
    use nix::libc;
    use nix::unistd::{Gid, Uid, chown};

    fn run_subtests(tests: &[(&str, fn())]) {
        let mut failed = Vec::new();
        for (name, f) in tests {
            if catch_unwind(f).is_err() {
                eprintln!("FAIL: {name}");
                failed.push(*name);
            } else {
                eprintln!("PASS: {name}");
            }
        }

        if failed.is_empty() {
            println!("OK");
        } else {
            println!("FAILED: {}", failed.join(", "));
        }
    }

    fn test_overlayfs_removes_tree_with_whiteouts() {
        if std::env::var_os("KRUN_TEST_MACOS_HOST").is_none() {
            return;
        }
        let dir = "/test_overlayfs";
        let lower_file = format!("{dir}/lower/dir/sub/file");
        fs::create_dir_all(format!("{dir}/lower/dir/sub")).unwrap();
        fs::write(&lower_file, b"lower").unwrap();
        for name in ["upper", "work", "merged"] {
            fs::create_dir(format!("{dir}/{name}")).unwrap();
        }
        let mountpoint = CString::new(format!("{dir}/merged")).unwrap();
        let options = CString::new(format!(
            "lowerdir={dir}/lower,upperdir={dir}/upper,workdir={dir}/work,userxattr"
        ))
        .unwrap();
        let result = unsafe {
            libc::mount(
                c"overlay".as_ptr(),
                mountpoint.as_ptr(),
                c"overlay".as_ptr(),
                0,
                options.as_ptr().cast(),
            )
        };
        assert_eq!(
            result,
            0,
            "mount overlay: {}",
            std::io::Error::last_os_error()
        );
        let removal = fs::remove_dir_all(format!("{dir}/merged/dir"));
        let unmount = unsafe { libc::umount(mountpoint.as_ptr()) };
        assert_eq!(
            unmount,
            0,
            "unmount overlay: {}",
            std::io::Error::last_os_error()
        );
        removal.expect("remove lower-layer tree through overlayfs");
        assert_eq!(fs::read(lower_file).unwrap(), b"lower");
        fs::remove_dir_all(dir).unwrap();
    }

    fn test_fallocate_basic() {
        let path = "/test_fallocate_basic";
        let f = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(path)
            .unwrap();

        fallocate(f.as_raw_fd(), FallocateFlags::empty(), 0, 4096)
            .expect("fallocate(ALLOCATE_RANGE) failed");

        let meta = f.metadata().unwrap();
        assert!(
            meta.len() >= 4096,
            "file size after allocate: {} (expected >= 4096)",
            meta.len()
        );
    }

    fn test_fallocate_keep_size() {
        let path = "/test_fallocate_keep_size";
        let f = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(path)
            .unwrap();

        fallocate(f.as_raw_fd(), FallocateFlags::FALLOC_FL_KEEP_SIZE, 0, 65536)
            .expect("fallocate(KEEP_SIZE) failed");

        let meta = f.metadata().unwrap();
        assert_eq!(meta.len(), 0, "file size should remain 0 with KEEP_SIZE");
        assert!(
            meta.blocks() > 0,
            "blocks should be allocated with KEEP_SIZE"
        );
    }

    fn test_fallocate_punch_hole() {
        let path = "/test_fallocate_punch_hole";
        let mut f = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(path)
            .unwrap();

        // Write 16K of non-zero data
        let data = vec![0xAAu8; 16384];
        f.write_all(&data).unwrap();
        f.sync_all().unwrap();

        let size_before = f.metadata().unwrap().len();

        // Punch a 4K hole in the middle (offset 4096, length 4096)
        fallocate(
            f.as_raw_fd(),
            FallocateFlags::FALLOC_FL_PUNCH_HOLE | FallocateFlags::FALLOC_FL_KEEP_SIZE,
            4096,
            4096,
        )
        .expect("fallocate(PUNCH_HOLE) failed");

        let meta = f.metadata().unwrap();
        assert_eq!(
            meta.len(),
            size_before,
            "file size should not change after PUNCH_HOLE"
        );

        // Verify the hole is zeroed
        f.seek(SeekFrom::Start(4096)).unwrap();
        let mut hole_data = vec![0u8; 4096];
        f.read_exact(&mut hole_data).unwrap();
        assert!(
            hole_data.iter().all(|&b| b == 0),
            "punched region should be zeroed"
        );

        // Verify data around the hole is intact
        f.seek(SeekFrom::Start(0)).unwrap();
        let mut before_hole = vec![0u8; 4096];
        f.read_exact(&mut before_hole).unwrap();
        assert!(
            before_hole.iter().all(|&b| b == 0xAA),
            "data before hole should be intact"
        );

        f.seek(SeekFrom::Start(8192)).unwrap();
        let mut after_hole = vec![0u8; 4096];
        f.read_exact(&mut after_hole).unwrap();
        assert!(
            after_hole.iter().all(|&b| b == 0xAA),
            "data after hole should be intact"
        );
    }

    fn test_fallocate_punch_hole_requires_keep_size() {
        let path = "/test_fallocate_punch_no_keepsize";
        let f = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(path)
            .unwrap();

        let ret = fallocate(f.as_raw_fd(), FallocateFlags::FALLOC_FL_PUNCH_HOLE, 0, 4096);
        assert!(ret.is_err(), "PUNCH_HOLE without KEEP_SIZE should fail");
    }

    /// Read all entry names from `dir` (excluding "." and "..").
    unsafe fn read_entries(dir: *mut libc::DIR) -> HashSet<String> {
        let mut names = HashSet::new();
        loop {
            let ent = unsafe { libc::readdir(dir) };
            if ent.is_null() {
                break;
            }
            let name = unsafe {
                CStr::from_ptr((*ent).d_name.as_ptr())
                    .to_string_lossy()
                    .into_owned()
            };
            if name != "." && name != ".." {
                names.insert(name);
            }
        }
        names
    }

    /// Test that files created after an initial readdir are visible after rewinddir.
    fn test_dirstream_create() {
        let dir = "/test_dirstream_create";
        fs::create_dir(dir).expect("mkdir");
        fs::write(format!("{dir}/before"), b"").expect("write before");

        let c_dir = CString::new(dir).unwrap();
        unsafe {
            let dp = libc::opendir(c_dir.as_ptr());
            assert!(!dp.is_null(), "opendir failed");

            let entries1 = read_entries(dp);
            assert!(entries1.contains("before"), "should see 'before' initially");
            assert!(!entries1.contains("after1"), "should not see 'after1' yet");

            fs::write(format!("{dir}/after1"), b"").expect("write after1");
            fs::write(format!("{dir}/after2"), b"").expect("write after2");

            libc::rewinddir(dp);
            let entries2 = read_entries(dp);
            assert!(entries2.contains("before"), "should still see 'before'");
            assert!(
                entries2.contains("after1"),
                "should see 'after1' after rewinddir"
            );
            assert!(
                entries2.contains("after2"),
                "should see 'after2' after rewinddir"
            );

            libc::closedir(dp);
        }
    }

    /// Test that unlinked files disappear from readdir after rewinddir.
    fn test_dirstream_unlink() {
        let dir = "/test_dirstream_unlink";
        fs::create_dir(dir).expect("mkdir");
        fs::write(format!("{dir}/keep"), b"").expect("write keep");
        fs::write(format!("{dir}/remove_me"), b"").expect("write remove_me");

        let c_dir = CString::new(dir).unwrap();
        unsafe {
            let dp = libc::opendir(c_dir.as_ptr());
            assert!(!dp.is_null(), "opendir failed");

            let entries1 = read_entries(dp);
            assert!(
                entries1.contains("remove_me"),
                "should see 'remove_me' initially"
            );

            fs::remove_file(format!("{dir}/remove_me")).expect("unlink");

            libc::rewinddir(dp);
            let entries2 = read_entries(dp);
            assert!(entries2.contains("keep"), "should still see 'keep'");
            assert!(
                !entries2.contains("remove_me"),
                "should not see 'remove_me' after unlink"
            );

            libc::closedir(dp);
        }
    }

    /// Test that mkdir/rmdir are reflected in readdir after rewinddir.
    fn test_dirstream_mkdir_rmdir() {
        let dir = "/test_dirstream_mkdir";
        fs::create_dir(dir).expect("mkdir");

        let c_dir = CString::new(dir).unwrap();
        unsafe {
            let dp = libc::opendir(c_dir.as_ptr());
            assert!(!dp.is_null(), "opendir failed");

            let entries1 = read_entries(dp);
            assert!(entries1.is_empty(), "dir should start empty");

            fs::create_dir(format!("{dir}/subdir")).expect("mkdir subdir");

            libc::rewinddir(dp);
            let entries2 = read_entries(dp);
            assert!(
                entries2.contains("subdir"),
                "should see 'subdir' after mkdir"
            );

            fs::remove_dir(format!("{dir}/subdir")).expect("rmdir subdir");

            libc::rewinddir(dp);
            let entries3 = read_entries(dp);
            assert!(
                !entries3.contains("subdir"),
                "should not see 'subdir' after rmdir"
            );

            libc::closedir(dp);
        }
    }

    /// Test that symlink creation is reflected in readdir after rewinddir.
    fn test_dirstream_symlink() {
        let dir = "/test_dirstream_symlink";
        fs::create_dir(dir).expect("mkdir");
        fs::write("/symlink_target", b"target").expect("write target");

        let c_dir = CString::new(dir).unwrap();
        unsafe {
            let dp = libc::opendir(c_dir.as_ptr());
            assert!(!dp.is_null(), "opendir failed");

            let entries1 = read_entries(dp);
            assert!(entries1.is_empty(), "dir should start empty");

            std::os::unix::fs::symlink("/symlink_target", format!("{dir}/link")).expect("symlink");

            libc::rewinddir(dp);
            let entries2 = read_entries(dp);
            assert!(entries2.contains("link"), "should see symlink 'link'");

            libc::closedir(dp);
        }
    }

    /// Test that hard link creation is reflected in readdir after rewinddir.
    fn test_dirstream_link() {
        let dir = "/test_dirstream_link";
        fs::create_dir(dir).expect("mkdir");
        fs::write(format!("{dir}/original"), b"data").expect("write original");

        let c_dir = CString::new(dir).unwrap();
        unsafe {
            let dp = libc::opendir(c_dir.as_ptr());
            assert!(!dp.is_null(), "opendir failed");

            let entries1 = read_entries(dp);
            assert_eq!(entries1.len(), 1, "should have 1 entry initially");

            fs::hard_link(format!("{dir}/original"), format!("{dir}/hardlink")).expect("hard_link");

            libc::rewinddir(dp);
            let entries2 = read_entries(dp);
            assert!(entries2.contains("hardlink"), "should see 'hardlink'");

            libc::closedir(dp);
        }
    }

    /// Test that rename is reflected in readdir after rewinddir.
    fn test_dirstream_rename() {
        let dir = "/test_dirstream_rename";
        fs::create_dir(dir).expect("mkdir");
        fs::write(format!("{dir}/old_name"), b"data").expect("write old_name");

        let c_dir = CString::new(dir).unwrap();
        unsafe {
            let dp = libc::opendir(c_dir.as_ptr());
            assert!(!dp.is_null(), "opendir failed");

            let entries1 = read_entries(dp);
            assert!(
                entries1.contains("old_name"),
                "should see 'old_name' initially"
            );

            fs::rename(format!("{dir}/old_name"), format!("{dir}/new_name")).expect("rename");

            libc::rewinddir(dp);
            let entries2 = read_entries(dp);
            assert!(
                !entries2.contains("old_name"),
                "should not see 'old_name' after rename"
            );
            assert!(
                entries2.contains("new_name"),
                "should see 'new_name' after rename"
            );

            libc::closedir(dp);
        }
    }

    /// Test rename across directories: both source and dest handles should reflect it.
    fn test_dirstream_rename_cross_dir() {
        let src_dir = "/test_dirstream_rename_src";
        let dst_dir = "/test_dirstream_rename_dst";
        fs::create_dir(src_dir).expect("mkdir src");
        fs::create_dir(dst_dir).expect("mkdir dst");
        fs::write(format!("{src_dir}/moved_file"), b"data").expect("write");

        let c_src = CString::new(src_dir).unwrap();
        let c_dst = CString::new(dst_dir).unwrap();
        unsafe {
            let dp_src = libc::opendir(c_src.as_ptr());
            let dp_dst = libc::opendir(c_dst.as_ptr());
            assert!(!dp_src.is_null() && !dp_dst.is_null(), "opendir failed");

            // Populate caches.
            let _ = read_entries(dp_src);
            let _ = read_entries(dp_dst);

            fs::rename(
                format!("{src_dir}/moved_file"),
                format!("{dst_dir}/moved_file"),
            )
            .expect("rename cross-dir");

            libc::rewinddir(dp_src);
            libc::rewinddir(dp_dst);
            let src_entries = read_entries(dp_src);
            let dst_entries = read_entries(dp_dst);

            assert!(
                !src_entries.contains("moved_file"),
                "source should not contain 'moved_file'"
            );
            assert!(
                dst_entries.contains("moved_file"),
                "dest should contain 'moved_file'"
            );

            libc::closedir(dp_src);
            libc::closedir(dp_dst);
        }
    }

    /// Test rename-overwrite with open file descriptors (PR #700 regression test).
    ///
    /// This verifies the fix for a macOS-specific fd leak when renaming over
    /// an existing file. The macOS virtio-fs implementation uses volfs paths
    /// (/.vol/{dev}/{ino}) which become invalid when the inode's last link is
    /// removed. When rename() replaces a file, the old target loses its link,
    /// breaking operations on still-open fds.
    ///
    /// This pattern broke apt/dpkg atomic writes:
    /// "Problem closing the file /var/lib/dpkg/status - close (2: No such file or directory)"
    fn test_rename_overwrite_fchmod() {
        let target_path = "/test_rename_fstat_target";
        let temp_path = "/test_rename_fstat_temp";

        // Create target with initial content
        let mut target_file = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(target_path)
            .unwrap();

        target_file.write_all(b"data1\n").unwrap();
        target_file.flush().unwrap();

        // Keep the target file open
        let open_target = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(target_path)
            .unwrap();

        // Create temp file
        let mut temp_file = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(temp_path)
            .unwrap();

        temp_file.write_all(b"data2\n").unwrap();
        temp_file.flush().unwrap();
        drop(temp_file);

        // Rename temp over target
        fs::rename(temp_path, target_path).expect("rename failed");

        // Try to get file stats via the still-open file descriptor.
        // Before PR #700, this would fail with ENOENT on macOS.
        open_target
            .metadata()
            .expect("fstat on open fd after rename failed - PR #700 regression!");

        // Try to change permission bits via the still-open file descriptor.
        use nix::sys::stat::{Mode, fchmod};
        fchmod(
            open_target.as_raw_fd(),
            Mode::S_IRUSR | Mode::S_IWUSR | Mode::S_IRGRP,
        )
        .expect("fchmod on open fd after rename failed - PR #700 regression!");
    }

    /// Verify that pre-existing host files appear as owned by root inside the
    /// guest.  Requires UID mapping (user namespace on Linux, always on macOS).
    fn test_uid_gid_mapping_preexisting_files() {
        if std::env::var_os("KRUN_NO_UNSHARE").is_some() {
            eprintln!("SKIP: uid_gid_mapping_preexisting (no user namespace)");
            return;
        }

        let path = format!("/{HOST_OWNED_FILE}");
        let meta = fs::metadata(&path).unwrap_or_else(|e| panic!("stat {path}: {e}"));
        assert_eq!(
            meta.uid(),
            0,
            "{path} uid should be 0 (root), got {}",
            meta.uid()
        );
        assert_eq!(
            meta.gid(),
            0,
            "{path} gid should be 0 (root), got {}",
            meta.gid()
        );
    }

    /// Verify that a UID/GID change is reflected in subsequent stat.
    /// Requires UID mapping (user namespace on Linux, always on macOS).
    fn test_uid_gid_mapping_chown() {
        if std::env::var_os("KRUN_NO_UNSHARE").is_some() {
            eprintln!("SKIP: uid_gid_mapping_chown (no user namespace)");
            return;
        }

        let path = "/test_uid_chown";
        fs::write(path, b"data").expect("write");

        // Newly created file starts as root-owned.
        let meta = fs::metadata(path).expect("stat before chown");
        assert_eq!(meta.uid(), 0, "initial uid should be 0");
        assert_eq!(meta.gid(), 0, "initial gid should be 0");

        // Change to uid=1000, gid=1000.
        chown(path, Some(Uid::from_raw(1000)), Some(Gid::from_raw(1000)))
            .expect("chown(1000,1000)");

        let meta = fs::metadata(path).expect("stat after chown");
        assert_eq!(
            meta.uid(),
            1000,
            "uid after chown should be 1000, got {}",
            meta.uid()
        );
        assert_eq!(
            meta.gid(),
            1000,
            "gid after chown should be 1000, got {}",
            meta.gid()
        );

        // Change back to root.
        chown(path, Some(Uid::from_raw(0)), Some(Gid::from_raw(0))).expect("chown(0,0)");

        let meta = fs::metadata(path).expect("stat after chown back to root");
        assert_eq!(
            meta.uid(),
            0,
            "uid after chown back should be 0, got {}",
            meta.uid()
        );
        assert_eq!(
            meta.gid(),
            0,
            "gid after chown back should be 0, got {}",
            meta.gid()
        );
    }

    /// Test that creating files mid-iteration does not cause duplicates.
    ///
    /// POSIX says readdir behavior is unspecified when the directory is modified
    /// during iteration. In practice (verified on ext4, btrfs, and tmpfs),
    /// entries already returned are not repeated.
    ///
    /// Creates files named `m_*`, reads a few, then inserts `aaa_*` which are
    /// have been observed to land before the already-returned entries in
    /// the directory ordering — maximizing the chance of exposing duplicate entries.
    fn test_dirstream_no_duplicates_on_mid_iteration_create() {
        let dir = "/test_dirstream_mid_iter";
        fs::create_dir(dir).expect("mkdir");

        // Pre-populate with files that sort late so the our instert lands before them.
        for i in 0..10 {
            fs::write(format!("{dir}/m_{i:02}"), b"").expect("write");
        }

        let c_dir = CString::new(dir).unwrap();
        unsafe {
            let dp = libc::opendir(c_dir.as_ptr());
            assert!(!dp.is_null(), "opendir failed");

            // Read a few entries (not all). We ask for 7 readdir calls to
            // get past "." and ".." and read ~5 real entries.
            let mut seen = Vec::new();
            for _ in 0..7 {
                let ent = libc::readdir(dp);
                if ent.is_null() {
                    break;
                }
                let name = CStr::from_ptr((*ent).d_name.as_ptr())
                    .to_string_lossy()
                    .into_owned();
                if name != "." && name != ".." {
                    seen.push(name);
                }
            }

            let before_mutation = seen.clone();

            // Insert files that should sort BEFORE everything we already read.
            // These shift all existing entries to the right in the rebuilt cache.
            for i in 0..3 {
                fs::write(format!("{dir}/aaa_{i:02}"), b"").expect("write aaa");
            }

            // Continue reading the rest.
            let mark = seen.len();
            loop {
                let ent = libc::readdir(dp);
                if ent.is_null() {
                    break;
                }
                let name = CStr::from_ptr((*ent).d_name.as_ptr())
                    .to_string_lossy()
                    .into_owned();
                if name != "." && name != ".." {
                    seen.push(name);
                }
            }

            let after_mutation: Vec<_> = seen[mark..].to_vec();

            // Find duplicates.
            let mut dups = Vec::new();
            for (i, a) in seen.iter().enumerate() {
                for b in &seen[..i] {
                    if a == b {
                        dups.push(a.clone());
                        break;
                    }
                }
            }

            let unique: HashSet<&str> = seen.iter().map(|s| s.as_str()).collect();
            assert!(
                dups.is_empty(),
                "readdir returned {} duplicates: {dups:?}\n\
                 before mutation: {before_mutation:?}\n\
                 after mutation: {after_mutation:?}\n\
                 all seen ({} total): {seen:?}",
                dups.len(),
                seen.len(),
            );

            // All original files should be present (they existed before iteration
            // started and were never removed).
            for i in 0..10 {
                let name = format!("m_{i:02}");
                assert!(
                    unique.contains(name.as_str()),
                    "original file {name} missing from readdir results: {seen:?}"
                );
            }

            libc::closedir(dp);
        }
    }

    /// A directory larger than many READDIRPLUS replies lists every name once, with the
    /// attributes the host has, and removes cleanly.
    fn test_readdirplus_large_directory() {
        let dir = "/test_readdirplus_large_directory";
        fs::create_dir(dir).expect("mkdir");
        let names: HashSet<String> = (0..3000)
            .map(|i| format!("entry-with-a-long-name-to-fill-the-reply-buffer-{i:05}"))
            .collect();
        for (i, name) in names.iter().enumerate() {
            fs::write(format!("{dir}/{name}"), vec![b'x'; i % 100]).expect("write entry");
        }

        let mut seen = HashSet::new();
        for entry in fs::read_dir(dir).expect("read_dir") {
            let entry = entry.expect("dir entry");
            let name = entry.file_name().into_string().expect("utf-8 name");
            let len = entry.metadata().expect("metadata").len();
            let on_disk = fs::metadata(format!("{dir}/{name}")).expect("stat").len();
            assert_eq!(len, on_disk, "{name}: size from the listing");
            assert!(seen.insert(name.clone()), "{name} listed twice");
        }
        assert_eq!(seen, names, "the listing holds exactly the names created");

        fs::remove_dir_all(dir).expect("remove_dir_all");
        assert!(fs::metadata(dir).is_err(), "directory removed");
    }

    /// The entry's name, after a stat of it, which keeps the kernel on READDIRPLUS.
    fn listed_name(entry: fs::DirEntry) -> String {
        let _ = entry.metadata();
        entry.file_name().into_string().unwrap()
    }

    /// A name removed while the guest is part-way through a listing does not end the listing:
    /// every other name still appears.
    fn test_readdirplus_name_removed_mid_listing() {
        let dir = "/test_readdirplus_name_removed_mid_listing";
        fs::create_dir(dir).expect("mkdir");
        let names: HashSet<String> = (0..3000)
            .map(|i| format!("entry-with-a-long-name-to-fill-the-reply-buffer-{i:05}"))
            .collect();
        for name in &names {
            fs::write(format!("{dir}/{name}"), b"").expect("write entry");
        }

        let mut listing = fs::read_dir(dir).expect("read_dir");
        let mut seen = HashSet::new();
        for entry in listing.by_ref().take(100) {
            seen.insert(listed_name(entry.expect("dir entry")));
        }
        let removed = names
            .iter()
            .find(|name| !seen.contains(*name))
            .expect("a name not listed yet")
            .clone();
        fs::remove_file(format!("{dir}/{removed}")).expect("unlink mid-listing");
        for entry in listing {
            seen.insert(listed_name(entry.expect("dir entry")));
        }
        seen.remove(&removed);

        let expected: HashSet<String> = names.iter().filter(|n| **n != removed).cloned().collect();
        assert_eq!(
            seen.len(),
            expected.len(),
            "the listing ended early instead of passing over the removed name"
        );
        assert_eq!(seen, expected);

        fs::remove_dir_all(dir).expect("remove_dir_all");
    }

    /// File names are arbitrary bytes on Linux; the server must serve them
    /// without assuming UTF-8. The `lookup` debug log used to format the
    /// name with `to_str().unwrap()`, which panicked the fs worker thread on
    /// the first such name and left every later request hanging, so with
    /// the harness's trace logging this subtest never returns on that bug.
    fn test_non_utf8_file_names() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let dir = "/test_non_utf8_names";
        fs::create_dir(dir).expect("mkdir");
        let name = OsStr::from_bytes(b"non_utf8_\xff");
        let file = std::path::Path::new(dir).join(name);
        fs::write(&file, b"data").expect("write non-UTF-8 name");

        let meta = fs::metadata(&file).expect("stat non-UTF-8 name");
        assert_eq!(meta.len(), 4, "size of the non-UTF-8 named file");
        assert_eq!(fs::read(&file).expect("read"), b"data");

        // readdir must hand the entry back (compared lossily: a macOS host
        // rewrites the invalid byte to U+FFFD and serves that consistently).
        let listed = fs::read_dir(dir)
            .expect("readdir")
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert!(
            listed.contains(&name.to_string_lossy().into_owned()),
            "readdir should list the non-UTF-8 name, got {listed:?}"
        );

        let sub = std::path::Path::new(dir).join(OsStr::from_bytes(b"dir_\xff"));
        fs::create_dir(&sub).expect("mkdir non-UTF-8 dir");
        fs::write(sub.join("inner"), b"").expect("write inside non-UTF-8 dir");
        fs::metadata(sub.join("inner")).expect("stat inside non-UTF-8 dir");
    }

    fn open_read_only(path: &str) -> fs::File {
        fs::File::open(path).expect("open read-only")
    }

    /// Drops the guest page cache of the file first, so the read reaches the server.
    fn read_at(file: &mut fs::File, offset: usize, len: usize) -> Vec<u8> {
        // SAFETY: the descriptor belongs to `file`, and posix_fadvise touches no memory.
        let ret = unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) };
        assert_eq!(ret, 0, "posix_fadvise(DONTNEED)");
        let mut buf = vec![0; len];
        file.seek(SeekFrom::Start(offset as u64)).expect("seek");
        file.read_exact(&mut buf).expect("read");
        buf
    }

    /// Many read-only handles of one file each read at their own offset, the last one keeps
    /// reading after the others close, and they see what a writable handle writes.
    fn test_read_only_handles_of_one_file() {
        let path = "/test_read_only_handles_of_one_file";
        let contents: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
        fs::write(path, &contents).expect("write file");

        let mut handles: Vec<fs::File> = (0..64).map(|_| open_read_only(path)).collect();
        for (i, handle) in handles.iter_mut().enumerate() {
            let offset = i * 1000;
            assert_eq!(
                read_at(handle, offset, 100),
                contents[offset..offset + 100],
                "handle {i} at offset {offset}"
            );
        }

        let mut last = handles.pop().unwrap();
        drop(handles);
        assert_eq!(
            read_at(&mut last, 4096, 4096),
            contents[4096..8192],
            "the last handle after the others closed"
        );

        let mut writer = fs::OpenOptions::new()
            .write(true)
            .open(path)
            .expect("open for writing");
        writer.write_all(b"rewritten").expect("write");
        drop(writer);
        assert_eq!(
            read_at(&mut last, 0, 9),
            b"rewritten",
            "a write seen by an open reader"
        );
        drop(last);

        assert_eq!(
            read_at(&mut open_read_only(path), 0, 9),
            b"rewritten",
            "a reader opened after every handle closed"
        );
        fs::remove_file(path).expect("remove file");
    }

    /// Removing or overwriting one hard link must leave the remaining links
    /// writable for subsequent opens, appends, and truncations.
    fn test_hardlink_unlink_write() {
        let staging = "/test_hardlink_staging";
        let published = "/test_hardlink_published";
        let extra = "/test_hardlink_extra";
        let replacement = "/test_hardlink_replacement";

        fs::write(staging, b"hello").expect("write staging");
        fs::hard_link(staging, published).expect("link published");
        fs::hard_link(staging, extra).expect("link extra");
        fs::remove_file(staging).expect("unlink staging");

        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(published)
            .expect("open published for append");
        f.write_all(b" world").expect("append to published");
        drop(f);
        assert_eq!(fs::read(published).expect("read published"), b"hello world");

        fs::write(replacement, b"other").expect("write replacement");
        fs::rename(replacement, extra).expect("rename over extra hard link");

        let f = fs::OpenOptions::new()
            .write(true)
            .open(published)
            .expect("open published after rename over sibling link");
        f.set_len(5).expect("ftruncate published");
        drop(f);
        assert_eq!(fs::read(published).expect("read truncated"), b"hello");

        fs::remove_file(published).expect("remove published");
        fs::remove_file(extra).expect("remove extra");
    }

    /// Reopening an unlinked regular file through `/proc/self/fd` must still
    /// allow writes, appends, and truncations while an open descriptor keeps
    /// the inode alive.
    fn test_unlinked_file_reopen_write() {
        let path = "/test_unlinked_reopen";
        fs::write(path, b"base").expect("write initial");

        let mut holder = open_read_only(path);
        fs::remove_file(path).expect("unlink last link");

        let proc_fd = format!("/proc/self/fd/{}", holder.as_raw_fd());
        let mut appender = fs::OpenOptions::new()
            .append(true)
            .open(&proc_fd)
            .expect("reopen unlinked file for append");
        appender
            .write_all(b"-tail")
            .expect("append to unlinked file");
        drop(appender);
        assert_eq!(read_at(&mut holder, 0, 9), b"base-tail");

        let mut truncator = fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&proc_fd)
            .expect("reopen unlinked file with O_TRUNC");
        truncator.write_all(b"fresh").expect("write after O_TRUNC");
        drop(truncator);
        assert_eq!(holder.metadata().expect("fstat").len(), 5);
        assert_eq!(read_at(&mut holder, 0, 5), b"fresh");
    }

    impl Test for TestVirtioFsMisc {
        fn in_guest(self: Box<Self>) {
            run_subtests(&[
                ("fallocate_basic", test_fallocate_basic),
                ("fallocate_keep_size", test_fallocate_keep_size),
                ("fallocate_punch_hole", test_fallocate_punch_hole),
                (
                    "fallocate_punch_hole_requires_keep_size",
                    test_fallocate_punch_hole_requires_keep_size,
                ),
                ("rename_overwrite_fchmod", test_rename_overwrite_fchmod),
                ("dirstream_create", test_dirstream_create),
                (
                    "overlayfs_removes_tree_with_whiteouts",
                    test_overlayfs_removes_tree_with_whiteouts,
                ),
                ("dirstream_unlink", test_dirstream_unlink),
                ("dirstream_mkdir_rmdir", test_dirstream_mkdir_rmdir),
                ("dirstream_symlink", test_dirstream_symlink),
                ("dirstream_link", test_dirstream_link),
                ("dirstream_rename", test_dirstream_rename),
                (
                    "dirstream_rename_cross_dir",
                    test_dirstream_rename_cross_dir,
                ),
                (
                    "dirstream_no_duplicates_mid_iter",
                    test_dirstream_no_duplicates_on_mid_iteration_create,
                ),
                (
                    "uid_gid_mapping_preexisting",
                    test_uid_gid_mapping_preexisting_files,
                ),
                ("uid_gid_mapping_chown", test_uid_gid_mapping_chown),
                ("non_utf8_file_names", test_non_utf8_file_names),
                (
                    "readdirplus_large_directory",
                    test_readdirplus_large_directory,
                ),
                (
                    "readdirplus_name_removed_mid_listing",
                    test_readdirplus_name_removed_mid_listing,
                ),
                (
                    "read_only_handles_of_one_file",
                    test_read_only_handles_of_one_file,
                ),
                ("hardlink_unlink_write", test_hardlink_unlink_write),
                (
                    "unlinked_file_reopen_write",
                    test_unlinked_file_reopen_write,
                ),
            ]);
        }
    }
}
