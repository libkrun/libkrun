#![cfg(all(unix, any(feature = "host", target_os = "linux")))]

// A virtiofs share whose host path is a symlink must be usable: the fs used
// to open the share root with O_NOFOLLOW and rejected such roots with ELOOP,
// which on macOS hits any share configured through /tmp, /var or /etc.

use macros::{guest, host};

pub struct TestVirtiofsSymlinkRoot;

const TEST_FILE: &str = "test-file";
const TEST_CONTENT: &[u8] = b"content served through a symlinked root";

#[host]
mod host {
    use super::*;

    use std::fs;
    use std::os::unix::fs::symlink;

    use crate::common::{build_and_run, build_init_config, setup_rootfs};
    use crate::{Test, TestSetup};

    impl Test for TestVirtiofsSymlinkRoot {
        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            let root_dir = setup_rootfs(&test_setup)?;
            for dir in ["dev", "proc", "sys"] {
                fs::create_dir(root_dir.join(dir))?;
            }
            fs::write(root_dir.join(TEST_FILE), TEST_CONTENT)?;

            // Hand the fs device a path whose final component is a symlink.
            let link_dir = test_setup.tmp_dir.join("rootfs-link");
            symlink(&root_dir, &link_dir)?;

            let init_config = build_init_config(&test_setup.test_case, &[]);
            let mut rootfs = krun::FsDevice::new_read_only("/dev/root", link_dir.to_str().unwrap())
                .map_err(|e| anyhow::anyhow!("FsDevice::new_read_only: {e:?}"))?;
            let mut payload =
                krun::Payload::load_krunfw().map_err(|e| anyhow::anyhow!("load_krunfw: {e:?}"))?;
            let mut overlay = krun::FsOverlay::new();
            init_config
                .apply(&mut overlay, &mut payload)
                .map_err(|e| anyhow::anyhow!("Config::apply: {e}"))?;
            rootfs.set_overlay(overlay);

            build_and_run(1, 512, rootfs, payload)
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;
    use std::fs;

    impl Test for TestVirtiofsSymlinkRoot {
        fn in_guest(self: Box<Self>) {
            assert_eq!(
                fs::read(format!("/{TEST_FILE}")).unwrap(),
                TEST_CONTENT,
                "reading through the symlinked share root failed"
            );
            println!("OK");
        }
    }
}
