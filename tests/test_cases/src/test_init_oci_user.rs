use macros::{guest, host};

pub struct TestInitOciUser {
    pub optional_fields: bool,
}

const UID: u32 = 1234;
const GID: u32 = 1235;
const ADDITIONAL_GIDS: [u32; 2] = [1236, 1237];
const UMASK: u32 = 0o027;

#[host]
mod host {
    use super::*;
    use crate::common::setup_and_run_with_config;
    use crate::{Test, TestSetup};
    use serde_json::json;

    impl Test for TestInitOciUser {
        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            let mut user = json!({ "uid": UID, "gid": GID });
            if self.optional_fields {
                user["additionalGids"] = json!(ADDITIONAL_GIDS);
                user["umask"] = json!(UMASK);
            }
            let oci_config = json!({
                "process": {
                    "args": ["/guest-agent", test_setup.test_case],
                    "cwd": "/",
                    "user": user,
                },
            });
            let init_config = krun_init::Builder::from_oci_json(&oci_config.to_string())
                .map_err(|e| anyhow::anyhow!("Builder::from_oci_json: {e:?}"))?
                .build();
            setup_and_run_with_config(1, 256, test_setup, init_config)
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;
    use nix::unistd::{Gid, Uid, getgroups, getresgid, getresuid};
    use std::fs::File;
    use std::os::unix::fs::MetadataExt;

    impl Test for TestInitOciUser {
        fn in_guest(self: Box<Self>) {
            let uid = getresuid().unwrap();
            let gid = getresgid().unwrap();
            assert_eq!(
                [uid.real, uid.effective, uid.saved],
                [Uid::from_raw(UID); 3],
                "workload user IDs"
            );
            assert_eq!(
                [gid.real, gid.effective, gid.saved],
                [Gid::from_raw(GID); 3],
                "workload group IDs"
            );

            let (expected_groups, expected_umask): (&[u32], u32) = if self.optional_fields {
                (&ADDITIONAL_GIDS, UMASK)
            } else {
                (&[], 0o022)
            };
            let mut groups: Vec<_> = getgroups().unwrap().into_iter().map(Gid::as_raw).collect();
            groups.sort_unstable();
            assert_eq!(groups, expected_groups, "workload supplementary groups");

            // Use guest tmpfs so the observed mode depends only on the guest umask.
            let file = File::create_new("/dev/shm/oci-user-test").expect("create test file");
            let mode = file.metadata().expect("stat test file").mode();
            assert_eq!(mode & 0o777, 0o666 & !expected_umask, "new file mode");

            println!("OK");
        }
    }
}
