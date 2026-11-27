use crate::TestCase;

#[cfg(feature = "guest")]
mod guest;
#[cfg(windows)]
mod host;

const GUEST_OK: &str = "WHP_GUEST_OK";
const VSOCK_PORT: u32 = 1234;

enum TestTsiWindows {
    Ipv4,
    Ipv6,
    Ipv4Mapped,
    MappedVsock,
}

pub fn cases() -> [TestCase; 4] {
    [
        TestCase::new("tsi-whp-ipv4", Box::new(TestTsiWindows::Ipv4)),
        TestCase::new("tsi-whp-ipv6", Box::new(TestTsiWindows::Ipv6)),
        TestCase::new("tsi-whp-ipv4-mapped", Box::new(TestTsiWindows::Ipv4Mapped)),
        TestCase::new(
            "tsi-whp-mapped-vsock",
            Box::new(TestTsiWindows::MappedVsock),
        ),
    ]
}
