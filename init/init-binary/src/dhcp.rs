use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::io::{Error as IoError, Read};
use std::mem;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::ops::Range;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::slice;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, anyhow, bail, ensure};
use nix::errno::Errno;
use nix::net::if_;
use nix::sys::socket::{
    self, AddressFamily, MsgFlags, SockFlag, SockProtocol, SockType, SockaddrIn, sockopt,
};
use nix::sys::time::{TimeVal, TimeValLike};
use nix::unistd::{self, ForkResult};

const DHCP_MAX_MESSAGE_SIZE: u16 = 4096;
const DHCP_BUFFER_SIZE: usize = u16::MAX as usize;
/// How long to keep retransmitting a request before giving up. A TAP attached
/// to a bridge with STP can take several seconds to start forwarding, so a
/// single-shot request is easily lost.
const DHCP_RETRY_WINDOW: Duration = Duration::from_secs(8);
/// Receive timeout, and therefore retransmit interval, for each attempt.
const DHCP_RETRY_INTERVAL: Duration = Duration::from_millis(250);
/// How long to wait for a reply to a renewal request.
const DHCP_RENEW_TIMEOUT: Duration = Duration::from_secs(3);
/// BOOTP vendor-specific area size (64) - magic cookie (4)
const DHCP_OPTIONS_SIZE: usize = 60;
const DHCP_SNAME_FIELD: Range<usize> = 44..108;
const DHCP_FILE_FIELD: Range<usize> = 108..236;
const DHCP_OPTIONS_OFFSET: usize = 240;
const DHCP_OPTIONS_END: u8 = 0xff;
const DHCP_OPTION_OVERLOAD: u8 = 52;
const DHCP_CLASSLESS_ROUTES: u8 = 121;
const DHCP_REQUESTED_OPTIONS: &[u8] = &[1, DHCP_CLASSLESS_ROUTES, 3, 6, 26];
const DHCP_ROUTE_METRIC: u32 = 1;
const CONNECTED_ROUTE_METRIC: u32 = DHCP_ROUTE_METRIC + 1;
const DHCP_MSG_OFFER: u8 = 2;
const DHCP_MSG_REQUEST: u8 = 3;
const DHCP_MSG_ACK: u8 = 5;
const DHCP_MSG_NAK: u8 = 6;
/// RFC 2131: BOOTP/DHCP server
const DHCP_SERVER_PORT: u16 = 67;
/// RFC 2131: BOOTP/DHCP client
const DHCP_CLIENT_PORT: u16 = 68;
/// RFC 2131: client-to-server message
const BOOTREQUEST: u8 = 1;
const BOOTREPLY: u8 = 2;
/// IANA hardware type for Ethernet
const HTYPE_ETHERNET: u8 = 1;
/// Ethernet MAC address length in bytes
const HLEN_ETHERNET: u8 = 6;
/// RFC 2131 §2: request broadcast reply (client has no IP yet)
const DHCP_FLAG_BROADCAST: u16 = 0x8000;
/// RFC 2132: marks options as DHCP format (99.130.83.99)
const DHCP_MAGIC_COOKIE: u32 = 0x6382_5363;

// libc doesn't expose ifinfomsg, ifaddrmsg, or rtmsg — define them locally.

#[repr(C)]
struct IfInfoMsg {
    ifi_family: u8,
    _pad: u8,
    ifi_type: u16,
    ifi_index: i32,
    ifi_flags: u32,
    ifi_change: u32,
}

#[repr(C)]
struct IfAddrMsg {
    ifa_family: u8,
    ifa_prefixlen: u8,
    ifa_flags: u8,
    ifa_scope: u8,
    ifa_index: u32,
}

const IFA_RT_PRIORITY: u16 = 9;

#[repr(C)]
struct RtMsg {
    rtm_family: u8,
    rtm_dst_len: u8,
    rtm_src_len: u8,
    rtm_tos: u8,
    rtm_table: u8,
    rtm_protocol: u8,
    rtm_scope: u8,
    rtm_type: u8,
    rtm_flags: u32,
}

/// DHCP Packet structure  (RFC 2131)
#[repr(C, packed)]
struct DhcpPacket {
    /// Message op code / message type
    op: u8,
    /// Hardware address type
    htype: u8,
    /// Hardware address length
    hlen: u8,
    // Client sets to zero
    hops: u8,
    /// Transaction ID
    xid: u32,
    /// Seconds elapsed since client began address acquisition
    secs: u16,
    /// Flags
    flags: u16,
    /// Client IP address
    ciaddr: u32,
    /// 'Your' (client) IP address
    yiaddr: u32,
    /// IP address of next server to use in bootstrap
    siaddr: u32,
    /// Relay agent IP address
    giaddr: u32,
    /// Client hardware address
    chaddr: [u8; 16],
    /// Optional server host name
    sname: [u8; 64],
    /// Boot file name
    file: [u8; 128],
    /// Magic cookie
    magic: u32,
    /// Options
    options: [u8; DHCP_OPTIONS_SIZE],
}

impl DhcpPacket {
    fn zeroed() -> Self {
        // SAFETY: DhcpPacket is plain-old-data with no padding invariants.
        unsafe { mem::zeroed() }
    }

    fn as_bytes(&self) -> &[u8] {
        // SAFETY: packed repr, no padding; reading as bytes is valid.
        unsafe { slice::from_raw_parts(self as *const _ as *const u8, mem::size_of::<Self>()) }
    }
}

struct DhcpOptionsWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> DhcpOptionsWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn push(&mut self, code: u8, data: &[u8]) {
        self.buf[self.pos] = code;
        self.buf[self.pos + 1] = data.len() as u8;
        self.buf[self.pos + 2..self.pos + 2 + data.len()].copy_from_slice(data);
        self.pos += 2 + data.len();
    }

    fn finish_request(mut self) {
        self.push(55, DHCP_REQUESTED_OPTIONS);
        self.push(57, &DHCP_MAX_MESSAGE_SIZE.to_be_bytes());
        self.buf[self.pos] = DHCP_OPTIONS_END;
    }
}

/// Iterator over DHCP options in a TLV (type-length-value) encoded buffer (RFC 2132).
///
/// Each call to `next()` yields `Ok((option_code, data))`. Padding bytes (0x00)
/// are skipped automatically. Iteration stops at the end marker (0xFF) or
/// after yielding `Err(option_code)` for a truncated option.
struct DhcpOptions<'a> {
    remaining: &'a [u8],
}

impl<'a> DhcpOptions<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { remaining: buf }
    }
}

impl<'a> Iterator for DhcpOptions<'a> {
    type Item = Result<(u8, &'a [u8]), u8>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let (&opt, rest) = self.remaining.split_first()?;
            if opt == DHCP_OPTIONS_END {
                self.remaining = &[];
                return None;
            }
            self.remaining = rest;
            if opt == 0 {
                continue;
            }
            let Some((data, rest)) = self
                .remaining
                .split_first()
                .and_then(|(&len, rest)| rest.split_at_checked(len as usize))
            else {
                self.remaining = &[];
                return Some(Err(opt));
            };
            self.remaining = rest;
            return Some(Ok((opt, data)));
        }
    }
}

fn struct_as_bytes<T: Sized>(v: &T) -> &[u8] {
    unsafe { slice::from_raw_parts(v as *const T as *const u8, mem::size_of::<T>()) }
}

/// Add up to half of `d` based on the current time, so concurrently booting
/// VMs do not retransmit in lockstep.
fn jitter(d: Duration) -> Duration {
    let spread = (d.as_millis() as u64 / 2).max(1);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |t| u64::from(t.subsec_nanos()));
    d + Duration::from_millis(now % spread)
}

/// Helper function to send netlink message
fn nl_send(sock: libc::c_int, buf: &[u8]) -> anyhow::Result<()> {
    // Use mem::zeroed() so the opaque nl_pad field is correctly initialised.
    let mut sa: libc::sockaddr_nl = unsafe { mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;

    let iov = libc::iovec {
        iov_base: buf.as_ptr() as *mut _,
        iov_len: buf.len(),
    };
    // Use zeroed() rather than a struct literal: musl's msghdr has private
    // padding fields (__pad1, __pad2) that cannot be named in a literal.
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_name = &sa as *const _ as *mut _;
    msg.msg_namelen = mem::size_of_val(&sa) as u32;
    msg.msg_iov = &iov as *const _ as *mut _;
    msg.msg_iovlen = 1;
    let ret = unsafe { libc::sendmsg(sock, &msg, 0) };
    if ret < 0 {
        bail!("nl_send: {}", IoError::last_os_error());
    }
    Ok(())
}

/// Helper function to receive netlink response
fn nl_recv(sock: libc::c_int, buf: &mut [u8]) -> anyhow::Result<usize> {
    let mut sa: libc::sockaddr_nl = unsafe { mem::zeroed() };
    let iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut _,
        iov_len: buf.len(),
    };
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_name = &mut sa as *mut _ as *mut _;
    msg.msg_namelen = mem::size_of_val(&sa) as u32;
    msg.msg_iov = &iov as *const _ as *mut _;
    msg.msg_iovlen = 1;
    let ret = unsafe { libc::recvmsg(sock, &mut msg, 0) };
    if ret < 0 {
        bail!("nl_recv: {}", IoError::last_os_error());
    }
    Ok(ret as usize)
}

/// Add routing attribute to netlink message
fn add_rtattr(buf: &mut [u8], msg_len: &mut usize, rta_type: u16, data: &[u8]) {
    let rta_len = (4 + data.len()) as u16;
    let aligned_start = (*msg_len + 3) & !3;
    let end = aligned_start + ((rta_len as usize + 3) & !3);
    assert!(end <= buf.len(), "netlink buffer too small");

    buf[aligned_start..aligned_start + 2].copy_from_slice(&rta_len.to_ne_bytes());
    buf[aligned_start + 2..aligned_start + 4].copy_from_slice(&rta_type.to_ne_bytes());
    buf[aligned_start + 4..aligned_start + 4 + data.len()].copy_from_slice(data);
    buf[aligned_start + 4 + data.len()..end].fill(0);

    *msg_len = end;
    buf[0..4].copy_from_slice(&(*msg_len as u32).to_ne_bytes());
}

fn nl_check_ack(buf: &[u8], recv_len: usize, op: &'static str) -> anyhow::Result<()> {
    let min = mem::size_of::<libc::nlmsghdr>() + mem::size_of::<libc::nlmsgerr>();
    if recv_len < min {
        bail!("{op}: netlink response too short");
    }
    let nlmsg_type = u16::from_ne_bytes(buf[4..6].try_into().unwrap());
    if nlmsg_type != libc::NLMSG_ERROR as u16 {
        bail!("{op}: expected NLMSG_ERROR ACK, got type {nlmsg_type}");
    }
    let err_offset = mem::size_of::<libc::nlmsghdr>();
    let err = i32::from_ne_bytes(buf[err_offset..err_offset + 4].try_into().unwrap());
    if err != 0 {
        return Err(Errno::from_raw(-err)).context(op);
    }
    Ok(())
}

fn nl_hdr(buf: &mut [u8], msg_len: usize, nlmsg_type: u16, flags: u16) {
    let nlh = libc::nlmsghdr {
        nlmsg_len: msg_len as u32,
        nlmsg_type,
        nlmsg_flags: flags,
        nlmsg_seq: 1,
        nlmsg_pid: unistd::getpid().as_raw() as u32,
    };
    buf[..mem::size_of_val(&nlh)].copy_from_slice(struct_as_bytes(&nlh));
}

fn set_mtu(nl_sock: libc::c_int, iface_index: i32, mtu: u32) -> anyhow::Result<()> {
    let mut buf = [0u8; 4096];
    let base = mem::size_of::<libc::nlmsghdr>() + mem::size_of::<IfInfoMsg>();
    let mut msg_len = base;

    nl_hdr(
        &mut buf,
        base,
        libc::RTM_NEWLINK,
        (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16,
    );

    let ifi = IfInfoMsg {
        ifi_family: libc::AF_UNSPEC as u8,
        _pad: 0,
        ifi_type: libc::ARPHRD_ETHER,
        ifi_index: iface_index,
        ifi_flags: 0,
        ifi_change: 0,
    };
    let ifi_off = mem::size_of::<libc::nlmsghdr>();
    buf[ifi_off..ifi_off + mem::size_of_val(&ifi)].copy_from_slice(struct_as_bytes(&ifi));

    add_rtattr(&mut buf, &mut msg_len, libc::IFLA_MTU, &mtu.to_ne_bytes());

    nl_send(nl_sock, &buf[..msg_len])?;
    // Receive ACK
    let recv_len = nl_recv(nl_sock, &mut buf)?;
    nl_check_ack(&buf, recv_len, "set_mtu")
}

/// Add or delete IPv4 address
fn mod_addr4(
    nl_sock: libc::c_int,
    iface_index: i32,
    cmd: u16,
    addr: u32,
    prefix_len: u8,
) -> anyhow::Result<()> {
    let mut buf = [0u8; 4096];
    let base = mem::size_of::<libc::nlmsghdr>() + mem::size_of::<IfAddrMsg>();
    let mut msg_len = base;

    let adding = cmd == libc::RTM_NEWADDR;
    let mut flags = libc::NLM_F_REQUEST | libc::NLM_F_ACK;
    if adding {
        flags |= libc::NLM_F_CREATE;
    }
    nl_hdr(&mut buf, base, cmd, flags as u16);

    let ifa = IfAddrMsg {
        ifa_family: libc::AF_INET as u8,
        ifa_prefixlen: prefix_len,
        ifa_flags: 0,
        ifa_scope: libc::RT_SCOPE_UNIVERSE,
        ifa_index: iface_index as u32,
    };
    let ifa_off = mem::size_of::<libc::nlmsghdr>();
    buf[ifa_off..ifa_off + mem::size_of_val(&ifa)].copy_from_slice(struct_as_bytes(&ifa));

    let addr_bytes = addr.to_ne_bytes();
    add_rtattr(&mut buf, &mut msg_len, libc::IFA_LOCAL, &addr_bytes);
    add_rtattr(&mut buf, &mut msg_len, libc::IFA_ADDRESS, &addr_bytes);
    if adding {
        // An advertised route can cover the same prefix as the leased address.
        add_rtattr(
            &mut buf,
            &mut msg_len,
            IFA_RT_PRIORITY,
            &CONNECTED_ROUTE_METRIC.to_ne_bytes(),
        );
    }

    nl_send(nl_sock, &buf[..msg_len])?;
    // Receive ACK
    let recv_len = nl_recv(nl_sock, &mut buf)?;
    nl_check_ack(&buf, recv_len, "mod_addr4")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Route4 {
    destination: Ipv4Addr,
    prefix_len: u8,
    gateway: Option<Ipv4Addr>,
}

/// Add or delete IPv4 route
fn mod_route4(
    nl_sock: libc::c_int,
    iface_index: i32,
    cmd: u16,
    route: &Route4,
) -> anyhow::Result<()> {
    let mut buf = [0u8; 4096];
    let base = mem::size_of::<libc::nlmsghdr>() + mem::size_of::<RtMsg>();
    let mut msg_len = base;

    let mut flags = libc::NLM_F_REQUEST | libc::NLM_F_ACK;
    if cmd == libc::RTM_NEWROUTE {
        flags |= libc::NLM_F_CREATE;
    }
    nl_hdr(&mut buf, base, cmd, flags as u16);

    let rtm = RtMsg {
        rtm_family: libc::AF_INET as u8,
        rtm_dst_len: route.prefix_len,
        rtm_src_len: 0,
        rtm_tos: 0,
        rtm_table: libc::RT_TABLE_MAIN,
        rtm_protocol: libc::RTPROT_BOOT,
        rtm_scope: if route.gateway.is_some() {
            libc::RT_SCOPE_UNIVERSE
        } else {
            libc::RT_SCOPE_LINK
        },
        rtm_type: libc::RTN_UNICAST,
        rtm_flags: 0,
    };
    let rtm_off = mem::size_of::<libc::nlmsghdr>();
    buf[rtm_off..rtm_off + mem::size_of_val(&rtm)].copy_from_slice(struct_as_bytes(&rtm));

    add_rtattr(
        &mut buf,
        &mut msg_len,
        libc::RTA_OIF,
        &(iface_index as u32).to_ne_bytes(),
    );
    add_rtattr(
        &mut buf,
        &mut msg_len,
        libc::RTA_DST,
        &route.destination.octets(),
    );
    if let Some(gateway) = route.gateway {
        add_rtattr(&mut buf, &mut msg_len, libc::RTA_GATEWAY, &gateway.octets());
    }
    // Linux treats a zero metric as a wildcard when deleting routes.
    add_rtattr(
        &mut buf,
        &mut msg_len,
        libc::RTA_PRIORITY,
        &DHCP_ROUTE_METRIC.to_ne_bytes(),
    );

    nl_send(nl_sock, &buf[..msg_len])?;
    // Receive ACK
    let recv_len = nl_recv(nl_sock, &mut buf)?;
    nl_check_ack(&buf, recv_len, "mod_route4")
}

/// Return the DHCP message type (option 53) from a response, or 0
fn dhcp_msg_type(response: &[u8]) -> u8 {
    DhcpOptions::new(response.get(DHCP_OPTIONS_OFFSET..).unwrap_or(&[]))
        .map_while(Result::ok)
        .find(|&(code, _)| code == 53)
        .map(|(_, data)| data)
        .and_then(|data| data.first().copied())
        .unwrap_or(0)
}

fn transaction_id() -> Result<u32, IoError> {
    let mut bytes = [0; 4];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(u32::from_ne_bytes(bytes))
}

fn matches_reply(response: &[u8], request: &DhcpPacket) -> bool {
    response.len() > DHCP_OPTIONS_OFFSET
        && response[0] == BOOTREPLY
        && response[1] == HTYPE_ETHERNET
        && response[2] == HLEN_ETHERNET
        && response[4..8] == request.xid.to_ne_bytes()
        && response[28..34] == request.chaddr[..usize::from(HLEN_ETHERNET)]
        && response[236..240] == DHCP_MAGIC_COOKIE.to_be_bytes()
}

fn recv_dhcp_reply(
    sock: &OwnedFd,
    response: &mut [u8],
    request: &DhcpPacket,
    message_types: &[u8],
    timeout: Duration,
) -> nix::Result<(usize, Option<SockaddrIn>)> {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Errno::EAGAIN);
        }
        let timeout = TimeVal::microseconds(remaining.as_micros().max(1) as i64);
        socket::setsockopt(sock, sockopt::ReceiveTimeout, &timeout)?;

        let (len, from) = match socket::recvfrom::<SockaddrIn>(sock.as_raw_fd(), response) {
            Err(Errno::EINTR) => continue,
            result => result?,
        };
        if matches_reply(&response[..len], request)
            && message_types.contains(&dhcp_msg_type(&response[..len]))
        {
            return Ok((len, from));
        }
    }
}

struct DhcpAck {
    addr: u32,
    options: BTreeMap<u8, Vec<u8>>,
    truncated_classless_routes: bool,
}

impl DhcpAck {
    fn parse(response: &[u8]) -> anyhow::Result<Self> {
        ensure!(
            response.len() > DHCP_OPTIONS_OFFSET,
            "DHCPACK too short ({} bytes)",
            response.len()
        );
        let addr = u32::from_ne_bytes(response[16..20].try_into().unwrap());
        ensure!(addr != libc::INADDR_ANY, "DHCPACK: yiaddr is 0.0.0.0");

        let mut ack = Self {
            addr,
            options: BTreeMap::new(),
            truncated_classless_routes: false,
        };
        ack.collect_options(&response[DHCP_OPTIONS_OFFSET..])?;
        if let Some(&[overload @ 1..=3]) = ack.option(DHCP_OPTION_OVERLOAD) {
            // RFC 3396 processes file before sname regardless of their wire order.
            for (flag, field) in [(1, DHCP_FILE_FIELD), (2, DHCP_SNAME_FIELD)] {
                if overload & flag != 0 {
                    ack.collect_options(&response[field])?;
                }
            }
        }
        Ok(ack)
    }

    fn collect_options(&mut self, field: &[u8]) -> anyhow::Result<()> {
        for option in DhcpOptions::new(field) {
            match option {
                Ok((code, data)) => self
                    .options
                    .entry(code)
                    .or_default()
                    .extend_from_slice(data),
                Err(DHCP_CLASSLESS_ROUTES) => self.truncated_classless_routes = true,
                Err(code) => bail!("truncated DHCP option {code}"),
            }
        }
        Ok(())
    }

    fn option(&self, code: u8) -> Option<&[u8]> {
        self.options.get(&code).map(Vec::as_slice)
    }

    fn option_bytes<const N: usize>(&self, code: u8) -> Option<[u8; N]> {
        self.option(code)?.first_chunk().copied()
    }

    fn prefix_len(&self) -> Option<u8> {
        self.option_bytes(1)
            .map(|mask| u32::from_be_bytes(mask).leading_ones() as u8)
    }

    fn routes_for_renewal(&self) -> anyhow::Result<Option<Vec<Route4>>> {
        // A lease-only ACK can extend the lease using the current configuration.
        let has_configuration = self.truncated_classless_routes
            || DHCP_REQUESTED_OPTIONS
                .iter()
                .any(|code| self.options.contains_key(code));
        has_configuration.then(|| self.routes()).transpose()
    }

    fn routes(&self) -> anyhow::Result<Vec<Route4>> {
        let router = self
            .option_bytes(3)
            .map(Ipv4Addr::from)
            .filter(|gateway| !gateway.is_unspecified());
        let classless = if self.truncated_classless_routes {
            Err(anyhow!("truncated DHCP option 121"))
        } else {
            self.option(DHCP_CLASSLESS_ROUTES)
                .map(parse_classless_routes)
                .transpose()
        };
        match classless {
            Ok(Some(routes)) => return Ok(routes),
            Ok(None) => {}
            Err(error) if router.is_none() => return Err(error),
            Err(error) => eprintln!("Warning: {error}; using DHCP Router option"),
        }
        Ok(router
            .into_iter()
            .map(|gateway| Route4 {
                destination: Ipv4Addr::UNSPECIFIED,
                prefix_len: 0,
                gateway: Some(gateway),
            })
            .collect())
    }
}

/// The address and timers granted by a DHCPACK (RFC 2131 section 4.4.5).
struct Lease {
    addr: u32,
    server_id: [u8; 4],
    lease_secs: u32,
    t1: u32,
    t2: u32,
}

impl Lease {
    fn from_ack(ack: &DhcpAck) -> Self {
        let lease_secs = ack.option_bytes(51).map(u32::from_be_bytes).unwrap_or(0);
        let server_id = ack.option_bytes(54).unwrap_or([0; 4]);
        // RFC 2131 section 4.4.5 defaults when the server sends no T1/T2.
        let t1 = ack
            .option_bytes(58)
            .map(u32::from_be_bytes)
            .unwrap_or(lease_secs / 2);
        let t2 = ack
            .option_bytes(59)
            .map(u32::from_be_bytes)
            .unwrap_or(lease_secs - lease_secs / 8);

        Self {
            addr: ack.addr,
            server_id,
            lease_secs,
            t1,
            t2,
        }
    }
}

fn parse_classless_routes(mut bytes: &[u8]) -> anyhow::Result<Vec<Route4>> {
    ensure!(!bytes.is_empty(), "empty DHCP option 121");
    let mut routes = Vec::new();

    while let Some((&prefix_len, rest)) = bytes.split_first() {
        ensure!(prefix_len <= 32, "invalid DHCP route prefix: {prefix_len}");
        let (prefix, rest) = rest
            .split_at_checked(usize::from(prefix_len).div_ceil(8))
            .context("truncated DHCP route destination")?;
        let (gateway, rest) = rest
            .split_first_chunk::<4>()
            .context("truncated DHCP route gateway")?;

        let mut destination = Ipv4Addr::UNSPECIFIED.octets();
        destination[..prefix.len()].copy_from_slice(prefix);
        let partial_bits = prefix_len % 8;
        if partial_bits != 0 {
            destination[prefix.len() - 1] &= u8::MAX << (8 - partial_bits);
        }
        let gateway = Ipv4Addr::from(*gateway);
        routes.push(Route4 {
            destination: Ipv4Addr::from(destination),
            prefix_len,
            gateway: (!gateway.is_unspecified()).then_some(gateway),
        });
        bytes = rest;
    }

    Ok(routes)
}

fn same_prefix(a: Ipv4Addr, b: Ipv4Addr, prefix_len: u8) -> bool {
    (a.to_bits() ^ b.to_bits()).leading_zeros() >= u32::from(prefix_len)
}

fn prepare_routes(routes: &[Route4], addr: Ipv4Addr, prefix_len: u8) -> Vec<Route4> {
    let mut seen = HashSet::new();
    let (mut link_routes, via_gateway): (Vec<_>, Vec<_>) = routes
        .iter()
        .copied()
        .filter(|route| seen.insert(*route))
        .partition(|route| route.gateway.is_none());

    // Linux validates the next hop when adding a route through a gateway.
    for gateway in via_gateway.iter().filter_map(|route| route.gateway) {
        let connected = prefix_len != 0 && same_prefix(addr, gateway, prefix_len);
        if !connected
            && !link_routes
                .iter()
                .any(|route| same_prefix(route.destination, gateway, route.prefix_len))
        {
            link_routes.push(Route4 {
                destination: gateway,
                prefix_len: 32,
                gateway: None,
            });
        }
    }
    link_routes.extend(via_gateway);
    link_routes
}

fn change_route(
    installed: &mut HashSet<Route4>,
    cmd: u16,
    route: Route4,
    modify: &mut impl FnMut(u16, &Route4) -> anyhow::Result<()>,
) -> anyhow::Result<bool> {
    let adding = cmd == libc::RTM_NEWROUTE;
    let result = modify(cmd, &route);
    match result {
        Ok(()) => {
            if adding {
                installed.insert(route);
            } else {
                installed.remove(&route);
            }
            Ok(true)
        }
        // A matching route may belong to another network configuration.
        Err(error) if adding && error.downcast_ref() == Some(&Errno::EEXIST) => Ok(false),
        Err(error) if !adding && error.downcast_ref() == Some(&Errno::ESRCH) => {
            installed.remove(&route);
            Ok(false)
        }
        Err(error) => Err(error).with_context(|| {
            let action = if adding { "add" } else { "remove" };
            format!("{action} DHCP route {route:?}")
        }),
    }
}

fn reconcile_routes(
    installed: &mut HashSet<Route4>,
    desired: &[Route4],
    mut modify: impl FnMut(u16, &Route4) -> anyhow::Result<()>,
    restore_prefix: impl FnOnce(),
) -> anyhow::Result<()> {
    let mut undo = Vec::new();
    let result = (|| {
        for &route in desired {
            if change_route(installed, libc::RTM_NEWROUTE, route, &mut modify)? {
                undo.push((libc::RTM_DELROUTE, route));
            }
        }

        let desired: HashSet<_> = desired.iter().copied().collect();
        let mut stale: Vec<_> = installed.difference(&desired).copied().collect();
        stale.sort_by_key(|route| route.gateway.is_none());
        for route in stale {
            if change_route(installed, libc::RTM_DELROUTE, route, &mut modify)? {
                undo.push((libc::RTM_NEWROUTE, route));
            }
        }
        Ok(())
    })();
    if result.is_err() {
        // Restoring an old gateway route may require its connected prefix.
        restore_prefix();
        for (cmd, route) in undo.into_iter().rev() {
            if let Err(error) = change_route(installed, cmd, route, &mut modify) {
                eprintln!("[krun-dhcp] could not roll back route change: {error:#}");
            }
        }
    }
    result
}

fn change_prefix(
    netlink: libc::c_int,
    index: i32,
    addr: u32,
    current: &mut u8,
    desired: u8,
) -> anyhow::Result<()> {
    if *current == desired {
        return Ok(());
    }

    mod_addr4(netlink, index, libc::RTM_NEWADDR, addr, desired)
        .context("add renewed DHCP address prefix")?;
    if let Err(error) = mod_addr4(netlink, index, libc::RTM_DELADDR, addr, *current) {
        if let Err(error) = mod_addr4(netlink, index, libc::RTM_DELADDR, addr, desired) {
            eprintln!("[krun-dhcp] could not roll back subnet prefix: {error:#}");
        }
        return Err(error).context("remove prior DHCP address prefix");
    }
    *current = desired;
    Ok(())
}

struct DhcpInterface {
    netlink: OwnedFd,
    index: i32,
    prefix_len: u8,
    installed_routes: HashSet<Route4>,
}

/// Default guest MTU when the DHCP server does not advertise option 26.
///
/// Most bridged networks use 1500-byte Ethernet; assuming a larger MTU makes
/// the guest emit frames the bridge drops, stalling TCP payloads larger than
/// one MSS. Keep the advertised value within the limits of IPv6 and passt.
const DEFAULT_MTU: u16 = 1500;

fn mtu_from_ack(ack: &DhcpAck) -> u16 {
    ack.option_bytes(26)
        .map(u16::from_be_bytes)
        .unwrap_or(DEFAULT_MTU)
        .clamp(1280, 65520)
}

impl DhcpInterface {
    fn configure(&mut self, response: &[u8]) -> anyhow::Result<Lease> {
        let ack = DhcpAck::parse(response)?;
        let prefix_len = ack.prefix_len().unwrap_or(32);
        let routes = prepare_routes(&ack.routes()?, ipv4(ack.addr), prefix_len);
        let mut resolv_conf = String::new();

        for address in ack.option(6).unwrap_or_default().as_chunks::<4>().0 {
            let _ = writeln!(resolv_conf, "nameserver {}", Ipv4Addr::from(*address));
        }
        if !resolv_conf.is_empty()
            && let Err(e) = fs::write("/etc/resolv.conf", &resolv_conf)
        {
            eprintln!("Warning: couldn't write /etc/resolv.conf: {e}");
        }

        mod_addr4(
            self.netlink.as_raw_fd(),
            self.index,
            libc::RTM_NEWADDR,
            ack.addr,
            prefix_len,
        )
        .context("add address from DHCP")?;
        self.prefix_len = prefix_len;
        self.apply_routing(ack.addr, prefix_len, &routes)?;

        let mtu = mtu_from_ack(&ack);
        let _ = set_mtu(self.netlink.as_raw_fd(), self.index, u32::from(mtu));

        Ok(Lease::from_ack(&ack))
    }

    fn apply_renewal(&mut self, ack: &DhcpAck, lease: &Lease) -> anyhow::Result<Lease> {
        ensure!(
            ack.addr == lease.addr,
            "DHCP renewal changed the leased address"
        );
        if let Some(advertised) = ack.routes_for_renewal()? {
            let prefix_len = ack.prefix_len().unwrap_or(self.prefix_len);
            let routes = prepare_routes(&advertised, ipv4(ack.addr), prefix_len);
            self.apply_routing(ack.addr, prefix_len, &routes)?;
        }
        Ok(Lease::from_ack(ack))
    }

    fn apply_routing(
        &mut self,
        addr: u32,
        prefix_len: u8,
        routes: &[Route4],
    ) -> anyhow::Result<()> {
        let netlink = self.netlink.as_raw_fd();
        let index = self.index;
        let previous_prefix = self.prefix_len;
        change_prefix(netlink, index, addr, &mut self.prefix_len, prefix_len)?;

        reconcile_routes(
            &mut self.installed_routes,
            routes,
            |cmd, route| mod_route4(netlink, index, cmd, route),
            || {
                if let Err(error) =
                    change_prefix(netlink, index, addr, &mut self.prefix_len, previous_prefix)
                {
                    eprintln!("[krun-dhcp] could not restore subnet prefix: {error:#}");
                }
            },
        )
    }
}

fn ipv4(addr: u32) -> Ipv4Addr {
    Ipv4Addr::from(addr.to_ne_bytes())
}

enum Reply {
    Ack(Lease),
    Nak,
    None,
}

/// Send a DHCPREQUEST for the current lease and wait DHCP_RENEW_TIMEOUT for a
/// reply. Per RFC 2131 section 4.4.5 the request carries the client's address
/// in 'ciaddr' and, while RENEWING, is unicast to the issuing server.
fn renew(
    sock: &OwnedFd,
    interface: &mut DhcpInterface,
    mac: [u8; 16],
    lease: &Lease,
    server: Ipv4Addr,
) -> Reply {
    let Ok(xid) = transaction_id().inspect_err(|error| {
        eprintln!("[krun-dhcp] could not get a transaction ID: {error}");
    }) else {
        return Reply::None;
    };
    let mut pkt = DhcpPacket::zeroed();
    pkt.op = BOOTREQUEST;
    pkt.htype = HTYPE_ETHERNET;
    pkt.hlen = HLEN_ETHERNET;
    pkt.xid = xid;
    pkt.ciaddr = lease.addr;
    pkt.magic = DHCP_MAGIC_COOKIE.to_be();
    pkt.chaddr = mac;
    let mut opts = DhcpOptionsWriter::new(&mut pkt.options);
    opts.push(53, &[DHCP_MSG_REQUEST]);
    opts.finish_request();

    let dest = SockaddrIn::from(SocketAddrV4::new(server, DHCP_SERVER_PORT));
    if socket::sendto(sock.as_raw_fd(), pkt.as_bytes(), &dest, MsgFlags::empty()).is_err() {
        return Reply::None;
    }

    let mut response = vec![0u8; DHCP_BUFFER_SIZE];
    let Ok((len, _)) = recv_dhcp_reply(
        sock,
        &mut response,
        &pkt,
        &[DHCP_MSG_ACK, DHCP_MSG_NAK],
        DHCP_RENEW_TIMEOUT,
    ) else {
        return Reply::None;
    };
    let response = &response[..len];
    if dhcp_msg_type(response) == DHCP_MSG_NAK {
        return Reply::Nak;
    }
    match DhcpAck::parse(response).and_then(|ack| interface.apply_renewal(&ack, lease)) {
        Ok(next) => Reply::Ack(next),
        Err(error) => {
            eprintln!("[krun-dhcp] could not apply renewed lease: {error:#}");
            Reply::None
        }
    }
}

/// Spawn a child that keeps the lease alive so the server keeps listing the VM
/// as an active client.
///
/// Forks rather than spawning a thread so the loop survives when the parent
/// execs the workload in PID1 mode (a thread would be destroyed by exec; a
/// separate process is not). Safe to call here because do_dhcp() runs before
/// any other threads exist.
fn spawn_renewer(sock: &OwnedFd, mut interface: DhcpInterface, mac: [u8; 16], lease: Lease) {
    if let Ok(ForkResult::Child) = unsafe { unistd::fork() } {
        renew_loop(sock, &mut interface, mac, lease);
        unsafe { libc::_exit(0) };
    }
}

/// Renew at T1 (unicast) and rebind at T2 (broadcast), per RFC 2131 section
/// 4.4.5. Gives up on NAK; otherwise keeps rebinding until a server answers.
fn renew_loop(sock: &OwnedFd, interface: &mut DhcpInterface, mac: [u8; 16], mut lease: Lease) {
    'renew: loop {
        std::thread::sleep(Duration::from_secs(lease.t1.max(1) as u64));

        // RENEWING: unicast to the server that issued the lease.
        match renew(
            sock,
            interface,
            mac,
            &lease,
            Ipv4Addr::from(lease.server_id),
        ) {
            Reply::Ack(next) => {
                lease = next;
                eprintln!(
                    "[krun-dhcp] renewed {} (next in {}s)",
                    ipv4(lease.addr),
                    lease.t1
                );
                continue 'renew;
            }
            Reply::Nak => break,
            Reply::None => {}
        }

        std::thread::sleep(Duration::from_secs(lease.t2.saturating_sub(lease.t1) as u64));

        // REBINDING: broadcast, so any server can extend the lease. Keep trying
        // after expiry too: the workload is already running, so the client
        // cannot stop using the address.
        loop {
            match renew(sock, interface, mac, &lease, Ipv4Addr::BROADCAST) {
                Reply::Ack(next) => {
                    lease = next;
                    eprintln!(
                        "[krun-dhcp] renewed {} (next in {}s)",
                        ipv4(lease.addr),
                        lease.t1
                    );
                    continue 'renew;
                }
                Reply::Nak => break 'renew,
                Reply::None => {}
            }
            std::thread::sleep(Duration::from_secs(
                lease.lease_secs.saturating_sub(lease.t2).max(1) as u64,
            ));
        }
    }
    eprintln!("[krun-dhcp] lease for {} lost", ipv4(lease.addr));
}

/// Perform DHCP discover and configuration for a network interface
///
/// This function:
/// 1. Binds a UDP socket to the interface using SO_BINDTODEVICE
/// 2. Sends a DHCP DISCOVER message with Rapid Commit option
/// 3. When `renew` is set, retransmits the DISCOVER for up to
///    DHCP_RETRY_WINDOW (a lost first request is otherwise fatal on a physical
///    network):
///     - If DHCPACK (Rapic Commit): applies configuration directly
///     - If DHCPOFFER: sends DHCPREQUEST and waits for DHCPACK
///     - If no response: returns success (VM may be IPv6-only)
/// 4. Parses the ACK and configures:
///     - IPv4 address with appropriate prefix length
///     - Classless static routes or a default gateway
///     - DNS servers (overwriting /etc/resolv.conf)
///     - Interface MTU
///
/// When `renew` is set, a worker is also forked to keep the lease renewed
/// (RFC 2131 section 4.4.5) and apply route changes from renewed leases.
pub fn do_dhcp(iface: &str, renew: bool) -> anyhow::Result<()> {
    let iface_index =
        if_::if_nametoindex(iface).with_context(|| format!("if_nametoindex({iface})"))?;

    let raw = Errno::result(unsafe {
        libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE)
    })
    .context("socket(AF_NETLINK)")?;
    let nl_sock = unsafe { OwnedFd::from_raw_fd(raw) };

    let mut nl_sa: libc::sockaddr_nl = unsafe { mem::zeroed() };
    nl_sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    nl_sa.nl_pid = unistd::getpid().as_raw() as u32;
    Errno::result(unsafe {
        libc::bind(
            nl_sock.as_raw_fd(),
            &nl_sa as *const _ as *const libc::sockaddr,
            mem::size_of_val(&nl_sa) as u32,
        )
    })
    .context("bind(netlink)")?;
    let mut interface = DhcpInterface {
        netlink: nl_sock,
        index: iface_index as i32,
        prefix_len: 32,
        installed_routes: HashSet::new(),
    };

    // Send Request (DHCPDISCOVER)
    let sock = socket::socket(
        AddressFamily::Inet,
        SockType::Datagram,
        SockFlag::empty(),
        Some(SockProtocol::Udp),
    )
    .context("socket(AF_INET)")?;

    // Allow broadcast
    socket::setsockopt(&sock, sockopt::Broadcast, &true).context("setsockopt(SO_BROADCAST)")?;
    socket::setsockopt(&sock, sockopt::BindToDevice, &OsString::from(iface))
        .context("setsockopt(SO_BINDTODEVICE)")?;

    // Bind to port 68 (DHCP client)
    let bind_addr = SockaddrIn::from(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, DHCP_CLIENT_PORT));
    socket::bind(sock.as_raw_fd(), &bind_addr).context("bind(UDP DHCP client)")?;

    let mut pkt = DhcpPacket::zeroed();
    pkt.op = BOOTREQUEST;
    pkt.htype = HTYPE_ETHERNET;
    pkt.hlen = HLEN_ETHERNET;
    pkt.xid = transaction_id().context("get DHCP transaction ID")?;
    pkt.flags = DHCP_FLAG_BROADCAST.to_be();
    pkt.magic = DHCP_MAGIC_COOKIE.to_be();

    // Populate chaddr with the interface's MAC address
    let mut mac_ifr: libc::ifreq = unsafe { mem::zeroed() };
    let name_bytes = iface.as_bytes();
    unsafe {
        std::ptr::copy_nonoverlapping(
            name_bytes.as_ptr() as *const libc::c_char,
            mac_ifr.ifr_name.as_mut_ptr(),
            name_bytes.len().min(libc::IFNAMSIZ - 1),
        );
    }
    if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFHWADDR as _, &mut mac_ifr) } < 0 {
        bail!("ioctl(SIOCGIFHWADDR): {}", IoError::last_os_error());
    }
    let sa_data = unsafe { mac_ifr.ifr_ifru.ifru_hwaddr.sa_data };
    for (dst, src) in pkt.chaddr.iter_mut().zip(sa_data.iter().take(6)) {
        // We need to allow the unnecessary cast, because this will cause clippy to fail on aarch64
        // without it
        #[allow(clippy::unnecessary_cast)]
        {
            *dst = *src as u8;
        }
    }

    // Build DHCP options

    let mut opts = DhcpOptionsWriter::new(&mut pkt.options);
    opts.push(53, &[1]); // Discover
    opts.push(80, &[]); // Rapid Commit
    opts.finish_request();

    let dest = SockaddrIn::from(SocketAddrV4::new(Ipv4Addr::BROADCAST, DHCP_SERVER_PORT));

    let interval = jitter(DHCP_RETRY_INTERVAL);
    let pkt_bytes = pkt.as_bytes();
    let mut response = vec![0u8; DHCP_BUFFER_SIZE];
    let deadline = Instant::now() + DHCP_RETRY_WINDOW;
    let (recv_len, from) = loop {
        socket::sendto(sock.as_raw_fd(), pkt_bytes, &dest, MsgFlags::empty())
            .context("sendto(DISCOVER)")?;

        let timeout = interval.min(deadline.saturating_duration_since(Instant::now()));
        match recv_dhcp_reply(
            &sock,
            &mut response,
            &pkt,
            &[DHCP_MSG_OFFER, DHCP_MSG_ACK],
            timeout,
        ) {
            Ok(r) => break r,
            Err(Errno::EAGAIN) => {
                if !renew || Instant::now() >= deadline {
                    return Ok(()); // no DHCP server answered
                }
            }
            Err(e) => bail!("recvfrom: {e}"),
        }
    };

    let lease = if dhcp_msg_type(&response[..recv_len]) == DHCP_MSG_ACK {
        interface.configure(&response[..recv_len])?
    } else {
        // DHCPOFFER - complete the 4-way handshake by sending DHCPREQUEST and waiting for DHCPACK.
        // Servers without Rapid Commit (e.g. gvproxy) require this.
        let offered_addr = u32::from_ne_bytes(response[16..20].try_into().unwrap());
        let server_addr = from.map(|a| a.ip().octets()).unwrap_or([0; 4]);

        pkt.options = [0; DHCP_OPTIONS_SIZE];
        let mut opts = DhcpOptionsWriter::new(&mut pkt.options);
        opts.push(53, &[DHCP_MSG_REQUEST]);
        opts.push(50, &offered_addr.to_ne_bytes()); // Requested IP
        opts.push(54, &server_addr); // Server ID
        opts.finish_request();

        let pkt_bytes = pkt.as_bytes();
        let deadline = Instant::now() + DHCP_RETRY_WINDOW;
        let (recv_len2, _) = loop {
            socket::sendto(sock.as_raw_fd(), pkt_bytes, &dest, MsgFlags::empty())
                .context("sendto(REQUEST)")?;

            let timeout = interval.min(deadline.saturating_duration_since(Instant::now()));
            match recv_dhcp_reply(&sock, &mut response, &pkt, &[DHCP_MSG_ACK], timeout) {
                Ok(r) => break r,
                Err(Errno::EAGAIN) => {
                    if !renew || Instant::now() >= deadline {
                        bail!("no DHCPACK received");
                    }
                }
                Err(e) => bail!("recvfrom(DHCPACK): {e}"),
            }
        };
        interface.configure(&response[..recv_len2])?
    };

    // Only keep the lease alive when the caller asks for it; a zero or
    // infinite lease has nothing to renew.
    if renew && lease.lease_secs > 0 && lease.lease_secs != u32::MAX {
        spawn_renewer(&sock, interface, pkt.chaddr, lease);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn option_field(opts: &[(u8, &[u8])]) -> Vec<u8> {
        let mut buf = Vec::new();
        for (code, data) in opts {
            buf.push(*code);
            buf.push(data.len() as u8);
            buf.extend_from_slice(data);
        }
        buf.push(DHCP_OPTIONS_END);
        buf
    }

    fn ack(addr: [u8; 4], opts: &[(u8, &[u8])]) -> Vec<u8> {
        let mut buf = vec![0u8; DHCP_OPTIONS_OFFSET - 4];
        buf[16..20].copy_from_slice(&addr);
        buf.extend_from_slice(&DHCP_MAGIC_COOKIE.to_be_bytes());
        buf.extend(option_field(opts));
        buf
    }

    #[test]
    fn replies_must_match_the_request_transaction_and_client() {
        let mut request = DhcpPacket::zeroed();
        request.xid = 0x0102_0304u32.to_be();
        request.chaddr[..6].copy_from_slice(&[2, 3, 4, 5, 6, 7]);

        let mut response = ack([192, 0, 2, 17], &[(53, &[DHCP_MSG_ACK])]);
        response[..3].copy_from_slice(&[BOOTREPLY, HTYPE_ETHERNET, HLEN_ETHERNET]);
        response[4..8].copy_from_slice(&request.xid.to_ne_bytes());
        response[28..34].copy_from_slice(&request.chaddr[..6]);

        assert!(matches_reply(&response, &request));
        assert!(!matches_reply(&response[..DHCP_OPTIONS_OFFSET], &request));
        response[4] ^= 1;
        assert!(!matches_reply(&response, &request));
        response[4] ^= 1;
        response[28] ^= 1;
        assert!(!matches_reply(&response, &request));
    }

    #[test]
    fn classless_routes_span_overloaded_fields_and_override_router() {
        let addr = [192, 0, 2, 17];
        let mut response = ack(
            addr,
            &[
                (DHCP_CLASSLESS_ROUTES, &[0, 192]),
                (DHCP_OPTION_OVERLOAD, &[3]),
                (3, &[192, 0, 2, 254]),
            ],
        );
        let file = option_field(&[(DHCP_CLASSLESS_ROUTES, &[0, 2])]);
        response[DHCP_FILE_FIELD][..file.len()].copy_from_slice(&file);
        let sname = option_field(&[(
            DHCP_CLASSLESS_ROUTES,
            &[
                1, // End of the default route
                32, 192, 0, 2, 1, 0, 0, 0, 0, // Gateway link route
                32, 192, 0, 2, 1, 0, 0, 0, 0, // Duplicate link route
                25, 198, 51, 100, 193, 192, 0, 2, 1, // Non-byte-aligned prefix
            ],
        )]);
        response[DHCP_SNAME_FIELD][..sname.len()].copy_from_slice(&sname);
        let routes = DhcpAck::parse(&response).unwrap().routes().unwrap();
        let gateway = Ipv4Addr::new(192, 0, 2, 1);
        assert_eq!(
            prepare_routes(&routes, Ipv4Addr::from(addr), 32),
            [
                Route4 {
                    destination: gateway,
                    prefix_len: 32,
                    gateway: None,
                },
                Route4 {
                    destination: Ipv4Addr::UNSPECIFIED,
                    prefix_len: 0,
                    gateway: Some(gateway),
                },
                Route4 {
                    destination: Ipv4Addr::new(198, 51, 100, 128),
                    prefix_len: 25,
                    gateway: Some(gateway),
                },
            ]
        );
    }

    #[test]
    fn classless_default_route_in_overloaded_file() {
        let mut response = ack([192, 0, 2, 17], &[(DHCP_OPTION_OVERLOAD, &[1])]);
        let file = option_field(&[(DHCP_CLASSLESS_ROUTES, &[0, 192, 0, 2, 1])]);
        response[DHCP_FILE_FIELD][..file.len()].copy_from_slice(&file);

        assert_eq!(
            DhcpAck::parse(&response).unwrap().routes().unwrap(),
            [Route4 {
                destination: Ipv4Addr::UNSPECIFIED,
                prefix_len: 0,
                gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
            }]
        );
    }

    #[test]
    fn off_subnet_gateway_gets_one_link_route() {
        let gateway = Ipv4Addr::new(198, 51, 100, 1);
        let default_route = Route4 {
            destination: Ipv4Addr::UNSPECIFIED,
            prefix_len: 0,
            gateway: Some(gateway),
        };
        let network_route = Route4 {
            destination: Ipv4Addr::new(203, 0, 113, 0),
            prefix_len: 24,
            gateway: Some(gateway),
        };
        assert_eq!(
            prepare_routes(
                &[default_route, network_route],
                Ipv4Addr::new(192, 0, 2, 17),
                32,
            ),
            [
                Route4 {
                    destination: gateway,
                    prefix_len: 32,
                    gateway: None,
                },
                default_route,
                network_route,
            ]
        );
    }

    #[test]
    fn gateway_gets_link_route_without_a_connected_prefix() {
        let addr = [192, 0, 2, 17];
        let gateway = Ipv4Addr::new(198, 51, 100, 1);
        for (mask, prefix_len) in [(None, 32), (Some([0; 4]), 0)] {
            let routes = [0, 198, 51, 100, 1];
            let mut options = vec![(DHCP_CLASSLESS_ROUTES, routes.as_slice())];
            if let Some(mask) = &mask {
                options.push((1, mask));
            }
            let response = ack(addr, &options);
            let ack = DhcpAck::parse(&response).unwrap();
            assert_eq!(ack.prefix_len(), mask.map(|_| prefix_len));
            assert_eq!(
                prepare_routes(
                    &ack.routes().unwrap(),
                    ipv4(ack.addr),
                    ack.prefix_len().unwrap_or(32),
                ),
                [
                    Route4 {
                        destination: gateway,
                        prefix_len: 32,
                        gateway: None,
                    },
                    Route4 {
                        destination: Ipv4Addr::UNSPECIFIED,
                        prefix_len: 0,
                        gateway: Some(gateway),
                    },
                ]
            );
        }
    }

    #[test]
    fn reconcile_routes_updates_owned_routes_and_preserves_existing_routes() {
        let old_gateway = Ipv4Addr::new(198, 51, 100, 1);
        let new_gateway = Ipv4Addr::new(198, 51, 100, 2);
        let old_link = Route4 {
            destination: old_gateway,
            prefix_len: 32,
            gateway: None,
        };
        let old_default = Route4 {
            destination: Ipv4Addr::UNSPECIFIED,
            prefix_len: 0,
            gateway: Some(old_gateway),
        };
        let existing_link = Route4 {
            destination: new_gateway,
            ..old_link
        };
        let new_default = Route4 {
            gateway: Some(new_gateway),
            ..old_default
        };

        let mut installed = HashSet::from([old_link, old_default]);
        let mut changes = Vec::new();
        reconcile_routes(
            &mut installed,
            &[existing_link, new_default],
            |cmd, route| {
                changes.push((cmd, *route));
                if *route == existing_link {
                    return Err(Errno::EEXIST).context("mod_route4");
                }
                Ok(())
            },
            || panic!("unexpected route rollback"),
        )
        .unwrap();

        assert_eq!(
            changes,
            [
                (libc::RTM_NEWROUTE, existing_link),
                (libc::RTM_NEWROUTE, new_default),
                (libc::RTM_DELROUTE, old_default),
                (libc::RTM_DELROUTE, old_link),
            ]
        );
        assert_eq!(installed, HashSet::from([new_default]));
    }

    #[test]
    fn reconcile_routes_rolls_back_additions_after_a_failure() {
        let link = Route4 {
            destination: Ipv4Addr::new(198, 51, 100, 1),
            prefix_len: 32,
            gateway: None,
        };
        let default = Route4 {
            destination: Ipv4Addr::UNSPECIFIED,
            prefix_len: 0,
            gateway: Some(link.destination),
        };
        let mut installed = HashSet::new();
        let mut changes = Vec::new();
        let error = reconcile_routes(
            &mut installed,
            &[link, default],
            |cmd, route| {
                changes.push((cmd, *route));
                if *route == default {
                    return Err(Errno::ENETUNREACH).context("mod_route4");
                }
                Ok(())
            },
            || {},
        )
        .unwrap_err();
        assert_eq!(error.downcast_ref(), Some(&Errno::ENETUNREACH));
        assert!(installed.is_empty());
        assert_eq!(
            changes,
            [
                (libc::RTM_NEWROUTE, link),
                (libc::RTM_NEWROUTE, default),
                (libc::RTM_DELROUTE, link),
            ]
        );
    }

    #[test]
    fn reconcile_routes_restores_removed_routes_after_a_failure() {
        let old_link = Route4 {
            destination: Ipv4Addr::new(198, 51, 100, 1),
            prefix_len: 32,
            gateway: None,
        };
        let old_default = Route4 {
            destination: Ipv4Addr::UNSPECIFIED,
            prefix_len: 0,
            gateway: Some(old_link.destination),
        };
        let new_default = Route4 {
            gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
            ..old_default
        };
        let mut installed = HashSet::from([old_default, old_link]);
        let prefix_restored = Cell::new(false);
        let mut changes = Vec::new();

        let error = reconcile_routes(
            &mut installed,
            &[new_default],
            |cmd, route| {
                changes.push((cmd, *route));
                if (cmd, *route) == (libc::RTM_DELROUTE, old_link) {
                    return Err(Errno::EPERM).context("mod_route4");
                }
                if (cmd, *route) == (libc::RTM_NEWROUTE, old_default) {
                    assert!(prefix_restored.get());
                }
                Ok(())
            },
            || prefix_restored.set(true),
        )
        .unwrap_err();
        assert_eq!(error.downcast_ref(), Some(&Errno::EPERM));
        assert_eq!(installed, HashSet::from([old_default, old_link]));
        assert_eq!(
            changes,
            [
                (libc::RTM_NEWROUTE, new_default),
                (libc::RTM_DELROUTE, old_default),
                (libc::RTM_DELROUTE, old_link),
                (libc::RTM_NEWROUTE, old_default),
                (libc::RTM_DELROUTE, new_default),
            ]
        );
    }

    #[test]
    fn reads_classless_routes_from_a_large_ack() {
        let bytes = (1..=40)
            .flat_map(|host| [32, 203, 0, 113, host, 0, 0, 0, 0])
            .chain([0, 192, 0, 2, 1])
            .collect::<Vec<_>>();
        let options = bytes
            .chunks(255)
            .map(|chunk| (DHCP_CLASSLESS_ROUTES, chunk))
            .collect::<Vec<_>>();
        let response = ack([192, 0, 2, 17], &options);
        assert!((577..=DHCP_BUFFER_SIZE).contains(&response.len()));
        let routes = DhcpAck::parse(&response).unwrap().routes().unwrap();
        assert_eq!(routes.len(), 41);
        assert_eq!(
            routes[40],
            Route4 {
                destination: Ipv4Addr::UNSPECIFIED,
                prefix_len: 0,
                gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
            }
        );
    }

    #[test]
    fn client_messages_request_routes_and_advertise_maximum_size() {
        let mut buf = [0; DHCP_OPTIONS_SIZE];
        DhcpOptionsWriter::new(&mut buf).finish_request();
        assert_eq!(
            DhcpOptions::new(&buf)
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
            [
                (55, &[1, DHCP_CLASSLESS_ROUTES, 3, 6, 26][..]),
                (57, &DHCP_MAX_MESSAGE_SIZE.to_be_bytes()[..]),
            ]
        );
    }

    #[test]
    fn router_option_supplies_default_route_without_classless_routes() {
        let router = Ipv4Addr::new(192, 0, 2, 1);
        let response = ack([192, 0, 2, 17], &[(3, &router.octets())]);
        assert_eq!(
            DhcpAck::parse(&response).unwrap().routes().unwrap(),
            [Route4 {
                destination: Ipv4Addr::UNSPECIFIED,
                prefix_len: 0,
                gateway: Some(router),
            }]
        );
    }

    #[test]
    fn renewal_with_network_settings_can_withdraw_all_routes() {
        let response = ack(
            [192, 0, 2, 17],
            &[(1, &[255, 255, 255, 0]), (26, &1500u16.to_be_bytes())],
        );
        let ack = DhcpAck::parse(&response).unwrap();
        assert_eq!(ack.routes_for_renewal().unwrap(), Some(Vec::new()));
    }

    #[test]
    fn mtu_defaults_to_ethernet_when_option_26_is_absent() {
        let mtu = |opts: &[(u8, &[u8])]| {
            mtu_from_ack(&DhcpAck::parse(&ack([192, 0, 2, 17], opts)).unwrap())
        };
        assert_eq!(mtu(&[]), 1500);
        assert_eq!(mtu(&[(26, &1500u16.to_be_bytes())]), 1500);
        assert_eq!(mtu(&[(26, &1400u16.to_be_bytes())]), 1400);
        assert_eq!(mtu(&[(26, &9000u16.to_be_bytes())]), 9000);
        assert_eq!(mtu(&[(26, &1000u16.to_be_bytes())]), 1280);
        assert_eq!(mtu(&[(26, &65535u16.to_be_bytes())]), 65520);
    }

    #[test]
    fn lease_only_renewal_leaves_routes_in_place() {
        let response = ack(
            [192, 0, 2, 17],
            &[(51, &1200u32.to_be_bytes()), (54, &[192, 0, 2, 1])],
        );
        let ack = DhcpAck::parse(&response).unwrap();
        assert_eq!(ack.routes_for_renewal().unwrap(), None);
    }

    #[test]
    fn malformed_classless_routes_fall_back_to_router_option() {
        let router = Ipv4Addr::new(192, 0, 2, 1);
        let fallback = [Route4 {
            destination: Ipv4Addr::UNSPECIFIED,
            prefix_len: 0,
            gateway: Some(router),
        }];
        for bytes in [
            &[][..],
            &[33][..],
            &[32, 192, 0][..],
            &[0, 192, 0, 2][..],
            &[0, 192, 0, 2, 254, 33][..],
        ] {
            let response = ack(
                [192, 0, 2, 17],
                &[(DHCP_CLASSLESS_ROUTES, bytes), (3, &router.octets())],
            );
            assert_eq!(
                DhcpAck::parse(&response).unwrap().routes().unwrap(),
                fallback
            );
        }

        let mut response = ack(
            [192, 0, 2, 17],
            &[(3, &router.octets()), (DHCP_CLASSLESS_ROUTES, &[0; 5])],
        );
        response.truncate(response.len() - 2);
        assert_eq!(
            DhcpAck::parse(&response).unwrap().routes().unwrap(),
            fallback
        );
    }

    #[test]
    fn rejects_malformed_classless_routes_without_router_option() {
        for (bytes, expected) in [
            (&[][..], "empty DHCP option 121"),
            (&[33][..], "invalid DHCP route prefix: 33"),
            (&[32, 192, 0][..], "truncated DHCP route destination"),
            (&[0, 192, 0, 2][..], "truncated DHCP route gateway"),
        ] {
            let response = ack([192, 0, 2, 17], &[(DHCP_CLASSLESS_ROUTES, bytes)]);
            let error = DhcpAck::parse(&response).unwrap().routes().unwrap_err();
            assert_eq!(error.to_string(), expected);
        }

        let mut response = ack([192, 0, 2, 17], &[(DHCP_CLASSLESS_ROUTES, &[0; 5])]);
        response.truncate(response.len() - 2);
        let error = DhcpAck::parse(&response).unwrap().routes().unwrap_err();
        assert_eq!(error.to_string(), "truncated DHCP option 121");
    }

    #[test]
    fn lease_defaults_to_rfc_timers() {
        let r = ack(
            [192, 168, 1, 5],
            &[(51, &3600u32.to_be_bytes()), (54, &[192, 168, 1, 1])],
        );
        let lease = Lease::from_ack(&DhcpAck::parse(&r).unwrap());
        assert_eq!(lease.addr, u32::from_ne_bytes([192, 168, 1, 5]));
        assert_eq!(lease.lease_secs, 3600);
        assert_eq!(lease.server_id, [192, 168, 1, 1]);
        assert_eq!((lease.t1, lease.t2), (1800, 3150));
    }

    #[test]
    fn lease_honours_server_timers() {
        let r = ack(
            [10, 0, 0, 5],
            &[
                (51, &300u32.to_be_bytes()),
                (58, &150u32.to_be_bytes()),
                (59, &262u32.to_be_bytes()),
            ],
        );
        let lease = Lease::from_ack(&DhcpAck::parse(&r).unwrap());
        assert_eq!((lease.t1, lease.t2), (150, 262));
    }

    #[test]
    fn infinite_lease_does_not_overflow() {
        let r = ack([10, 0, 0, 5], &[(51, &u32::MAX.to_be_bytes())]);
        let lease = Lease::from_ack(&DhcpAck::parse(&r).unwrap());
        assert_eq!(lease.lease_secs, u32::MAX);
        assert!(lease.t2 >= lease.t1);
    }

    #[test]
    fn rejects_unset_yiaddr() {
        let r = ack([0, 0, 0, 0], &[(51, &3600u32.to_be_bytes())]);
        assert!(DhcpAck::parse(&r).is_err());
    }

    #[test]
    fn reads_options_and_message_type() {
        let lease_secs = 3600u32.to_be_bytes();
        let r = ack(
            [10, 0, 0, 5],
            &[
                (53, &[DHCP_MSG_ACK]),
                (51, &lease_secs[..2]),
                (51, &lease_secs[2..]),
            ],
        );
        assert_eq!(dhcp_msg_type(&r), DHCP_MSG_ACK);
        let reply = DhcpAck::parse(&r).unwrap();
        assert_eq!(reply.option_bytes(51), Some(lease_secs));
        assert!(reply.option(58).is_none());
    }

    #[test]
    fn jitter_stays_within_half_interval() {
        let d = Duration::from_millis(250);
        for _ in 0..100 {
            let j = jitter(d);
            assert!(j >= d && j <= d + d / 2, "{j:?}");
        }
    }
}
