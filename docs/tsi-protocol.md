# TSIv4 wire protocol (development)

TSIv4 requires a matching guest kernel. The paired Linux implementation is
`net/tsi/af_tsi.{h,c}`; its contract is documented in
`Documentation/networking/tsi.rst`. There is no TSIv3 negotiation or fallback.
Firmware loading requires libkrunfw ABI 6, verified through
`krunfw_get_version()` before reading kernel data. Linux/macOS use ABI 6 library
names; Windows checks the same export in `libkrunfw.dll`. Missing exports and
older or future ABI values are rejected with a `PayloadError::Libkrunfw`. External kernels
must supply the matching TSIv4 implementation.

Control messages carry a 24-byte common header before their operation body:

| Offset | Bytes | Field (little endian) |
| --- | --- | --- |
| 0 | 4 | Version = 4 |
| 4 | 4 | Operation ID |
| 8 | 8 | Nonzero request ID, echoed unchanged |
| 16 | 4 | Payload length, excluding this header |
| 20 | 4 | Flags: 0 request, 1 response, 2 one-way request |

Other flag bits are reserved. Packet lengths must be exact. Requests target host
CID 2, VSOCK port 621. Responses originate at host CID 2, port 621, and target
each guest socket's private control port. The guest validates source, version,
operation, ID, flags, result and length. IDs remain distinct across sockets and
control port reuse within a guest boot; late replies do not extend the deadline.
Async TCP connect and accept replies retain the originating request ID.
Operation ID 0 is invalid. Control operation IDs are assigned independently
of VSOCK ports.

| Operation ID | Request body | Reply body | Operation |
| --- | --- | --- | --- |
| 1 | 12 | 4 | Create proxy |
| 2 | 136 | 4 | Connect: data port, address length, 128-byte address |
| 3 | 12 | 136 | Get name: data port, peer port, peer selector |
| 4 | 144 | 8 | Listen: data port, listener port, backlog, address length, address |
| 5 | 8 | 4 | Accept accounting: data port, flags = 0 |
| 6 | 8 | None | Release: data port, peer port, one-way |
| 7 | 4 | 4 | Disconnect INET datagram proxy: data port |
| 8 | 20 | 4 | Set integer socket option |
| 9 | 16 | 8 | Get integer socket option |
| 10 | 136 | 4 | Bind INET datagram: data port, address length, 128-byte address |
| 11 | 0 | 24 | Query capabilities |
| 12 | 16 | 16 | Activate extensions for a proxy |

Fields are 32-bit unless stated otherwise; unused address bytes are zero.
Replies begin with a signed 32-bit result: zero or a negative Linux errno.
GETNAME adds a 32-bit address length and a zero-padded 128-byte Linux sockaddr;
on errors, both are zero. Selector 0 requests the local name; selector 1 requests
the peer. The guest normalizes internal nonzero Linux peer selectors to 1.
Address lengths are concrete sockaddr sizes, not sockaddr_storage capacity.
Malformed recoverable requests receive EPROTO, unsupported versions receive
EPROTONOSUPPORT, and well-formed unknown operations receive EOPNOTSUPP in a
four-byte result. Invalid one-way requests or unidentifiable headers are dropped.

The capability reply contains a signed result, a reserved zero word, a 64-bit
service availability mask and a 64-bit supported extension mask. Service bits
0, 1 and 2 report INET, UNIX and ICMP proxy availability for this VM. These
describe existing baseline operations and do not require activation. The
activation request contains the guest data
port, a reserved zero word and a 64-bit requested mask. Its reply contains a
signed result, a reserved zero word and the activated mask. Unknown requested
bits return EOPNOTSUPP. ABI 6 advertises no optional extensions. A proxy uses
baseline framing until it accepts an explicit activation request; a query alone
never changes what the host sends. Future extensions must preserve these
baseline bodies and define a feature bit before changing host-sent frames.

The guest queries once before its first proxy CREATE on a VSOCK transport and
caches a successful reply. Transport reset invalidates the cache. A lost query
reply leaves the proxy on baseline framing and permits a later query retry.
Nonblocking connect performs discovery in its existing setup worker.

Local control waits have a five-second deadline. Blocking stream connect is
interruptible and uses the smaller of SO_SNDTIMEO and 120 seconds. GETNAME and
ordinary GETOPT defer ordinary signals while remaining killable, with the same
deadline. This avoids spurious EINTR from synchronous metadata queries, such as
dnsmasq handling SIGCHLD. Create, datagram connect, listen, accept accounting and
SETOPT finish their bounded wait despite signals. GETOPT of SO_ERROR also waits
through signals because the read clears the host error. Failed GETNAME/GETOPT
exchanges do not break the control channel. A failed state-changing exchange leaves host state uncertain:
the guest returns the exchange error and later control/data operations fail with
EIO until close. Close still releases the proxy; an interrupted connect requires
a new socket. Normal host-reported errors do not break the control channel.

IPv4/IPv6 nonblocking stream connects return EINPROGRESS and continue in the
guest, first attempting the native endpoint and then the host proxy on failure.
A repeated pending connect returns EALREADY. The application socket becomes
ready only after native success or both host TCP and data VSOCK completion.
SO_ERROR is zero while pending; a failed completion wakes writable/error
waiters and supplies its errno once, then zero. Connecting an established
stream returns EISCONN. This uses the existing CONNECT wire operation.

The total async setup deadline is the smaller of the initial SO_SNDTIMEO and
120 seconds; timeout requires close because host state may be uncertain.
Closing cancels guest setup and releases the proxy without waiting for the
remote TCP deadline. Transport/control notifications and a timer drive setup;
there is no worker parked for every pending TCP connection. While pending,
send/recv and ioctl return EAGAIN, getpeername returns ENOTCONN, and getsockname
reports the native local endpoint. Option getters read local values, and
setters return EAGAIN except local receive/send timeouts. Updating a timeout
does not extend the active deadline. bind/listen/accept return EINVAL and
shutdown returns ENOTCONN. UNIX streams retain the existing connect path.
These rules prioritize event-loop progress over full native equivalence.

LISTEN's reply body contains a signed 32-bit result and a 32-bit policy flags
word. Bit 0 selects strict host publication; reserved bits are rejected. The
host sets it from VM configuration, independently of guest request contents.
UNIX replies leave it zero. The unreleased TSIv4 guest/host must agree on this
eight-byte reply; there is no compatibility fallback for the former body.

Proxy creation's 12-byte body is:

| Offset | Bytes | Field (little endian) |
| --- | --- | --- |
| 0 | 4 | Guest data VSOCK port |
| 4 | 2 | Linux address family |
| 6 | 2 | Linux socket type |
| 8 | 4 | Linux socket protocol |

INET streams support protocol 0 or TCP (6); INET datagrams support 0 or UDP (17).
Linux and macOS hosts also support IPv4 ICMP (1) and IPv6 ICMPv6 (58) datagram ping sockets.
UNIX sockets support protocol 0, subject to platform support. Other protocols
return EPROTONOSUPPORT instead of silently becoming TCP/UDP. Creation errors and
host permission failures are explicit. Duplicate creation returns EADDRINUSE
without replacing the existing proxy. The guest retains the data port for
close-time cleanup if creation's reply is lost.

Explicit INET datagram bind reserves a native guest endpoint, creates the host
proxy, replays cached options, then sends BIND (10). Its body has the same
layout as CONNECT. The host binds the requested address and guest-selected port,
applying an existing guest:host port override, and registers receive interest
before replying. Incoming host datagrams work before the first outgoing send.
No automatic SO_REUSEPORT is added. Mappings override ports; they are not an
allowlist, and existing impersonation flags and host bind permissions apply.

For bind(0), the guest chooses a nonzero port. Explicitly bound local names
continue to describe the guest endpoint even with a mapped host port or after
proxy sends. That port stays reserved through AF_UNSPEC disconnect. Unconnected
receive still checks both guest-native and proxy queues; a matching native
listener retains destination precedence, so identical host/guest tuples remain
ambiguous. Implicitly bound outgoing UDP keeps lazy host allocation and host
endpoint reporting. UNIX datagrams keep the existing binding path.

Host publication failures are returned to the application. After a partial bind,
close is required and later operations return EIO: the two endpoints cannot be
rolled back atomically while retaining arbitrary native socket tuning. Datagram
proxy release is immediate, without TCP's deferred reaper. This requires the
paired TSIv4 host implementation; it does not negotiate with older kernels.

Proxied INET and UNIX datagrams use port 622 with one frame for address and
payload. Replies originate at host CID 2, port 622, and carry the actual sender
of each packet.

| Offset | Bytes | Field |
| --- | --- | --- |
| 0 | 4 | Version = 4, little endian |
| 4 | 4 | Address length, little endian: IPv4 16 / IPv6 28 / UNIX 2–110 |
| 8 | 4 | Original payload length, little endian |
| 12 | 4 | Flags, little endian: bit 0 = truncated, bit 1 = packet-info, bit 2 = TTL/hop-limit |
| 16 | 128 | Linux socket address followed by zero padding |
| 144 | 4 | Host ingress interface index, little endian; zero on guest sends |
| 148 | 4 | Reply TTL/hop-limit, little endian; zero without bit 2 |
| 152 | 16 | Destination IP on receive; selected source IP on send |
| 168 | N | Payload, including an empty payload |

Address family and IPv6 scope ID are little endian; ports, IP bytes and IPv6
flowinfo are in network order. The frame is limited to 65536 bytes, leaving a
65368-byte proxied send payload limit. Oversized guest sends return EMSGSIZE.
Receivers validate all fields before delivering data. A truncated receive may
carry fewer bytes than the original payload length. The original length can
reach 65535 for INET and `INT_MAX` for UNIX. Hosts report the original length
when their socket API provides it and always flag truncation.

The frame is transparent to applications. An empty payload is a datagram.
`MSG_PEEK` retains it and `MSG_TRUNC` follows guest receive semantics.
Datagram sends are asynchronous. The private guest data socket connects to the
host VSOCK endpoint even if the application socket is unconnected. The host
socket enforces connected peer filtering.

On the VSOCK transport, datagram RW packets carry boundary flags
(`VIRTIO_VSOCK_DGRAM_START`, `VIRTIO_VSOCK_DGRAM_EOM`). Every host reply
carries both flags when it fits one packet; a frame larger than a guest RX
buffer is split into consecutive fragments, with START on the first and EOM on
the last, which the guest reassembles. The device forwards only whole guest
datagrams: a data packet missing either boundary is a fragment it cannot
reassemble and is dropped.

On Linux hosts, UNIX frames carry a Linux `sockaddr_un`: a little endian
`AF_UNIX` followed by the pathname or the abstract name with its leading NUL.
An unnamed sender has address length 2. Destinations require an address longer
than 2 bytes. Packet info and hop limit fields and flags are zero for UNIX.
The proxy obtains an abstract reply address before its first send. A connected
send carries the connected peer address; a `sendto()` override applies only
to that datagram. UNIX ancillary messages, including file descriptors, are
outside the proxy protocol.

When packet-info is present, the IP address is nonzero. IPv4 occupies the first
four bytes with twelve zero bytes; IPv6 uses all sixteen. Absent packet-info
requires zero interface/address fields. Reply flag bit 2 requires packet-info and
a TTL/hop-limit in the range 0..255; without that flag the word at offset 148 is
zero. Guest sends cannot specify a host interface index or use truncation or
TTL/hop-limit flags.
The 168-byte header and compact operation IDs require the paired ABI 6
host and guest.

The host captures destination IP and ingress interface using native packet-info.
When enabled, guest `IP_PKTINFO` / `IPV6_PKTINFO` reports the destination IP,
including for wildcard/implicit binds. Its interface index is guest-local: use
the socket's bound device, otherwise an interface owning that IP, otherwise
loopback. Host interface indices are not exposed as guest indices. Short
control buffers set `MSG_CTRUNC`. A fixed guest-local bind can supply packet-info
when a frame lacks it.

Linux hosts also capture the reply IPv4 TTL / IPv6 hop-limit. When the guest
enables `IP_RECVTTL` / `IPV6_RECVHOPLIMIT`, `recvmsg` delivers the corresponding
`IP_TTL` / `IPV6_HOPLIMIT` control message. This is receive metadata only.
macOS supplies this metadata for ICMP echo replies too.

Proxy send accepts `IP_PKTINFO.ipi_spec_dst` and `IPV6_PKTINFO.ipi6_addr` as source
selection. A guest interface index must be zero or match the logical guest
interface for that source. The wire send interface field stays zero, and the
host applies the chosen IP through native sendmsg/WSASendMsg. Native host errors
use the existing asynchronous UDP socket-error path. An unspecified address and
zero interface index express no preference.

Interface-only source selection, scoped IPv6 link-local routing and other proxy
ancillary messages remain unsupported. There is no host/guest mapping of IPv6
scope IDs; multicast and broadcast semantics are outside this extension. Native
delivery keeps native ancillary handling; wildcard native-listener lookup uses
the selected source or native route source to preserve connected guest clients.

Winsock dual-stack sockets need both IPv4 and IPv6 packet-info options; mapped
IPv4 source selection uses an IPv4 control message. See Microsoft's
[dual-stack documentation](https://learn.microsoft.com/windows/win32/winsock/dual-stack-sockets)
and [WSASendMsg reference](https://learn.microsoft.com/windows/win32/api/winsock2/nf-winsock2-wsasendmsg).

On Linux and macOS, ICMP datagram ping sockets use the same framing and the host's
native ICMP datagram implementation. The guest keeps echo requests to guest-local IPs
native; other destinations use the host proxy. An explicit ICMP bind can use
the host-selected source from a route probe even if the guest does not own
that IP; the host still validates the requested bind. The guest and Linux host
must permit the socket owner's group in `net.ipv4.ping_group_range`. UDP port
mappings do not apply to echo identifiers. This supports ordinary iputils `ping`, including `-C` and nonzero
`-e` identifiers, without `CAP_NET_RAW`. Raw ICMP (`-e 0`), other raw protocols,
host error-queue forwarding and outgoing TTL/hop-limit controls remain outside
this contract. ICMP proxy creation on other hosts returns `EPROTONOSUPPORT`.

Darwin delivers ICMP replies to multiple sockets and does not allocate echo IDs
from sockaddr ports. Each macOS proxy therefore reserves a unique host ID with
a loopback UDP socket, rewrites outgoing echo IDs, and accepts only matching
replies by host ID, sequence, peer and payload hash. The reservation also
coordinates independent VMM processes; it carries no traffic. Replies restore
the guest ID and checksum. IPv4 IP headers are removed; destination, interface
and TTL/hop-limit metadata are normalized into the existing frame. IPv6 echo
requests and unrelated replies are discarded. Request matching retains one
record per 16-bit sequence, replacing its previous record on reuse. This backend
supports unicast echo requests/replies; other ICMP message types are not relayed.

On Darwin, complete UDP receives must not pass `MSG_TRUNC` as an input flag:
the native API also returns it on complete packets. The backend requests an
ordinary receive and forwards the actual truncation status. Original lengths
of host-truncated datagrams remain subject to the native API's copied-length
reporting. Sends to a connected peer omit the native destination address;
Darwin otherwise rejects them with `EISCONN`. Applications changing a connected
UDP peer should disconnect or reconnect; sending to a different explicit
destination while retaining a different connected peer is not adapted on macOS.

Firmware libraries are checked for ABI 6 before kernel loading.

Application UDP `connect(AF_UNSPEC)` sends an acknowledged DISCONNECT request
before publishing the disconnected guest state. The host dissolves its socket's
peer association and remains available for later sendto/connect operations.
Repeated disconnects are supported. Switching a connected UDP socket to a guest
peer also disconnects a previous host peer. The canonical VSOCK data endpoint
stays connected to CID 2, port 622. Ordinary UDP payloads remain asynchronous.

Proxied outgoing/accepted sockets use host-selected IP addresses; wildcard
accepts return their concrete local address. UDP names expose the active host
endpoint, including an implicitly assigned sendto port. Guest-local operations
use the native endpoint. Listeners and explicit guest binds keep their logical
ports across host mappings; UNIX bind names remain guest names. Explicit client
binds are still not forwarded to the host, and hybrid sockets retain separate
native and host endpoints.

A shut-down or failed stream disables event polling and remains owned by the
guest descriptor. Retain its host socket for name queries until guest release;
shutdown alone does not schedule deferred proxy removal. Peer-name errors follow
the native host socket's state.

## Socket options

SETOPT (8) contains five little-endian 32-bit fields: guest data port,
peer port, Linux level, Linux option number and signed integer value.
GETOPT (9) omits the value. The port pair identifies an outgoing or accepted
proxy. SETOPT returns a result; GETOPT returns result plus effective signed
integer value (zero on error). Linux numbers are mapped explicitly to native
host constants, and errors are translated to Linux errno values.

The host allowlist includes SOL_SOCKET REUSEADDR, REUSEPORT, KEEPALIVE,
BROADCAST, SNDBUF and RCVBUF; read-only SO_ERROR; TCP_NODELAY on INET streams;
and IPV6_V6ONLY on IPv6 sockets. SO_REUSEPORT applies to IPv4 and IPv6 sockets.
Host wire requests for unlisted or privileged options return
ENOPROTOOPT, including forced buffer sizes or host device binding.

The guest caches successful native setters before lazy creation and replays
allowed values before host bind/listen/connect. Active getters return effective
host values, including native buffer limits/accounting; boolean values are
normalized to zero or one. Buffer setters also configure guest transports.
Host setter errors preserve the previous guest setting. Uncertain partial
application requires closing the socket.

Guest wait timeouts remain on the wrapper and private transports, including
accepted sockets. Device binding affects guest routing only. TYPE, DOMAIN,
PROTOCOL and ACCEPTCONN report application metadata. Options outside the remote
allowlist are applied to and read from the private guest-native socket when it
exists, including after proxy creation. They do not configure or describe the
host endpoint and do not prevent proxy networking. Local TCP keepalive timing,
maximum-segment size, user timeout and UDP path-MTU settings are examples of
values not forwarded. This best-effort policy favors application compatibility.
Proxy-only accepted sockets have no guest-native endpoint and return ENOPROTOOPT
for these options; unsupported guest-native options still fail. Direct wire
requests remain restricted to the host allowlist.

SO_ERROR reads and clears pending errors. The datagram broker retains the first
pending error consumed by host I/O or Linux error readiness for one guest read.
Ordinary UDP sends remain asynchronous. This does not relay host UDP POLLERR to
the guest; error readiness and platform-specific socket semantics remain gaps.
Windows hosts report ICMP port-unreachable only on connected UDP sockets, as
ECONNREFUSED, matching Linux.
Unix host INET stream proxies default to SO_REUSEADDR=1 for listener restart;
SO_REUSEPORT is enabled only by an explicit application request. Cached setters
replay before host bind/connect, including explicit SO_REUSEADDR=0. Native guest
endpoints retain native defaults; UDP and UNIX stream reuse policy is unchanged.
On Unix hosts, explicit REUSEPORT permits sharing a host listening address
across VMs. Windows hosts keep SO_REUSEADDR and SO_REUSEPORT guest-only and
report their stored values on readback. Winsock SO_REUSEADDR permits binding
ports that host processes are actively using, and Winsock has no Linux
REUSEPORT equivalent. Windows IPv6 sockets clear the Winsock IPV6_V6ONLY
default to match Linux dual-stack behavior. Other host platforms retain their
native defaults and options.

TCP host publication defaults to best effort. For EPERM, EADDRINUSE or EADDRNOTAVAIL from
host listen setup, the guest may keep a guest-only listener and return success.
Neither listen success nor SO_ACCEPTCONN guarantees external reachability;
configured port overrides do not make those failures fatal. An existing host
listener keeps its port while a guest-only replacement can serve local clients.
That replacement is not automatically published when the owner exits; close and
recreate it to retry. This is an accepted application-compatibility limitation:
workloads needing host/external reachability must verify it separately. UNIX
fallback retains its existing rules.

Windows reports WSAEACCES as EPERM for best-effort INET TCP publication so the
guest can use this fallback.

Set `TsiFlags::FAIL_ON_TCP_PUBLICATION_ERROR` alongside `HIJACK_INET` to select
strict TCP publication for a VM (C: `KRUN_TSI_FLAGS_FAIL_ON_TCP_PUBLICATION_ERROR`).
Guest `listen()` then returns the original INET TCP host error and does not
activate a guest-only listener; SO_ACCEPTCONN stays false. Normal host failures
do not poison the control channel. A bind conflict can be resolved and listen
retried on the same bound socket; other host states may require close/recreate.
The policy applies equally to mapped/unmapped ports. UNIX fallback, UDP and
explicit REUSEPORT semantics are unchanged. The policy flag alone does not
enable socket hijacking.
