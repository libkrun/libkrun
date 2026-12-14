#![allow(unused)]

pub const LINUX_EPERM: i32 = 1;
pub const LINUX_ENOENT: i32 = 2;
pub const LINUX_ESRCH: i32 = 3;
pub const LINUX_EINTR: i32 = 4;
pub const LINUX_EIO: i32 = 5;
pub const LINUX_ENXIO: i32 = 6;
pub const LINUX_E2BIG: i32 = 7;
pub const LINUX_ENOEXEC: i32 = 8;
pub const LINUX_EBADF: i32 = 9;
pub const LINUX_ECHILD: i32 = 10;
pub const LINUX_EAGAIN: i32 = 11;
pub const LINUX_ENOMEM: i32 = 12;
pub const LINUX_EACCES: i32 = 13;
pub const LINUX_EFAULT: i32 = 14;
pub const LINUX_ENOTBLK: i32 = 15;
pub const LINUX_EBUSY: i32 = 16;
pub const LINUX_EEXIST: i32 = 17;
pub const LINUX_EXDEV: i32 = 18;
pub const LINUX_ENODEV: i32 = 19;
pub const LINUX_ENOTDIR: i32 = 20;
pub const LINUX_EISDIR: i32 = 21;
pub const LINUX_EINVAL: i32 = 22;
pub const LINUX_ENFILE: i32 = 23;
pub const LINUX_EMFILE: i32 = 24;
pub const LINUX_ENOTTY: i32 = 25;
pub const LINUX_ETXTBSY: i32 = 26;
pub const LINUX_EFBIG: i32 = 27;
pub const LINUX_ENOSPC: i32 = 28;
pub const LINUX_ESPIPE: i32 = 29;
pub const LINUX_EROFS: i32 = 30;
pub const LINUX_EMLINK: i32 = 31;
pub const LINUX_EPIPE: i32 = 32;
pub const LINUX_EDOM: i32 = 33;
pub const LINUX_EDEADLK: i32 = 35;
pub const LINUX_ENAMETOOLONG: i32 = 36;
pub const LINUX_ENOLCK: i32 = 37;
pub const LINUX_ENOSYS: i32 = 38;
pub const LINUX_ENOTEMPTY: i32 = 39;
pub const LINUX_ELOOP: i32 = 40;
pub const LINUX_ENOMSG: i32 = 42;
pub const LINUX_EIDRM: i32 = 43;
pub const LINUX_ENOSTR: i32 = 60;
pub const LINUX_ENODATA: i32 = 61;
pub const LINUX_ETIME: i32 = 62;
pub const LINUX_ENOSR: i32 = 63;
pub const LINUX_EREMOTE: i32 = 66;
pub const LINUX_ENOLINK: i32 = 67;
pub const LINUX_EPROTO: i32 = 71;
pub const LINUX_EMULTIHOP: i32 = 72;
pub const LINUX_EBADMSG: i32 = 74;
pub const LINUX_EOVERFLOW: i32 = 75;
pub const LINUX_EILSEQ: i32 = 84;
pub const LINUX_EUSERS: i32 = 87;
pub const LINUX_ENOTSOCK: i32 = 88;
pub const LINUX_EDESTADDRREQ: i32 = 89;
pub const LINUX_EMSGSIZE: i32 = 90;
pub const LINUX_EPROTOTYPE: i32 = 91;
pub const LINUX_ENOPROTOOPT: i32 = 92;
pub const LINUX_EPROTONOSUPPORT: i32 = 93;
pub const LINUX_ESOCKTNOSUPPORT: i32 = 94;
pub const LINUX_EOPNOTSUPP: i32 = 95;
pub const LINUX_EPFNOSUPPORT: i32 = 96;
pub const LINUX_EAFNOSUPPORT: i32 = 97;
pub const LINUX_EADDRINUSE: i32 = 98;
pub const LINUX_EADDRNOTAVAIL: i32 = 99;
pub const LINUX_ENETDOWN: i32 = 100;
pub const LINUX_ENETUNREACH: i32 = 101;
pub const LINUX_ENETRESET: i32 = 102;
pub const LINUX_ECONNABORTED: i32 = 103;
pub const LINUX_ECONNRESET: i32 = 104;
pub const LINUX_ENOBUFS: i32 = 105;
pub const LINUX_EISCONN: i32 = 106;
pub const LINUX_ENOTCONN: i32 = 107;
pub const LINUX_ESHUTDOWN: i32 = 108;
pub const LINUX_ETOOMANYREFS: i32 = 109;
pub const LINUX_ETIMEDOUT: i32 = 110;
pub const LINUX_ECONNREFUSED: i32 = 111;
pub const LINUX_EHOSTDOWN: i32 = 112;
pub const LINUX_EHOSTUNREACH: i32 = 113;
pub const LINUX_EALREADY: i32 = 114;
pub const LINUX_EINPROGRESS: i32 = 115;
pub const LINUX_ESTALE: i32 = 116;
pub const LINUX_EDQUOT: i32 = 122;
pub const LINUX_ECANCELED: i32 = 125;
pub const LINUX_EOWNERDEAD: i32 = 130;
pub const LINUX_ENOTRECOVERABLE: i32 = 131;

// Errors to be directly used.
pub const LINUX_ERANGE: i32 = 34;

/// Translate WSA error codes to Linux errno values.
///
/// On Windows, WinSock errors live in the 10000+ range (WSA* constants).
/// We map them to their Linux equivalents so the guest sees the right errno.
#[cfg(target_os = "windows")]
pub fn wsa_errno_to_linux(wsa_err: i32) -> i32 {
    use windows_sys::Win32::Networking::WinSock::{
        WSAEACCES, WSAEADDRINUSE, WSAEADDRNOTAVAIL, WSAEAFNOSUPPORT, WSAEALREADY, WSAECONNABORTED,
        WSAECONNREFUSED, WSAECONNRESET, WSAEDESTADDRREQ, WSAEFAULT, WSAEHOSTDOWN, WSAEHOSTUNREACH,
        WSAEINPROGRESS, WSAEINTR, WSAEINVAL, WSAEISCONN, WSAEMFILE, WSAEMSGSIZE, WSAENETDOWN,
        WSAENETRESET, WSAENETUNREACH, WSAENOBUFS, WSAENOPROTOOPT, WSAENOTCONN, WSAENOTSOCK,
        WSAEOPNOTSUPP, WSAEPFNOSUPPORT, WSAEPROTONOSUPPORT, WSAEPROTOTYPE, WSAESHUTDOWN,
        WSAESOCKTNOSUPPORT, WSAETIMEDOUT, WSAEWOULDBLOCK,
    };

    match wsa_err {
        WSAEWOULDBLOCK => LINUX_EAGAIN,
        WSAEINTR => LINUX_EINTR,
        WSAEACCES => LINUX_EACCES,
        WSAEFAULT => LINUX_EFAULT,
        WSAEINVAL => LINUX_EINVAL,
        WSAEMFILE => LINUX_EMFILE,
        WSAEINPROGRESS => LINUX_EINPROGRESS,
        WSAEALREADY => LINUX_EALREADY,
        WSAENOTSOCK => LINUX_ENOTSOCK,
        WSAEDESTADDRREQ => LINUX_EDESTADDRREQ,
        WSAEMSGSIZE => LINUX_EMSGSIZE,
        WSAEPROTOTYPE => LINUX_EPROTOTYPE,
        WSAENOPROTOOPT => LINUX_ENOPROTOOPT,
        WSAEPROTONOSUPPORT => LINUX_EPROTONOSUPPORT,
        WSAESOCKTNOSUPPORT => LINUX_ESOCKTNOSUPPORT,
        WSAEOPNOTSUPP => LINUX_EOPNOTSUPP,
        WSAEPFNOSUPPORT => LINUX_EPFNOSUPPORT,
        WSAEAFNOSUPPORT => LINUX_EAFNOSUPPORT,
        WSAEADDRINUSE => LINUX_EADDRINUSE,
        WSAEADDRNOTAVAIL => LINUX_EADDRNOTAVAIL,
        WSAENETDOWN => LINUX_ENETDOWN,
        WSAENETUNREACH => LINUX_ENETUNREACH,
        WSAENETRESET => LINUX_ENETRESET,
        WSAECONNABORTED => LINUX_ECONNABORTED,
        WSAECONNRESET => LINUX_ECONNRESET,
        WSAENOBUFS => LINUX_ENOBUFS,
        WSAEISCONN => LINUX_EISCONN,
        WSAENOTCONN => LINUX_ENOTCONN,
        WSAESHUTDOWN => LINUX_ESHUTDOWN,
        WSAETIMEDOUT => LINUX_ETIMEDOUT,
        WSAECONNREFUSED => LINUX_ECONNREFUSED,
        WSAEHOSTDOWN => LINUX_EHOSTDOWN,
        WSAEHOSTUNREACH => LINUX_EHOSTUNREACH,
        _ => LINUX_EIO,
    }
}

pub fn linux_error(error: std::io::Error) -> std::io::Error {
    std::io::Error::from_raw_os_error(linux_errno_raw(error.raw_os_error().unwrap_or(libc::EIO)))
}

pub fn linux_errno_raw(errno: i32) -> i32 {
    match errno {
        libc::EPERM => LINUX_EPERM,
        libc::ENOENT => LINUX_ENOENT,
        libc::ESRCH => LINUX_ESRCH,
        libc::EINTR => LINUX_EINTR,
        libc::EIO => LINUX_EIO,
        libc::ENXIO => LINUX_ENXIO,
        libc::E2BIG => LINUX_E2BIG,
        libc::ENOEXEC => LINUX_ENOEXEC,
        libc::EBADF => LINUX_EBADF,
        libc::ECHILD => LINUX_ECHILD,
        libc::EDEADLK => LINUX_EDEADLK,
        libc::ENOMEM => LINUX_ENOMEM,
        libc::EACCES => LINUX_EACCES,
        libc::EFAULT => LINUX_EFAULT,
        #[cfg(not(target_os = "windows"))]
        libc::ENOTBLK => LINUX_ENOTBLK,
        libc::EBUSY => LINUX_EBUSY,
        libc::EEXIST => LINUX_EEXIST,
        libc::EXDEV => LINUX_EXDEV,
        libc::ENODEV => LINUX_ENODEV,
        libc::ENOTDIR => LINUX_ENOTDIR,
        libc::EISDIR => LINUX_EISDIR,
        libc::EINVAL => LINUX_EINVAL,
        libc::ENFILE => LINUX_ENFILE,
        libc::EMFILE => LINUX_EMFILE,
        libc::ENOTTY => LINUX_ENOTTY,
        libc::ETXTBSY => LINUX_ETXTBSY,
        libc::EFBIG => LINUX_EFBIG,
        libc::ENOSPC => LINUX_ENOSPC,
        libc::ESPIPE => LINUX_ESPIPE,
        libc::EROFS => LINUX_EROFS,
        libc::EMLINK => LINUX_EMLINK,
        libc::EPIPE => LINUX_EPIPE,
        libc::EDOM => LINUX_EDOM,
        libc::ERANGE => LINUX_ERANGE,
        libc::EAGAIN => LINUX_EAGAIN,
        libc::EINPROGRESS => LINUX_EINPROGRESS,
        libc::EALREADY => LINUX_EALREADY,
        libc::ENOTSOCK => LINUX_ENOTSOCK,
        libc::EDESTADDRREQ => LINUX_EDESTADDRREQ,
        libc::EMSGSIZE => LINUX_EMSGSIZE,
        libc::EPROTOTYPE => LINUX_EPROTOTYPE,
        libc::ENOPROTOOPT => LINUX_ENOPROTOOPT,
        libc::EPROTONOSUPPORT => LINUX_EPROTONOSUPPORT,
        #[cfg(not(target_os = "windows"))]
        libc::ESOCKTNOSUPPORT => LINUX_ESOCKTNOSUPPORT,
        #[cfg(not(target_os = "windows"))]
        libc::EPFNOSUPPORT => LINUX_EPFNOSUPPORT,
        libc::EAFNOSUPPORT => LINUX_EAFNOSUPPORT,
        libc::EADDRINUSE => LINUX_EADDRINUSE,
        libc::EADDRNOTAVAIL => LINUX_EADDRNOTAVAIL,
        libc::ENETDOWN => LINUX_ENETDOWN,
        libc::ENETUNREACH => LINUX_ENETUNREACH,
        libc::ENETRESET => LINUX_ENETRESET,
        libc::ECONNABORTED => LINUX_ECONNABORTED,
        libc::ECONNRESET => LINUX_ECONNRESET,
        libc::ENOBUFS => LINUX_ENOBUFS,
        libc::EISCONN => LINUX_EISCONN,
        libc::ENOTCONN => LINUX_ENOTCONN,
        #[cfg(not(target_os = "windows"))]
        libc::ESHUTDOWN => LINUX_ESHUTDOWN,
        #[cfg(not(target_os = "windows"))]
        libc::ETOOMANYREFS => LINUX_ETOOMANYREFS,
        libc::ETIMEDOUT => LINUX_ETIMEDOUT,
        libc::ECONNREFUSED => LINUX_ECONNREFUSED,
        libc::ELOOP => LINUX_ELOOP,
        libc::ENAMETOOLONG => LINUX_ENAMETOOLONG,
        #[cfg(not(target_os = "windows"))]
        libc::EHOSTDOWN => LINUX_EHOSTDOWN,
        libc::EHOSTUNREACH => LINUX_EHOSTUNREACH,
        libc::ENOTEMPTY => LINUX_ENOTEMPTY,
        #[cfg(not(target_os = "windows"))]
        libc::EUSERS => LINUX_EUSERS,
        #[cfg(not(target_os = "windows"))]
        libc::EDQUOT => LINUX_EDQUOT,
        #[cfg(not(target_os = "windows"))]
        libc::ESTALE => LINUX_ESTALE,
        #[cfg(not(target_os = "windows"))]
        libc::EREMOTE => LINUX_EREMOTE,
        libc::ENOLCK => LINUX_ENOLCK,
        libc::ENOSYS => LINUX_ENOSYS,
        libc::EOVERFLOW => LINUX_EOVERFLOW,
        libc::ECANCELED => LINUX_ECANCELED,
        libc::EIDRM => LINUX_EIDRM,
        libc::ENOMSG => LINUX_ENOMSG,
        libc::EILSEQ => LINUX_EILSEQ,
        #[cfg(target_os = "macos")]
        libc::ENOATTR => LINUX_ENODATA,
        libc::EBADMSG => LINUX_EBADMSG,
        #[cfg(not(target_os = "windows"))]
        libc::EMULTIHOP => LINUX_EMULTIHOP,
        libc::ENODATA => LINUX_ENODATA,
        libc::ENOLINK => LINUX_ENOLINK,
        libc::ENOSR => LINUX_ENOSR,
        libc::ENOSTR => LINUX_ENOSTR,
        libc::EPROTO => LINUX_EPROTO,
        libc::ETIME => LINUX_ETIME,
        libc::EOPNOTSUPP => LINUX_EOPNOTSUPP,
        libc::ENOTRECOVERABLE => LINUX_ENOTRECOVERABLE,
        libc::EOWNERDEAD => LINUX_EOWNERDEAD,
        _ => LINUX_EIO,
    }
}

// Helper functions returning io::Error with Linux errno values.
use std::io;

pub fn eperm() -> io::Error {
    io::Error::from_raw_os_error(LINUX_EPERM)
}
pub fn enoent() -> io::Error {
    io::Error::from_raw_os_error(LINUX_ENOENT)
}
pub fn eacces() -> io::Error {
    io::Error::from_raw_os_error(LINUX_EACCES)
}
pub fn eexist() -> io::Error {
    io::Error::from_raw_os_error(LINUX_EEXIST)
}
pub fn einval() -> io::Error {
    io::Error::from_raw_os_error(LINUX_EINVAL)
}
pub fn eisdir() -> io::Error {
    io::Error::from_raw_os_error(LINUX_EISDIR)
}
pub fn exdev() -> io::Error {
    io::Error::from_raw_os_error(LINUX_EXDEV)
}
pub fn enosys() -> io::Error {
    io::Error::from_raw_os_error(LINUX_ENOSYS)
}
pub fn enodata() -> io::Error {
    io::Error::from_raw_os_error(LINUX_ENODATA)
}
pub fn erofs() -> io::Error {
    io::Error::from_raw_os_error(LINUX_EROFS)
}
pub fn enxio() -> io::Error {
    io::Error::from_raw_os_error(LINUX_ENXIO)
}

#[cfg(test)]
mod tests {
    use super::*;

    // A missing arm falls back to EIO, which turns an xattr buffer that is
    // too small into an I/O error instead of the ERANGE callers retry on.
    #[test]
    fn limit_errors_keep_their_linux_value() {
        assert_eq!(linux_errno_raw(libc::E2BIG), LINUX_E2BIG);
        assert_eq!(linux_errno_raw(libc::ERANGE), LINUX_ERANGE);
    }
}
