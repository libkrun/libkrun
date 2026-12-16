use std::io;
use std::os::windows::io::{AsRawSocket, OwnedSocket};

use windows_sys::Win32::Networking::WinSock::{
    SOCKET, SOCKET_ERROR, WSAEINTR, WSAEWOULDBLOCK, WSAGetLastError, send,
};

pub mod sockaddr_storage;

pub(super) fn try_write(fd: &OwnedSocket, buf: &[u8]) -> io::Result<usize> {
    let sock = fd.as_raw_socket() as SOCKET;
    let mut written = 0;
    // A short successful send alone does not arrange another FD_WRITE wakeup.
    while written < buf.len() {
        let remaining = &buf[written..];
        let res = unsafe { send(sock, remaining.as_ptr() as _, remaining.len() as i32, 0) };
        if res == SOCKET_ERROR {
            match unsafe { WSAGetLastError() } {
                WSAEINTR => continue,
                WSAEWOULDBLOCK if written > 0 => break,
                error => return Err(io::Error::from_raw_os_error(error)),
            }
        }
        if res == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        written += res as usize;
    }
    Ok(written)
}

pub(super) fn is_retryable_write_error(err: &io::Error) -> bool {
    err.raw_os_error() == Some(WSAEWOULDBLOCK)
}
