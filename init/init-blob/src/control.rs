// SPDX-License-Identifier: Apache-2.0
//
//! Host-side handle on the control server of a running guest init.
//!
//! Wraps [`krun_init_common::client`] in types that the C API can carry. The
//! wire protocol stays private to libkrun; callers only see processes, exit
//! codes and errors.

use std::fmt;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::config::ErrorDetails;
use krun_init_common::client::{self, ClientError, Connection, Session, SessionIo};
use krun_init_common::control::{ExecSpec, Failure, WindowSize};

/// Details of a failure reported by the guest control server.
#[derive(Debug)]
pub struct GuestFailureDetails {
    errno: i32,
    message: Box<str>,
}

impl GuestFailureDetails {
    /// Guest `errno` value reported for this failure.
    pub fn errno(&self) -> i32 {
        self.errno
    }
}

impl fmt::Display for GuestFailureDetails {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<Failure> for GuestFailureDetails {
    fn from(failure: Failure) -> Self {
        Self {
            errno: failure.errno,
            message: failure.message.into_boxed_str(),
        }
    }
}

/// Error type for control server operations.
#[derive(Debug, thiserror::Error)]
#[cfg_attr(feature = "ffi", derive(ffier::FfiError))]
#[non_exhaustive]
pub enum ControlError {
    /// I/O error talking to the control socket.
    #[error("{0}")]
    #[cfg_attr(feature = "ffi", ffier(code = 1, opaque))]
    Io(ErrorDetails),
    /// The guest did not answer before the timeout expired.
    #[error("the guest control server did not answer in time")]
    #[cfg_attr(feature = "ffi", ffier(code = 2))]
    Timeout,
    /// The executable does not exist in the guest.
    #[error("{0}")]
    #[cfg_attr(feature = "ffi", ffier(code = 3, opaque))]
    ExecutableNotFound(GuestFailureDetails),
    /// The guest could not start the process for another reason.
    #[error("{0}")]
    #[cfg_attr(feature = "ffi", ffier(code = 4, opaque))]
    SpawnFailed(GuestFailureDetails),
    /// The guest refused the request.
    #[error("{0}")]
    #[cfg_attr(feature = "ffi", ffier(code = 5, opaque))]
    Rejected(GuestFailureDetails),
    /// The connection ended before the process did.
    #[error("connection to the guest lost")]
    #[cfg_attr(feature = "ffi", ffier(code = 6))]
    Disconnected,
    /// The process was already waited for.
    #[error("the process has already been waited for")]
    #[cfg_attr(feature = "ffi", ffier(code = 7))]
    AlreadyWaited,
    /// An unexpected failure. Generated clients also map codes they do not
    /// know here.
    #[error("{0}")]
    #[cfg_attr(
        feature = "ffi",
        ffier(code = 8, opaque, unknown, message = "internal error")
    )]
    Internal(ErrorDetails),
}

impl From<ClientError> for ControlError {
    fn from(e: ClientError) -> Self {
        match e {
            ClientError::Io(e) => ControlError::Io(e.to_string().into()),
            ClientError::Timeout => ControlError::Timeout,
            ClientError::Protocol(what) => {
                ControlError::Internal(format!("control protocol error: {what}").into())
            }
            ClientError::VersionMismatch { .. } => ControlError::Internal(e.to_string().into()),
            ClientError::ExecutableNotFound(f) => ControlError::ExecutableNotFound(f.into()),
            ClientError::SpawnFailed(f) => ControlError::SpawnFailed(f.into()),
            ClientError::Rejected(f) => ControlError::Rejected(f.into()),
            ClientError::Disconnected => ControlError::Disconnected,
        }
    }
}

/// Describes a process to start in the guest.
#[derive(Clone, Debug)]
pub struct ExecRequest {
    spec: ExecSpec,
}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "unix"))]
impl ExecRequest {
    /// Start describing a process; `program` is the path of the executable
    /// inside the guest.
    pub fn new(program: &[u8]) -> Self {
        Self {
            spec: ExecSpec {
                program: program.to_vec(),
                ..ExecSpec::default()
            },
        }
    }

    /// Append an argument. The first one is `argv[0]`; without any, the
    /// program path is used.
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn arg(&mut self, arg: &str) -> &mut Self {
        self.spec.args.push(arg.to_string());
        self
    }

    /// Append an environment variable (`"KEY=value"`). The process gets
    /// exactly the variables given here.
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn env_var(&mut self, var: &str) -> &mut Self {
        self.spec.env.push(var.to_string());
        self
    }

    /// Set the working directory.
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn workdir(&mut self, dir: &[u8]) -> &mut Self {
        self.spec.cwd = Some(dir.to_vec());
        self
    }

    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn uid(&mut self, uid: u32) -> &mut Self {
        self.spec.uid = Some(uid);
        self
    }

    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn gid(&mut self, gid: u32) -> &mut Self {
        self.spec.gid = Some(gid);
        self
    }

    /// Append a supplementary group.
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn additional_gid(&mut self, gid: u32) -> &mut Self {
        self.spec.additional_gids.push(gid);
        self
    }

    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn umask(&mut self, umask: u32) -> &mut Self {
        self.spec.umask = Some(umask);
        self
    }

    /// Give the process a pseudo-terminal of this size instead of pipes.
    /// [`Controller::exec_tty`] sets this from the terminal it is given.
    #[cfg_attr(feature = "ffi", ffier(returns_self))]
    pub fn window_size(&mut self, rows: u16, cols: u16) -> &mut Self {
        self.spec.tty = Some(WindowSize { rows, cols });
        self
    }
}

/// The control server of a running guest init. Each operation opens its own
/// connection, so one controller serves any number of processes.
pub struct Controller {
    socket_path: PathBuf,
    timeout: Duration,
}

fn dup(fd: BorrowedFd<'_>) -> Result<OwnedFd, ControlError> {
    fd.try_clone_to_owned()
        .map_err(|e| ControlError::Io(e.to_string().into()))
}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "unix"))]
impl Controller {
    /// Reach the control server behind `socket_path`, the path given to
    /// [`Builder::control_socket`](crate::Builder::control_socket). Waits up
    /// to `timeout_ms` for the guest to start listening, and every later
    /// operation waits the same way.
    pub fn open(socket_path: &Path, timeout_ms: u32) -> Result<Self, ControlError> {
        let controller = Self {
            socket_path: PathBuf::from(socket_path),
            timeout: Duration::from_millis(u64::from(timeout_ms)),
        };
        drop(controller.connect()?);
        Ok(controller)
    }

    /// Deliver `signal` to the guest's main workload.
    pub fn signal_entrypoint(&self, signal: i32) -> Result<(), ControlError> {
        Ok(self.connect()?.signal_entrypoint(signal)?)
    }

    /// Start `request` with its stdio connected to the given descriptors,
    /// which are duplicated. Pass no `stdin` to give the process an empty one.
    /// C callers pass `-1` for no `stdin` descriptor.
    pub fn exec_pipes(
        &self,
        request: &ExecRequest,
        stdin: Option<BorrowedFd<'_>>,
        stdout: BorrowedFd<'_>,
        stderr: BorrowedFd<'_>,
    ) -> Result<Process, ControlError> {
        let io = SessionIo::Pipes {
            stdin: stdin.map(dup).transpose()?,
            stdout: dup(stdout)?,
            stderr: dup(stderr)?,
        };
        let mut spec = request.spec.clone();
        spec.tty = None;
        self.start(spec, io)
    }

    /// Start `request` on a pseudo-terminal mirroring `tty`: the guest pty
    /// gets the size of `tty`, which is switched to raw mode and relays the
    /// bytes both ways.
    pub fn exec_tty(
        &self,
        request: &ExecRequest,
        tty: BorrowedFd<'_>,
    ) -> Result<Process, ControlError> {
        let mut spec = request.spec.clone();
        spec.tty = Some(client::window_size(tty).unwrap_or_default());
        self.start(spec, SessionIo::Tty(dup(tty)?))
    }
}

impl Controller {
    fn connect(&self) -> Result<Connection, ControlError> {
        Ok(Connection::open(&self.socket_path, self.timeout)?)
    }

    fn start(&self, spec: ExecSpec, io: SessionIo) -> Result<Process, ControlError> {
        let session = self.connect()?.exec(&spec)?;
        Ok(Process {
            pid: session.pid(),
            session: Some((session, io)),
        })
    }
}

/// A process started in the guest. Its I/O is only relayed while
/// [`wait`](Self::wait) runs.
pub struct Process {
    pid: i32,
    session: Option<(Session, SessionIo)>,
}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "unix"))]
impl Process {
    /// Pid of the process inside the guest.
    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// Relay stdio until the process exits and return its exit code as a
    /// shell reports it (128 plus the signal number when it was killed).
    ///
    /// `signals`, if given, delivers signal numbers as single bytes, for
    /// example from a self-pipe written by the caller's signal handlers:
    /// `SIGWINCH` resizes the guest terminal, everything else is forwarded
    /// to the process. C callers pass `-1` for no `signals` descriptor.
    pub fn wait(&mut self, signals: Option<BorrowedFd<'_>>) -> Result<i32, ControlError> {
        let signals = signals.map(dup).transpose()?;
        let (session, io) = self.session.take().ok_or(ControlError::AlreadyWaited)?;
        Ok(session.run(io, signals)?.shell_code())
    }
}
