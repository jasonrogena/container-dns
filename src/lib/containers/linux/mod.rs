use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    ffi::OsString,
    fmt::Debug,
    io::{self, PipeReader, PipeWriter, Read, Write},
    os::fd::AsRawFd,
    panic::AssertUnwindSafe,
    path::PathBuf,
    rc::Rc,
    sync::mpsc::RecvError,
    time::{Duration, Instant},
};

use crate::containers::{self, Host, IpAddrType, linux::namespaces::Namespaces};
use libc::ino_t;
use nix::{
    errno,
    sys::{
        socket::{AddressFamily, SockaddrIn, SockaddrIn6, SockaddrLike},
        wait::{WaitPidFlag, WaitStatus, waitpid},
    },
    unistd::{Pid, gethostname},
};
use nix::{
    fcntl::{OFlag, open},
    ifaddrs::getifaddrs,
    sched::{CloneFlags, setns},
    sys::stat::Mode,
    unistd::{ForkResult, fork},
};
use procfs::{ProcError, process::all_processes};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use tracing::{debug, error, instrument, trace, warn};

pub mod namespaces;
pub mod process;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("A proc error was thrown while trying to get process information: {0}")]
    Proc(#[from] ProcError),
    #[error("A unix error number was thrown: {0}")]
    Errno(#[from] errno::Errno),
    #[error("An error was thrown while working with Linux process information: {0}")]
    Process(#[from] process::Error),
    #[error("An error was thrown while working with Linux namespace information: {0}")]
    Namespaces(#[from] namespaces::Error),
    #[error("A MPSC receive error was thrown: {0}")]
    MpscRecvError(#[from] RecvError),
    #[error("An I/O error was thrown: {0}")]
    Io(#[from] io::Error),
    #[error("A child process threw an error: {0}")]
    ChildProcess(#[from] ChildProcessError),
}

#[derive(Debug, thiserror::Error, Serialize, Deserialize)]
pub enum ChildProcessError {
    #[error("An error was thrown by the child process: {0}")]
    Generic(String),
    #[error("Thead did not return any data")]
    NoReturnThread(),
    #[error("A spawned child thread panicked")]
    ChildThreadPanic(),
    #[error("Could not deserialize data: {0}")]
    Deserialize(String),
    #[error("Child process did not respond within {0}ms")]
    Timeout(u64),
}

fn get_ip_addresses(addr_type: Option<IpAddrType>) -> Result<HashSet<IpAddr>, errno::Errno> {
    let mut addresses: HashSet<IpAddr> = HashSet::new();
    let addrs = getifaddrs()?;
    for cur_addr in addrs {
        let addr_val = if let Some(v) = cur_addr.address {
            v
        } else {
            continue;
        };

        if addr_val.family() == Some(AddressFamily::Inet) {
            if let Some(IpAddrType::V6) = addr_type {
                continue;
            }
            // Convert the SockaddrStorage to SockaddrIn
            // This unwrap is safe because we checked the family is INET
            let sockaddr_in: &SockaddrIn = addr_val.as_sockaddr_in().unwrap();
            addresses.insert(IpAddr::V4(sockaddr_in.ip()));
        } else if addr_val.family() == Some(AddressFamily::Inet6) {
            if let Some(IpAddrType::V4) = addr_type {
                continue;
            }
            // Convert the SockaddrStorage to SockaddrIn6
            // This unwrap is safe because we checked the family is INET6
            let sockaddr_in: &SockaddrIn6 = addr_val.as_sockaddr_in6().unwrap();
            addresses.insert(IpAddr::V6(sockaddr_in.ip()));
        }
    }

    Ok(addresses)
}

fn json_serialize_child_process_data<T>(data: Result<T, ChildProcessError>) -> String
where
    T: Serialize,
{
    match serde_json::to_string(&data) {
        Ok(ok) => ok,
        Err(e) => {
            error!(
                "An error was thrown while trying to JSON serialize data: {:?}",
                e
            );
            "".to_string()
        }
    }
}

fn json_deserialize_child_process_data<T>(data: String) -> Result<T, ChildProcessError>
where
    T: for<'a> Deserialize<'a>,
{
    trace!("About to deserialize data: {}", data);
    match serde_json::from_str(&data) {
        Ok(ok) => ok,
        Err(e) => {
            error!(
                "An error was thrown while trying to JSON deserialize data: {:?}",
                e
            );
            Err(ChildProcessError::Deserialize(e.to_string()))
        }
    }
}

/// How long the parent waits for a namespace child process to return its result before
/// killing it. A refresh visits every container several times, so this bounds how long a
/// single misbehaving child can stall the refresh loop.
const CHILD_PROCESS_TIMEOUT: Duration = Duration::from_secs(10);

/// Reads everything the child writes to the pipe until EOF (the child exiting), giving up
/// once `timeout` has elapsed.
fn read_pipe_until_eof(
    reader: &mut PipeReader,
    timeout: Duration,
) -> Result<Vec<u8>, ChildProcessError> {
    let deadline = Instant::now() + timeout;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ChildProcessError::Timeout(timeout.as_millis() as u64));
        }

        let mut poll_fd = libc::pollfd {
            fd: reader.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let timeout_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
        // SAFETY: poll_fd points to a single valid pollfd for the duration of the call.
        let ready = unsafe { libc::poll(&mut poll_fd, 1, timeout_ms) };
        if ready < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(ChildProcessError::Generic(e.to_string()));
        }
        if ready == 0 {
            // Timed out; the deadline check at the top of the loop returns the error.
            continue;
        }

        match reader.read(&mut chunk) {
            Ok(0) => return Ok(buf),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ChildProcessError::Generic(e.to_string())),
        }
    }
}

/// Reaps the child, waiting at most until `deadline` for it to exit on its own before
/// killing it. Never blocks indefinitely on a child that is stuck in user space.
fn reap_child(child: Pid, deadline: Instant) {
    loop {
        match waitpid(child, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::StillAlive) => {
                if Instant::now() >= deadline {
                    kill_child(child);
                    return;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Ok(WaitStatus::Exited(..)) | Ok(WaitStatus::Signaled(..)) => {
                debug!("Child PID {} has returned", child);
                return;
            }
            Ok(_) => {}
            Err(errno::Errno::EINTR) => {}
            Err(e) => {
                error!("Child process {} has errored with: {:?}", child, e);
                return;
            }
        }
    }
}

/// SIGKILLs the child and reaps it. SIGKILL cannot be blocked or handled, so a child that is
/// deadlocked on a lock inherited from another thread at fork() time still terminates.
fn kill_child(child: Pid) {
    warn!("Killing unresponsive namespace child process {}", child);
    // SAFETY: kill() has no memory-safety preconditions; child is a PID we forked and have
    // not yet reaped, so it cannot have been recycled for another process.
    if unsafe { libc::kill(child.as_raw(), libc::SIGKILL) } != 0 {
        error!(
            "Could not kill child process {}: {:?}",
            child,
            io::Error::last_os_error()
        );
    }
    loop {
        match waitpid(child, None) {
            Ok(WaitStatus::Exited(..)) | Ok(WaitStatus::Signaled(..)) => return,
            Ok(_) | Err(errno::Errno::EINTR) => {}
            Err(e) => {
                error!("Could not reap child process {}: {:?}", child, e);
                return;
            }
        }
    }
}

fn read_child_process_data<T>(
    mut reader: PipeReader,
    child: Pid,
    timeout: Duration,
) -> Result<T, ChildProcessError>
where
    T: for<'a> Deserialize<'a>,
{
    let read_result = read_pipe_until_eof(&mut reader, timeout);
    drop(reader);

    match read_result {
        Ok(data) => {
            // EOF means the child has closed its end of the pipe, i.e. it is exiting.
            reap_child(child, Instant::now() + Duration::from_secs(1));
            let data = String::from_utf8(data)
                .map_err(|e| ChildProcessError::Deserialize(e.to_string()))?;
            json_deserialize_child_process_data(data)
        }
        Err(e) => {
            error!(
                child_pid = child.as_raw(),
                "Did not get a response from namespace child process: {}", e
            );
            kill_child(child);
            Err(e)
        }
    }
}

/// Body of the forked child. Never returns.
///
/// After fork() only the forking thread exists in the child, but every lock held by another
/// thread at that instant is copied in its locked state and will never be released. The
/// parent is a multi-threaded tokio process whose other threads log constantly (DNS queries,
/// metric export failures), so the global tracing subscriber's stdout lock is regularly held
/// by another thread. Logging from the child could then block forever, and the parent would
/// wait forever for a response, silently freezing all DNS records. This function therefore:
///
/// - routes this thread's tracing events to a no-op dispatcher (thread-local and lock-free),
/// - catches panics so unwinding never escapes into the parent's copied stack frames,
/// - exits via `_exit` so no atexit handlers or stdio flushes (which take locks) run.
///
/// The parent additionally enforces a timeout, so any remaining lock hazard costs one
/// lookup rather than the whole refresh loop.
fn run_child<F, T, S>(
    ns_path: PathBuf,
    clone_flags: CloneFlags,
    input: S,
    closure: F,
    reader: PipeReader,
    mut writer: PipeWriter,
) -> !
where
    F: FnOnce(S) -> Result<T, ChildProcessError>,
    T: Serialize,
{
    let _no_logging = tracing::dispatcher::set_default(&tracing::Dispatch::none());
    drop(reader);

    let result = std::panic::catch_unwind(AssertUnwindSafe(move || {
        let fd = open(&ns_path, OFlag::O_RDONLY | OFlag::O_CLOEXEC, Mode::empty())
            .map_err(|e| ChildProcessError::Generic(e.to_string()))?;
        setns(&fd, clone_flags).map_err(|e| ChildProcessError::Generic(e.to_string()))?;
        closure(input)
    }));

    let (data, mut exit_code) = match result {
        Ok(data) => (data, 0),
        Err(_) => (Err(ChildProcessError::ChildThreadPanic()), 1),
    };
    let json_data = json_serialize_child_process_data(data);
    if writer.write_all(json_data.as_bytes()).is_err() {
        exit_code = 1;
    }

    // SAFETY: _exit() terminates the process immediately without running destructors,
    // atexit handlers or stdio flushes, which is exactly what a forked child must do.
    unsafe { libc::_exit(exit_code) }
}

fn run_in_namespace<F, T, S>(
    pid: i32,
    ns_type: namespaces::Type,
    input: S,
    closure: F,
) -> Result<T, ChildProcessError>
where
    F: FnOnce(S) -> Result<T, ChildProcessError> + Send + 'static,
    T: Send + Debug + Serialize + for<'a> Deserialize<'a> + 'static,
    S: Send + 'static,
{
    run_in_namespace_with_timeout(pid, ns_type, input, closure, CHILD_PROCESS_TIMEOUT)
}

fn run_in_namespace_with_timeout<F, T, S>(
    pid: i32,
    ns_type: namespaces::Type,
    input: S,
    closure: F,
    timeout: Duration,
) -> Result<T, ChildProcessError>
where
    F: FnOnce(S) -> Result<T, ChildProcessError> + Send + 'static,
    T: Send + Debug + Serialize + for<'a> Deserialize<'a> + 'static,
    S: Send + 'static,
{
    let expected_pid = std::process::id();
    // Prepare everything the child needs before forking so the child does as little as
    // possible. A pipe works across every namespace type: the child inherits the file
    // descriptor, unlike a loopback TCP socket (unreachable after entering a network
    // namespace) or a /tmp file (a different /tmp after entering a mount namespace).
    let ns_path = Namespaces::get_proc_path(pid, &ns_type);
    let clone_flags = Namespaces::get_clone_flags(&ns_type);
    let (reader, writer) = io::pipe().map_err(|e| ChildProcessError::Generic(e.to_string()))?;

    // Using unsafe fork() instead of a more idiomatic approach (like thread::spawn) because
    // Linux doesn't permit running setns() against a mount namespace from a multithreaded
    // process. See run_child() for the constraints this places on the child.
    let result = match unsafe { fork().map_err(|e| ChildProcessError::Generic(e.to_string()))? } {
        ForkResult::Parent { child } => {
            drop(writer);
            debug!(
                child_pid = child.as_raw(),
                "Waiting for child process to return response"
            );
            read_child_process_data(reader, child, timeout)
        }
        ForkResult::Child => run_child(ns_path, clone_flags, input, closure, reader, writer),
    };

    if expected_pid != std::process::id() {
        error!(
            "Expecting the PID at this point to be {} but {} is what the current PID is. Panicing!",
            expected_pid,
            std::process::id()
        );
        panic!(); // Panic if we get to this point as the child process to avoid escape
    }

    result
}

#[cfg(test)]
mod tests;

#[derive(Debug)]
pub struct Linux {
    domain: String,
}

impl Linux {
    pub fn new(domain: String) -> Self {
        Self { domain }
    }

    fn get_namespaced_processes(
        &self,
        namespace_types: HashSet<namespaces::Type>,
    ) -> Result<Vec<process::LinuxProcess>, Error> {
        let mut processes: HashMap<Vec<ino_t>, process::LinuxProcess> = HashMap::new();

        for cur_proc in all_processes()? {
            let proc = match cur_proc {
                Ok(p) => p,
                Err(e) => {
                    debug!(
                        "An error was thrown getting a process' data from /proc. Igonring the process: {:?}",
                        e
                    );
                    continue;
                }
            };
            let namespaces = match proc.namespaces() {
                Ok(n) => n,
                Err(e) => {
                    debug!(
                        "An error was thrown getting a process' namespaces. Igonring the process: {:?}",
                        e
                    );
                    continue;
                }
            };
            let mut ino_pair: Vec<ino_t> = vec![];
            for cur_type in &namespace_types {
                ino_pair.push(namespaces::Namespaces::get_namespace_ino(
                    cur_type,
                    &namespaces,
                )?);
            }

            match processes.entry(ino_pair) {
                Entry::Occupied(mut occupied_entry) => {
                    if proc.pid < occupied_entry.get().pid {
                        *occupied_entry.get_mut() = process::LinuxProcess::new(proc.pid)?;
                    }
                }
                Entry::Vacant(vacant_entry) => {
                    vacant_entry.insert(process::LinuxProcess::new(proc.pid)?);
                }
            }
        }

        Ok(processes.into_values().collect())
    }
}

impl Host for Linux {
    #[instrument]
    fn fqdn_hostname(&self) -> Result<OsString, containers::Error> {
        let hostname = gethostname().map_err(|e| containers::Error::Generic(e.to_string()))?;
        Ok(format!(
            "{}.{}.",
            hostname.to_string_lossy(),
            self.domain.trim_end_matches('.')
        )
        .into())
    }

    #[instrument]
    fn containers(&self) -> Result<Vec<Rc<dyn super::Container>>, containers::Error> {
        let mut arc_processes: Vec<Rc<dyn super::Container>> = vec![];
        for cur_process in self
            .get_namespaced_processes(HashSet::from([namespaces::Type::Net])) // Get processes with unique network namespaces
            .map_err(|e| containers::Error::Generic(e.to_string()))?
        {
            arc_processes.push(Rc::new(cur_process));
        }

        debug!(
            current_pid = std::process::id(),
            "The number of returned containers is {}",
            arc_processes.len()
        );

        Ok(arc_processes)
    }

    #[instrument]
    fn ip_addresses(
        &self,
        addr_type: Option<IpAddrType>,
    ) -> Result<HashSet<IpAddr>, containers::Error> {
        get_ip_addresses(addr_type)
            .map_err(|e| containers::Error::Generic(format!("A Linux errno was returned: {:?}", e)))
    }
}
