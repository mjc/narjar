use std::{
    fs::{self, File, Metadata, Permissions},
    io,
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use crate::cache::filesystem::{open_directory, open_directory_at};

pub(super) use std::os::unix::net::{UnixListener as Listener, UnixStream as Stream};

const FULL_BACKLOG_RETRY_DELAY: Duration = Duration::from_millis(10);

pub(super) fn accept(listener: &Listener) -> io::Result<Stream> {
    listener.accept().map(|(connection, _)| connection)
}

pub(super) fn configure_connection(connection: &Stream) -> io::Result<()> {
    // BSD accept() can inherit the listener's nonblocking flag.
    connection.set_nonblocking(false)?;
    connection.set_write_timeout(Some(super::REQUEST_TIMEOUT))
}

pub(super) fn retryable_accept_error(error: &io::Error) -> bool {
    use rustix::io::Errno;
    error.kind() == io::ErrorKind::ConnectionAborted
        || error.raw_os_error().is_some_and(|code| {
            [Errno::MFILE, Errno::NFILE, Errno::NOBUFS, Errno::NOMEM]
                .into_iter()
                .any(|errno| errno.raw_os_error() == code)
        })
}

pub(super) fn read_before_deadline(
    connection: &mut Stream,
    bytes: &mut [u8],
    deadline: Instant,
) -> io::Result<usize> {
    wait_for_socket_event_before_deadline(connection, rustix::event::PollFlags::IN, deadline)?;
    std::io::Read::read(connection, bytes)
}

pub(super) const CONTROL_DIRECTORY: &str = ".narjar-control";
const SOCKET_NAME: &str = "gc.sock";

pub(super) fn socket_path(root: &Path) -> PathBuf {
    root.join(CONTROL_DIRECTORY).join(SOCKET_NAME)
}

/// Owns only the inode created by this daemon. A replacement is never unlinked.
pub(super) struct BoundSocket {
    pub(super) listener: UnixListener,
    path: PathBuf,
    identity: (u64, u64),
    _directory: File,
}

impl BoundSocket {
    /// Call only after the daemon has acquired the storage process lease.
    pub(super) fn bind(root: &Path) -> io::Result<Self> {
        let root = fs::canonicalize(root)?;
        let directory = prepare_private_directory(&root)?;
        let path = socket_path(&root);
        let endpoint = directory_socket_address(&directory, &path)?;
        remove_stale_socket(&path, &endpoint)?;
        let listener = UnixListener::bind(&endpoint)?;
        let metadata = fs::symlink_metadata(&path)?;
        let bound = Self {
            listener,
            path,
            identity: identity(&metadata),
            _directory: directory,
        };
        fs::set_permissions(&bound.path, Permissions::from_mode(0o600))?;
        bound.listener.set_nonblocking(true)?;
        Ok(bound)
    }
}

impl Drop for BoundSocket {
    fn drop(&mut self) {
        if let Ok(metadata) = fs::symlink_metadata(&self.path)
            && metadata.file_type().is_socket()
            && identity(&metadata) == self.identity
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub(super) fn connect(root: &Path) -> io::Result<UnixStream> {
    let directory = open_directory_at(open_directory(root)?, CONTROL_DIRECTORY)?;
    require_private_owner(&directory.metadata()?)?;
    let path = socket_path(root);
    let endpoint = directory_socket_address(&directory, &path)?;
    let metadata = fs::symlink_metadata(&path)?;
    require_private_owner(&metadata)?;
    if !metadata.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "control path is not a socket",
        ));
    }
    connect_before_deadline(&endpoint, Instant::now() + super::REQUEST_TIMEOUT)
}

fn directory_socket_address(directory: &File, path: &Path) -> io::Result<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let _ = path;
        Ok(PathBuf::from(format!(
            "/proc/self/fd/{}/{}",
            directory.as_raw_fd(),
            SOCKET_NAME
        )))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = directory;
        checked_listener_socket_path(path)
    }
}

#[cfg(any(not(target_os = "linux"), test))]
fn checked_listener_socket_path(path: &Path) -> io::Result<PathBuf> {
    std::os::unix::net::SocketAddr::from_pathname(path).map_err(|error| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            format!("online GC socket pathname exceeds this platform's Unix socket limit: {error}"),
        )
    })?;
    Ok(path.to_owned())
}

enum ConnectionAttempt {
    Connected(UnixStream),
    Retry,
}

fn connect_before_deadline(path: &Path, deadline: Instant) -> io::Result<UnixStream> {
    let address = rustix::net::SocketAddrUnix::new(path)?;
    std::iter::repeat_with(|| attempt_socket_connection(&address, deadline))
        .find_map(|attempt| match attempt {
            Ok(ConnectionAttempt::Connected(connection)) => Some(Ok(connection)),
            Ok(ConnectionAttempt::Retry) => None,
            Err(error) => Some(Err(error)),
        })
        .expect("connection retries terminate at their deadline")
}

fn attempt_socket_connection(
    address: &rustix::net::SocketAddrUnix,
    deadline: Instant,
) -> io::Result<ConnectionAttempt> {
    let remaining = connection_time_remaining(deadline)?;
    let socket = rustix::net::socket(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::STREAM,
        None,
    )?;
    rustix::io::fcntl_setfd(&socket, rustix::io::FdFlags::CLOEXEC)?;
    let stream = UnixStream::from(socket);
    stream.set_nonblocking(true)?;
    match rustix::net::connect(&stream, address) {
        Ok(()) => {
            stream.set_nonblocking(false)?;
            Ok(ConnectionAttempt::Connected(stream))
        }
        Err(rustix::io::Errno::AGAIN) => {
            // A full Unix backlog can require retrying connect rather than polling this socket.
            let retry_pause = crate::retry::randomized_delay(FULL_BACKLOG_RETRY_DELAY);
            std::thread::sleep(remaining.min(retry_pause));
            Ok(ConnectionAttempt::Retry)
        }
        Err(rustix::io::Errno::INPROGRESS) => {
            complete_pending_connection(stream, deadline).map(ConnectionAttempt::Connected)
        }
        Err(error) => Err(error.into()),
    }
}

fn complete_pending_connection(stream: UnixStream, deadline: Instant) -> io::Result<UnixStream> {
    wait_for_socket_event_before_deadline(&stream, rustix::event::PollFlags::OUT, deadline)?;
    if let Some(error) = stream.take_error()? {
        return Err(error);
    }
    stream.set_nonblocking(false)?;
    Ok(stream)
}

pub(super) fn wait_for_socket_event_before_deadline(
    stream: &UnixStream,
    events: rustix::event::PollFlags,
    deadline: Instant,
) -> io::Result<()> {
    std::iter::repeat_with(|| poll_control_socket_once(stream, events, deadline))
        .find_map(|result| match result {
            Ok(0) => Some(Err(io::ErrorKind::TimedOut.into())),
            Ok(_) => Some(Ok(())),
            Err(error) => match error.kind() {
                io::ErrorKind::Interrupted => None,
                _ => Some(Err(error)),
            },
        })
        .expect("interrupted socket polls terminate at their deadline")
}

fn poll_control_socket_once(
    stream: &UnixStream,
    events: rustix::event::PollFlags,
    deadline: Instant,
) -> io::Result<usize> {
    let timeout = rustix::event::Timespec::try_from(connection_time_remaining(deadline)?)
        .map_err(io::Error::other)?;
    let mut descriptor = [rustix::event::PollFd::new(stream, events)];
    rustix::event::poll(&mut descriptor, Some(&timeout)).map_err(Into::into)
}

fn connection_time_remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|time| !time.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

fn prepare_private_directory(root: &Path) -> io::Result<File> {
    let parent = open_directory(root)?;
    match rustix::fs::mkdirat(
        &parent,
        CONTROL_DIRECTORY,
        rustix::fs::Mode::from_raw_mode(0o700),
    ) {
        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
        Err(error) => return Err(error.into()),
    }
    let directory = open_directory_at(&parent, CONTROL_DIRECTORY)?;
    require_private_owner(&directory.metadata()?)?;
    Ok(directory)
}

fn require_private_owner(metadata: &Metadata) -> io::Result<()> {
    if metadata.uid() != rustix::process::getuid().as_raw() || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "control path must be private and owned by the invoking user",
        ));
    }
    Ok(())
}

fn identity(metadata: &Metadata) -> (u64, u64) {
    (metadata.dev(), metadata.ino())
}

fn remove_stale_socket(path: &Path, endpoint: &Path) -> io::Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if !metadata.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "refusing to remove a non-socket control path",
        ));
    }
    require_private_owner(&metadata)?;
    match connect_before_deadline(endpoint, Instant::now() + super::REQUEST_TIMEOUT) {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "control socket is already listening",
        )),
        Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => fs::remove_file(path),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_listener_pathnames_reserve_space_for_the_terminating_nul() {
        let first_rejected_length = (1..=256)
            .find(|length| {
                std::os::unix::net::SocketAddr::from_pathname("g".repeat(*length)).is_err()
            })
            .expect("the platform has a finite Unix socket pathname limit");

        let accepted_path = PathBuf::from("g".repeat(first_rejected_length - 1));
        assert_eq!(
            checked_listener_socket_path(&accepted_path).unwrap(),
            accepted_path,
            "the longest listener-compatible pathname remains available for online GC"
        );

        for length in [first_rejected_length, first_rejected_length + 1] {
            let path = PathBuf::from("g".repeat(length));
            let error = checked_listener_socket_path(&path).expect_err(
                "a pathname rejected by the listener must disable online GC, not serving",
            );
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            assert!(error.to_string().contains("socket pathname"));
        }
    }

    #[test]
    fn connected_control_streams_close_on_exec_and_use_blocking_deadline_io() {
        let root = tempfile::tempdir().unwrap();
        let bound = BoundSocket::bind(root.path()).unwrap();
        let stream = connect(root.path()).unwrap();
        assert!(
            rustix::io::fcntl_getfd(&stream)
                .unwrap()
                .contains(rustix::io::FdFlags::CLOEXEC),
            "a control descriptor must not leak into an executed child"
        );
        assert!(
            !rustix::fs::fcntl_getfl(&stream)
                .unwrap()
                .contains(rustix::fs::OFlags::NONBLOCK),
            "connected streams must honor the protocol's read/write deadlines"
        );
        assert!(bound.listener.accept().is_ok());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_full_listening_backlog_cannot_make_connect_or_stale_detection_wait_forever() {
        let root = tempfile::tempdir().unwrap();
        let bound = BoundSocket::bind(root.path()).unwrap();
        rustix::net::listen(&bound.listener, 0).unwrap();
        let queued = connect(root.path()).unwrap();
        let endpoint = directory_socket_address(&bound._directory, &bound.path).unwrap();
        let address = rustix::net::SocketAddrUnix::new(&endpoint).unwrap();
        assert!(
            matches!(
                attempt_socket_connection(&address, Instant::now() + Duration::from_secs(1))
                    .unwrap(),
                ConnectionAttempt::Retry
            ),
            "the fixture must actually saturate the backlog before testing its deadline"
        );
        let error = connect_before_deadline(&endpoint, Instant::now() + Duration::from_millis(25))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(
            bound.path.exists(),
            "a listening socket must never be removed as stale"
        );
        drop(queued);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn descriptor_relative_control_sockets_support_long_data_directory_paths() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("long-cache-root-".repeat(12));
        fs::create_dir(&data).unwrap();
        let bound = BoundSocket::bind(&data).unwrap();
        let connection = connect(&data).unwrap();
        assert!(bound.listener.accept().is_ok());
        drop(connection);
        drop(bound);
        assert!(!socket_path(&data).exists());
    }

    #[test]
    #[cfg(not(target_os = "linux"))]
    fn an_unsupported_control_address_is_reported_before_a_missing_socket_inode() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("long-cache-root-".repeat(12));
        fs::create_dir(&data).unwrap();
        prepare_private_directory(&data).unwrap();
        assert!(!socket_path(&data).exists());
        let error = connect(&data).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert!(error.to_string().contains("socket pathname"));
    }

    #[test]
    fn only_owned_stale_sockets_are_removed_and_the_live_socket_is_private() {
        let root = tempfile::tempdir().unwrap();
        prepare_private_directory(root.path()).unwrap();
        let path = socket_path(root.path());
        let stale = UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
        drop(stale);
        let bound = BoundSocket::bind(root.path()).unwrap();
        assert_eq!(
            fs::metadata(path.parent().unwrap()).unwrap().mode() & 0o777,
            0o700
        );
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        assert!(BoundSocket::bind(root.path()).is_err());
        assert!(connect(root.path()).is_ok());
        drop(bound);
        assert!(!path.exists());
    }

    #[test]
    fn binding_refuses_unrelated_files_symlinks_and_public_control_directories() {
        let root = tempfile::tempdir().unwrap();
        let directory = prepare_private_directory(root.path()).unwrap();
        let path = socket_path(root.path());
        fs::write(&path, b"not a socket").unwrap();
        assert!(BoundSocket::bind(root.path()).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"not a socket");
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(root.path(), &path).unwrap();
        assert!(BoundSocket::bind(root.path()).is_err());
        assert!(
            fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        fs::remove_file(&path).unwrap();
        directory
            .set_permissions(Permissions::from_mode(0o755))
            .unwrap();
        assert!(BoundSocket::bind(root.path()).is_err());
    }

    #[test]
    fn socket_cleanup_does_not_remove_a_replacement_inode() {
        let root = tempfile::tempdir().unwrap();
        let bound = BoundSocket::bind(root.path()).unwrap();
        let path = socket_path(root.path());
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"replacement").unwrap();
        drop(bound);
        assert_eq!(fs::read(path).unwrap(), b"replacement");
    }
}
