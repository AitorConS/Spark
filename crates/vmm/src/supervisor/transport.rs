// SPDX-License-Identifier: Apache-2.0
//! Where the API listens.
//!
//! The server only needs to accept byte streams with deadlines, so the
//! transport is a small trait: a Unix socket here, and whatever a host
//! without them uses in its own implementation.

use std::io::{Read, Write};
use std::time::Duration;

pub trait Listener: Send + 'static {
    type Stream: Read + Write + Send + 'static;
    /// Blocks until a client connects. Every read and write on the stream
    /// returned fails after `deadline` without progress.
    fn accept(&self, deadline: Duration) -> std::io::Result<Self::Stream>;
}

#[cfg(unix)]
pub use unix::bind;

#[cfg(unix)]
mod unix {
    use super::Listener;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    /// A listening Unix socket whose path is removed with it.
    pub struct UnixApi {
        listener: UnixListener,
        path: PathBuf,
    }

    /// Binds the API socket, readable and writable by its owner only: who
    /// can open it controls the VM. An existing path is never replaced; it
    /// may be another VM's.
    pub fn bind(path: &Path) -> Result<UnixApi, String> {
        if std::fs::symlink_metadata(path).is_ok() {
            return Err("API socket path already exists".into());
        }
        // The mode is right from the moment the socket exists.
        // SAFETY: umask only changes this process's file creation mask; no
        // other thread creates files yet.
        let old = unsafe { libc::umask(0o177) };
        let bound = UnixListener::bind(path);
        // SAFETY: as above; restores the previous mask.
        unsafe { libc::umask(old) };
        let listener = bound.map_err(|e| format!("{}: {e}", path.display()))?;
        let api = UnixApi {
            listener,
            path: path.to_owned(),
        };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(api)
    }

    impl UnixApi {
        /// A second handle for the accepting thread; the original keeps
        /// ownership of the path.
        pub fn acceptor(&self) -> std::io::Result<Acceptor> {
            self.listener.try_clone().map(Acceptor)
        }
    }

    impl Drop for UnixApi {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    pub struct Acceptor(UnixListener);

    impl Listener for Acceptor {
        type Stream = UnixStream;
        fn accept(&self, deadline: Duration) -> std::io::Result<UnixStream> {
            let (stream, _) = self.0.accept()?;
            stream.set_read_timeout(Some(deadline))?;
            stream.set_write_timeout(Some(deadline))?;
            Ok(stream)
        }
    }
}

#[cfg(windows)]
pub use windows::{Client, bind, connect};

/// Windows has had `AF_UNIX` stream sockets since Windows 10 1803, with a
/// file for an address as elsewhere, so the API is reached the same way on
/// every host (`curl --unix-socket`). The standard library has no type for
/// them there; this is Winsock.
#[cfg(windows)]
mod windows {
    use super::Listener;
    use std::io::{self, Read, Write};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation};
    use windows_sys::Win32::Networking::WinSock::{
        AF_UNIX, INVALID_SOCKET, POLLRDNORM, SD_BOTH, SD_SEND, SO_RCVTIMEO, SO_SNDTIMEO,
        SOCK_STREAM, SOCKADDR, SOCKADDR_UN, SOCKET, SOL_SOCKET, SOMAXCONN,
        WSA_FLAG_NO_HANDLE_INHERIT, WSA_FLAG_OVERLAPPED, WSADATA, WSAGetLastError, WSAPOLLFD,
        WSAPoll, WSASocketW, WSAStartup, accept, bind as bind_socket, closesocket,
        connect as connect_socket, listen, recv, send, setsockopt, shutdown,
    };

    fn last() -> io::Error {
        // SAFETY: reads this thread's last Winsock error.
        io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
    }

    fn startup() -> io::Result<()> {
        static STARTED: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
        let status = *STARTED.get_or_init(|| {
            // SAFETY: a valid out-pointer; Winsock 2.2, never cleaned up:
            // the process uses it until it ends.
            unsafe {
                let mut data: WSADATA = std::mem::zeroed();
                WSAStartup(0x0202, &mut data)
            }
        });
        if status == 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(status))
        }
    }

    /// A socket closed with its owner.
    struct Socket(SOCKET);

    // SAFETY: a socket is a kernel object usable from any thread.
    unsafe impl Send for Socket {}
    // SAFETY: as above; Winsock serialises what needs it.
    unsafe impl Sync for Socket {}

    impl Drop for Socket {
        fn drop(&mut self) {
            // SAFETY: the socket is ours and closed once.
            unsafe { closesocket(self.0) };
        }
    }

    impl Socket {
        /// A stream socket no child process inherits: the VMM child must
        /// not hold the API it is driven through.
        fn new() -> io::Result<Self> {
            startup()?;
            // SAFETY: no protocol information; flags only.
            let socket = unsafe {
                WSASocketW(
                    i32::from(AF_UNIX),
                    SOCK_STREAM,
                    0,
                    std::ptr::null(),
                    0,
                    WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
                )
            };
            if socket == INVALID_SOCKET {
                return Err(last());
            }
            Ok(Self(socket))
        }

        fn set_timeout(&self, option: i32, time: Duration) -> io::Result<()> {
            let ms = u32::try_from(time.as_millis()).unwrap_or(u32::MAX).max(1);
            // SAFETY: the option value is a 32-bit count of milliseconds.
            let status =
                unsafe { setsockopt(self.0, SOL_SOCKET, option, (&raw const ms).cast(), 4) };
            if status == 0 { Ok(()) } else { Err(last()) }
        }
    }

    /// The address of a socket file. Paths are UTF-8 and at most 107 bytes.
    fn address(path: &Path) -> Result<SOCKADDR_UN, String> {
        let text = path
            .to_str()
            .ok_or_else(|| format!("{}: not a Unicode path", path.display()))?;
        // SAFETY: all-zero is a valid value of this plain structure.
        let mut address: SOCKADDR_UN = unsafe { std::mem::zeroed() };
        if text.len() >= address.sun_path.len() || text.contains('\0') {
            return Err(format!(
                "{}: a socket path is at most {} bytes",
                path.display(),
                address.sun_path.len() - 1
            ));
        }
        address.sun_family = AF_UNIX;
        for (to, from) in address.sun_path.iter_mut().zip(text.bytes()) {
            *to = from as _;
        }
        Ok(address)
    }

    /// A listening socket whose file is removed with it.
    pub struct UnixApi {
        listener: Arc<Socket>,
        path: PathBuf,
    }

    /// Binds the API socket, open to the user who runs Spark and nobody
    /// else: who can open it controls the VM. The file's access list is
    /// set before the socket listens, so nobody connects in between. An
    /// existing path is never replaced; it may be another VM's.
    pub fn bind(path: &Path) -> Result<UnixApi, String> {
        if std::fs::symlink_metadata(path).is_ok() {
            return Err("API socket path already exists".into());
        }
        let at = |e: io::Error| format!("{}: {e}", path.display());
        let address = address(path)?;
        let socket = Socket::new().map_err(at)?;
        // SAFETY: `address` is a whole SOCKADDR_UN.
        let bound = unsafe {
            bind_socket(
                socket.0,
                (&raw const address).cast::<SOCKADDR>(),
                size_of::<SOCKADDR_UN>() as i32,
            )
        };
        if bound != 0 {
            return Err(at(last()));
        }
        // From here the file exists and is ours to remove.
        let api = UnixApi {
            listener: Arc::new(socket),
            path: path.to_owned(),
        };
        crate::os::restrict_to_user(path).map_err(at)?;
        // SAFETY: a bound socket.
        if unsafe { listen(api.listener.0, SOMAXCONN as i32) } != 0 {
            return Err(at(last()));
        }
        Ok(api)
    }

    impl UnixApi {
        /// A second handle for the accepting thread; the original keeps
        /// ownership of the path.
        pub fn acceptor(&self) -> io::Result<Acceptor> {
            Ok(Acceptor(self.listener.clone()))
        }
    }

    impl Drop for UnixApi {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    pub struct Acceptor(Arc<Socket>);

    impl Listener for Acceptor {
        type Stream = Stream;
        fn accept(&self, deadline: Duration) -> io::Result<Stream> {
            // SAFETY: the peer's address is not asked for.
            let socket = unsafe { accept(self.0.0, std::ptr::null_mut(), std::ptr::null_mut()) };
            if socket == INVALID_SOCKET {
                return Err(last());
            }
            let stream = Stream(Socket(socket));
            // An accepted socket takes after its listener, but nothing
            // promises that for inheritance.
            // SAFETY: a socket is a kernel handle; clearing a flag on it.
            unsafe { SetHandleInformation(socket as HANDLE, HANDLE_FLAG_INHERIT, 0) };
            stream.0.set_timeout(SO_RCVTIMEO, deadline)?;
            stream.0.set_timeout(SO_SNDTIMEO, deadline)?;
            Ok(stream)
        }
    }

    /// One API connection.
    pub struct Stream(Socket);

    impl Read for Stream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let len = i32::try_from(buf.len()).unwrap_or(i32::MAX);
            // SAFETY: `buf` is writable for `len` bytes.
            let n = unsafe { recv(self.0.0, buf.as_mut_ptr(), len, 0) };
            if n < 0 { Err(last()) } else { Ok(n as usize) }
        }
    }

    impl Write for Stream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let len = i32::try_from(buf.len()).unwrap_or(i32::MAX);
            // SAFETY: `buf` is readable for `len` bytes.
            let n = unsafe { send(self.0.0, buf.as_ptr(), len, 0) };
            if n < 0 { Err(last()) } else { Ok(n as usize) }
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A client of another process's socket (the network relay's
    /// connection to a Jerboa switch): read on one thread, written on
    /// another.
    ///
    /// Winsock does not wake a `recv` blocked on another thread when the
    /// socket is shut down, so a read waits for data in short slices
    /// (`WSAPoll`) and only then takes it, and a read after
    /// [`Connection::hang_up`] ends as the end of the stream.
    pub struct Client {
        socket: Arc<Socket>,
        closed: Arc<std::sync::atomic::AtomicBool>,
    }

    /// How long one wait for the switch's bytes lasts before the reader
    /// checks whether it was hung up.
    const READ_SLICE: Duration = Duration::from_millis(100);

    /// Connects to the socket file at `path`.
    pub fn connect(path: &Path) -> io::Result<Client> {
        let address = address(path).map_err(io::Error::other)?;
        let socket = Socket::new()?;
        // SAFETY: `address` is a whole SOCKADDR_UN.
        let status = unsafe {
            connect_socket(
                socket.0,
                (&raw const address).cast::<SOCKADDR>(),
                size_of::<SOCKADDR_UN>() as i32,
            )
        };
        if status != 0 {
            return Err(last());
        }
        // A switch that takes nothing for this long has stalled.
        socket.set_timeout(SO_SNDTIMEO, Duration::from_secs(5))?;
        Ok(Client {
            socket: Arc::new(socket),
            closed: Arc::default(),
        })
    }

    impl Read for Client {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            use std::sync::atomic::Ordering;
            let len = i32::try_from(buf.len()).unwrap_or(i32::MAX);
            let slice = READ_SLICE.as_millis() as i32;
            loop {
                if self.closed.load(Ordering::SeqCst) {
                    return Ok(0);
                }
                let mut poll = WSAPOLLFD {
                    fd: self.socket.0,
                    events: POLLRDNORM,
                    revents: 0,
                };
                // SAFETY: one valid entry.
                let ready = unsafe { WSAPoll(&mut poll, 1, slice) };
                if ready < 0 {
                    return Err(last());
                }
                // Data, the end, or an error: `recv` says which, at once.
                if ready > 0 {
                    // SAFETY: `buf` is writable for `len` bytes.
                    let n = unsafe { recv(self.socket.0, buf.as_mut_ptr(), len, 0) };
                    return if n < 0 { Err(last()) } else { Ok(n as usize) };
                }
            }
        }
    }

    struct ClientWriter(Arc<Socket>);

    impl Write for ClientWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let len = i32::try_from(buf.len()).unwrap_or(i32::MAX);
            // SAFETY: `buf` is readable for `len` bytes.
            let n = unsafe { send(self.0.0, buf.as_ptr(), len, 0) };
            if n < 0 { Err(last()) } else { Ok(n as usize) }
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl crate::machine::net::relay::Connection for Client {
        fn writer(&self) -> io::Result<Box<dyn Write + Send>> {
            Ok(Box::new(ClientWriter(self.socket.clone())))
        }

        fn hang_up(&self) -> io::Result<Box<dyn Fn() + Send + Sync>> {
            let (socket, closed) = (self.socket.clone(), self.closed.clone());
            Ok(Box::new(move || {
                closed.store(true, std::sync::atomic::Ordering::SeqCst);
                // SAFETY: the socket stays open while `socket` holds it.
                unsafe { shutdown(socket.0, SD_BOTH) };
            }))
        }
    }

    impl Drop for Stream {
        fn drop(&mut self) {
            // The answer is delivered before the socket goes: a plain close
            // with a request body unread would reset the connection.
            // SAFETY: the socket is still open here.
            unsafe { shutdown(self.0.0, SD_SEND) };
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use windows_sys::Win32::Networking::WinSock::connect;

        fn client(path: &Path) -> io::Result<Stream> {
            let socket = Socket::new()?;
            let address = address(path).map_err(io::Error::other)?;
            // SAFETY: `address` is a whole SOCKADDR_UN.
            let status = unsafe {
                connect(
                    socket.0,
                    (&raw const address).cast::<SOCKADDR>(),
                    size_of::<SOCKADDR_UN>() as i32,
                )
            };
            if status != 0 {
                return Err(last());
            }
            Ok(Stream(socket))
        }

        #[test]
        fn a_client_connects_and_bytes_flow_both_ways() {
            let dir = std::env::temp_dir().join(format!("spark-api-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("api.sock");
            let api = bind(&path).unwrap();
            assert!(bind(&path).is_err(), "an existing socket is never replaced");
            let acceptor = api.acceptor().unwrap();
            let server = std::thread::spawn(move || {
                let mut stream = acceptor.accept(Duration::from_secs(5)).unwrap();
                let mut got = [0u8; 5];
                stream.read_exact(&mut got).unwrap();
                stream.write_all(&got).unwrap();
            });
            let mut stream = client(&path).unwrap();
            stream.write_all(b"hello").unwrap();
            let mut back = Vec::new();
            stream.read_to_end(&mut back).unwrap();
            assert_eq!(back, b"hello");
            server.join().unwrap();
            drop(api);
            assert!(!path.exists(), "the socket file goes with the listener");
            let _ = std::fs::remove_dir_all(dir);
        }

        #[test]
        fn a_silent_client_times_out() {
            let dir = std::env::temp_dir().join(format!("spark-api-t-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("api.sock");
            let api = bind(&path).unwrap();
            let acceptor = api.acceptor().unwrap();
            let _client = client(&path).unwrap();
            let mut stream = acceptor.accept(Duration::from_millis(200)).unwrap();
            let error = stream.read(&mut [0u8; 1]).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");
            drop(api);
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}
