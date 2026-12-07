// SPDX-License-Identifier: Apache-2.0
//! Client of a switch that listens on a Unix stream socket.
//!
//! The switch is another process of the same user (the Jerboa daemon). The
//! socket file and the peer are checked before anything is exchanged, and a
//! link that ends is retried once a second for the life of the VM.

use super::Stop;
use super::stream::Link;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

const RECONNECT: Duration = Duration::from_secs(1);
/// A peer that takes nothing for this long has stalled: the link is dropped
/// and made again rather than holding the guest's frames forever.
const WRITE_STALL: Duration = Duration::from_secs(5);
/// macOS gives Unix stream sockets 8 KiB buffers, less than one jumbo
/// frame; ask for room for a burst. Best effort: the kernel caps it.
const SOCKET_BUFFER: libc::c_int = 1 << 20;

/// The user id of the process at the other end.
fn peer_uid(stream: &UnixStream) -> io::Result<libc::uid_t> {
    let fd = stream.as_raw_fd();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: `cred` and `len` are valid for the call and describe each
        // other.
        let r = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut cred).cast(),
                &mut len,
            )
        };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(cred.uid)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let (mut uid, mut gid) = (0, 0);
        // SAFETY: both out-pointers are valid.
        if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(uid)
    }
}

/// Connects to the switch at `path` for a VMM that runs as user `me`:
/// the socket file and the peer must both be that user's alone. This is
/// the part that needs the file system; a jailed VMM has it done by the
/// process outside (`sandbox::connect_unix`).
pub fn open_switch(path: &Path, me: libc::uid_t) -> io::Result<UnixStream> {
    let refuse = |why: &str| io::Error::new(io::ErrorKind::PermissionDenied, why.to_string());
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.file_type().is_socket() {
        return Err(refuse("not a socket"));
    }
    if meta.uid() != me || meta.mode() & 0o077 != 0 {
        return Err(refuse("the socket must belong to this user alone"));
    }
    let stream = UnixStream::connect(path)?;
    if peer_uid(&stream)? != me {
        return Err(refuse("the switch runs as another user"));
    }
    Ok(stream)
}

fn connect(path: &Path) -> io::Result<UnixStream> {
    // SAFETY: no arguments, cannot fail.
    let me = unsafe { libc::geteuid() };
    let stream = crate::sandbox::connect_unix(path, |path| open_switch(path, me))?;
    let size = SOCKET_BUFFER;
    for option in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
        // SAFETY: a valid descriptor and a `c_int` option value.
        unsafe {
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                (&raw const size).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    stream.set_write_timeout(Some(WRITE_STALL))?;
    Ok(stream)
}

/// Starts the thread that keeps `link` connected to the switch at `path`.
pub fn spawn(path: PathBuf, link: Arc<Link>, stop: Arc<Stop>) -> io::Result<JoinHandle<()>> {
    std::thread::Builder::new()
        .name("net-unix".into())
        .spawn(move || {
            // One line per change of state, not per attempt: a switch that
            // is away must not fill the log.
            let mut last = String::new();
            let mut report = |text: String| {
                if text != last {
                    eprintln!("spark: network: {}: {text}", path.display());
                    last = text;
                }
            };
            while !stop.stopped() {
                match connect(&path).and_then(|s| Ok((s.try_clone()?, s.try_clone()?, s))) {
                    Ok((reader, writer, control)) => {
                        let control = Arc::new(control);
                        let hangup = move || {
                            let _ = control.shutdown(std::net::Shutdown::Both);
                        };
                        let registered = {
                            let hangup = hangup.clone();
                            stop.set_hangup(Some(Box::new(hangup)))
                        };
                        if !registered {
                            break;
                        }
                        report("connected".into());
                        let error = link.serve(&reader, &writer, &hangup);
                        stop.set_hangup(None);
                        report(format!("link down: {error}"));
                    }
                    Err(e) => report(format!("cannot connect: {e}")),
                }
                if stop.sleep(RECONNECT) {
                    break;
                }
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use spark_core::virtio::net::{Net, NetBackend};
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("spark-net-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn read_frame(s: &mut UnixStream) -> Vec<u8> {
        let mut len = [0u8; 4];
        s.read_exact(&mut len).unwrap();
        let mut frame = vec![0; u32::from_be_bytes(len) as usize];
        s.read_exact(&mut frame).unwrap();
        frame
    }

    fn send_until_taken(link: &Link, frame: &[u8]) {
        for _ in 0..5000 {
            if link.connected() {
                assert!(link.send(frame));
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("the link never came up");
    }

    #[test]
    fn connects_checks_the_socket_and_reconnects() {
        let dir = temp_dir("unix");
        let path = dir.join("switch.sock");
        // A file that is not a socket, or one others can reach, is refused.
        std::fs::write(&path, b"").unwrap();
        assert_eq!(
            connect(&path).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        std::fs::remove_file(&path).unwrap();
        let listener = UnixListener::bind(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(
            connect(&path).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let net = Arc::new(Net::new([2, 0, 0, 0, 0, 1], 1500, 0, 0));
        let link = Link::new(net.clone());
        let stop = Arc::new(Stop::default());
        let thread = spawn(path.clone(), link.clone(), stop.clone()).unwrap();

        let (mut first, _) = listener.accept().unwrap();
        send_until_taken(&link, &[0x5a; 64]);
        assert_eq!(read_frame(&mut first), vec![0x5a; 64]);
        // The switch goes away and comes back: the client follows.
        drop(first);
        let (mut second, _) = listener.accept().unwrap();
        // Frames for the guest arrive at the device (no driver: counted).
        let mut framed = 60u32.to_be_bytes().to_vec();
        framed.extend_from_slice(&[0x11; 60]);
        second.write_all(&framed).unwrap();
        for _ in 0..5000 {
            if net
                .stats()
                .rx_dropped_packets
                .load(std::sync::atomic::Ordering::SeqCst)
                == 1
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            net.stats()
                .rx_dropped_packets
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        // Stopping ends the connection in use and the thread.
        stop.stop();
        thread.join().unwrap();
        let mut rest = Vec::new();
        assert_eq!(second.read_to_end(&mut rest).unwrap(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
