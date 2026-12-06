//! #457: heartbeat datagrams with the time the kernel received them.
//!
//! The standby judges the primary by how long ago a heartbeat *arrived*. If the standby's own
//! receive thread is held up (a paused VM, a loaded host, a slow key-store call), heartbeats
//! keep arriving and wait in the socket. Stamping them when the thread finally reads them would
//! make a live primary look silent; so each datagram carries the kernel's arrival time
//! (`SO_TIMESTAMPNS`, Linux), and the receive loop reads every datagram already queued before
//! it decides anything.
//!
//! Where the kernel gives no timestamp (another OS, or the option refused), the receive time is
//! used instead, as before #457, and the host says so once (`heartbeat_rx_stamp`).
//!
//! This is the only `unsafe` in the edge: two libc calls (`setsockopt`, `recvmsg`) on a socket
//! this module owns a reference to, with buffers it allocates and lengths it passes. The control
//! message is parsed from bytes, without pointer casts.

use std::net::UdpSocket;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How a heartbeat's arrival time is taken on this host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stamp {
    /// The kernel's arrival time (`SO_TIMESTAMPNS`).
    Kernel,
    /// When the receive thread read the datagram (no kernel timestamps here).
    ReceiveTime,
}

impl Stamp {
    pub fn as_str(self) -> &'static str {
        match self {
            Stamp::Kernel => "kernel",
            Stamp::ReceiveTime => "receive_time",
        }
    }
}

/// One datagram, and how long before it was read the kernel received it.
pub struct Datagram {
    pub bytes: Vec<u8>,
    /// Zero when the kernel gave no timestamp.
    pub age: Duration,
}

/// A kernel timestamp older than this is not believed (the wall clock was stepped while the
/// datagram waited); the receive time is used for that datagram instead.
const MAX_AGE: Duration = Duration::from_secs(5);

/// Asks the kernel to stamp each datagram on arrival. Returns how stamps will be taken.
#[cfg(target_os = "linux")]
pub fn enable(sock: &UdpSocket) -> Stamp {
    use std::os::fd::AsRawFd;
    if cfg!(not(target_pointer_width = "64")) {
        return Stamp::ReceiveTime; // the control message is parsed for the 64-bit layout
    }
    let on: libc::c_int = 1;
    // SAFETY: a valid open socket descriptor (borrowed for the call); `on` lives for the call
    // and its size is passed exactly.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_TIMESTAMPNS,
            (&on as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Stamp::Kernel
    } else {
        Stamp::ReceiveTime
    }
}

#[cfg(not(target_os = "linux"))]
pub fn enable(_sock: &UdpSocket) -> Stamp {
    Stamp::ReceiveTime
}

/// Reads one datagram into `buf`. `wait`: block up to the socket's read timeout; otherwise
/// return at once. `Ok(None)` when nothing is queued (or the timeout passed).
#[cfg(target_os = "linux")]
pub fn recv(sock: &UdpSocket, buf: &mut [u8], wait: bool) -> std::io::Result<Option<Datagram>> {
    use std::os::fd::AsRawFd;
    // Room for one SCM_TIMESTAMPNS control message (a timespec), 8-byte aligned.
    let mut control = [0u64; 8];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    // SAFETY: msghdr is plain data; all-zero is a valid empty header.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = std::mem::size_of_val(&control) as _;
    let flags = if wait { 0 } else { libc::MSG_DONTWAIT };
    // SAFETY: the descriptor is valid for the call; `msg` points at `iov`, `buf` and `control`,
    // which all outlive the call, with their true lengths. The kernel writes at most those.
    let n = unsafe { libc::recvmsg(sock.as_raw_fd(), &mut msg, flags) };
    if n < 0 {
        let e = std::io::Error::last_os_error();
        return match e.kind() {
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => Ok(None),
            std::io::ErrorKind::Interrupted => Ok(None),
            _ => Err(e),
        };
    }
    let used = (msg.msg_controllen as usize).min(std::mem::size_of_val(&control));
    let bytes: Vec<u8> = control.iter().flat_map(|w| w.to_ne_bytes()).collect();
    let age = kernel_time(&bytes[..used])
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .filter(|a| *a <= MAX_AGE)
        .unwrap_or(Duration::ZERO);
    Ok(Some(Datagram {
        bytes: buf[..n as usize].to_vec(),
        age,
    }))
}

#[cfg(not(target_os = "linux"))]
pub fn recv(sock: &UdpSocket, buf: &mut [u8], wait: bool) -> std::io::Result<Option<Datagram>> {
    sock.set_nonblocking(!wait)?;
    let r = match sock.recv_from(buf) {
        Ok((n, _)) => Ok(Some(Datagram {
            bytes: buf[..n].to_vec(),
            age: Duration::ZERO,
        })),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    };
    sock.set_nonblocking(false)?;
    r
}

/// The SCM_TIMESTAMPNS time in a control buffer, read from bytes (Linux, 64-bit layout:
/// cmsghdr = len usize, level i32, type i32; then a timespec of two i64).
fn kernel_time(control: &[u8]) -> Option<SystemTime> {
    const HDR: usize = 16;
    let mut off = 0usize;
    while off + HDR <= control.len() {
        let len = usize::from_ne_bytes(control[off..off + 8].try_into().ok()?);
        let level = i32::from_ne_bytes(control[off + 8..off + 12].try_into().ok()?);
        let kind = i32::from_ne_bytes(control[off + 12..off + 16].try_into().ok()?);
        if len < HDR || off + len > control.len() {
            return None;
        }
        if level == SOL_SOCKET && kind == SCM_TIMESTAMPNS && len >= HDR + 16 {
            let d = &control[off + HDR..off + HDR + 16];
            let sec = i64::from_ne_bytes(d[..8].try_into().ok()?);
            let nsec = i64::from_ne_bytes(d[8..].try_into().ok()?);
            if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
                return None;
            }
            return Some(UNIX_EPOCH + Duration::new(sec as u64, nsec as u32));
        }
        off += (len + 7) & !7;
    }
    None
}

#[cfg(target_os = "linux")]
const SOL_SOCKET: i32 = libc::SOL_SOCKET;
#[cfg(target_os = "linux")]
const SCM_TIMESTAMPNS: i32 = libc::SCM_TIMESTAMPNS;
#[cfg(not(target_os = "linux"))]
const SOL_SOCKET: i32 = 1;
#[cfg(not(target_os = "linux"))]
const SCM_TIMESTAMPNS: i32 = 35;

#[cfg(test)]
mod tests {
    use super::*;

    fn cmsg(level: i32, kind: i32, sec: i64, nsec: i64) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&32usize.to_ne_bytes());
        b.extend_from_slice(&level.to_ne_bytes());
        b.extend_from_slice(&kind.to_ne_bytes());
        b.extend_from_slice(&sec.to_ne_bytes());
        b.extend_from_slice(&nsec.to_ne_bytes());
        b
    }

    #[test]
    fn reads_the_kernel_timestamp() {
        let t = kernel_time(&cmsg(SOL_SOCKET, SCM_TIMESTAMPNS, 1_700_000_000, 5)).unwrap();
        assert_eq!(t, UNIX_EPOCH + Duration::new(1_700_000_000, 5));
    }

    #[test]
    fn refuses_other_or_broken_control_messages() {
        assert_eq!(kernel_time(&[]), None);
        assert_eq!(kernel_time(&cmsg(SOL_SOCKET, 99, 1, 1)), None);
        assert_eq!(
            kernel_time(&cmsg(SOL_SOCKET, SCM_TIMESTAMPNS, 1, 2_000_000_000)),
            None
        );
        let mut short = cmsg(SOL_SOCKET, SCM_TIMESTAMPNS, 1, 1);
        short[0] = 200; // length past the buffer
        assert_eq!(kernel_time(&short), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_queued_datagram_keeps_its_arrival_time() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        assert_eq!(enable(&rx), Stamp::Kernel);
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        tx.send_to(b"hb", rx.local_addr().unwrap()).unwrap();
        // The reader is "held up" for 120 ms; the datagram waited in the socket.
        std::thread::sleep(Duration::from_millis(120));
        let mut buf = [0u8; 64];
        let d = recv(&rx, &mut buf, false).unwrap().unwrap();
        assert_eq!(d.bytes, b"hb");
        assert!(d.age >= Duration::from_millis(100), "age {:?}", d.age);
        assert!(
            recv(&rx, &mut buf, false).unwrap().is_none(),
            "nothing else queued"
        );
    }
}
