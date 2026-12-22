//! What our UDP sockets need beyond tokio's API.
//!
//! If macOS blocks all incoming connections, a packet from an address to which a socket has not sent yet
//! blocks this one address for the socket, in both directions: sending there fails with `EPIPE`. The
//! socket still works for all others. A second socket on the same port gets through, if it sends first.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::{
    net::UdpSocket,
    time::{Instant, sleep},
};
use ts_packet::PacketMut;

/// Opens a socket on a port, or on any free one if it is 0. One for IPv6 is only for that, so that IPv4 can
/// have the same port.
pub fn bind(ip: IpAddr, port: u16) -> io::Result<UdpSocket> {
    let sock = new_socket(ip.is_ipv6())?;
    sock.bind(&SocketAddr::new(ip, port).into())?;
    UdpSocket::from_std(sock.into())
}

/// The size asked for each socket's receive and send buffers, as Go's `socketBufferSize`. The system's
/// defaults are smaller (786 kB to receive, on macOS), and a burst that arrives while we are busy is lost.
const BUFFER_SIZE: usize = 7 << 20;

fn new_socket(ipv6: bool) -> io::Result<Socket> {
    let domain = if ipv6 { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    if ipv6 {
        sock.set_only_v6(true)?;
    }
    // As Go does, a smaller buffer is only slower: say so and go on.
    for (direction, set) in [
        ("receive", sock.set_recv_buffer_size(BUFFER_SIZE)),
        ("send", sock.set_send_buffer_size(BUFFER_SIZE)),
    ] {
        if let Err(error) = set {
            tracing::warn!(direction, size = BUFFER_SIZE, %error, "the UDP buffer keeps the system's size, which is slower");
        }
    }
    Ok(sock)
}

/// How long a port may stay taken after we have closed it.
const PORT_CLOSES_WITHIN: Duration = Duration::from_millis(100);

/// Like [`bind`], for a port that we may just have closed.
///
/// It can stay taken for a moment: a process that is being started has copies of our sockets until it runs
/// its own program.
pub async fn bind_again(ip: IpAddr, port: u16) -> io::Result<UdpSocket> {
    let deadline = Instant::now() + PORT_CLOSES_WITHIN;
    loop {
        match bind(ip, port) {
            Err(error) if error.kind() == io::ErrorKind::AddrInUse && Instant::now() < deadline => {
                sleep(Duration::from_millis(5)).await;
            }
            result => return result,
        }
    }
}

/// Whether the system has closed the socket, for example during sleep. If it can't tell, yes.
///
/// The Go client asks the same (tailscale/tailscale#23124).
#[cfg(target_os = "macos")]
pub fn is_defunct(sock: &UdpSocket) -> bool {
    use std::os::fd::AsRawFd;

    /// From `sys/socket.h` in Apple's kernel sources. It needs no privileges.
    const SO_ISDEFUNCT: libc::c_int = 0x1101;

    let mut defunct: libc::c_int = 0;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: the descriptor stays open while `sock` is borrowed, and both pointers are to local variables of
    // the types that the call expects. It writes at most `len` bytes, which is the size of `defunct`.
    let result = unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_ISDEFUNCT,
            (&raw mut defunct).cast(),
            &mut len,
        )
    };
    result != 0 || defunct != 0
}

/// Other systems don't block single addresses, so a closed socket is closed.
#[cfg(not(target_os = "macos"))]
pub fn is_defunct(_: &UdpSocket) -> bool {
    true
}

/// How often [`connect_from`] tries to connect while the system says that the address is in use.
#[cfg(target_os = "macos")]
const CONNECT_TRIES: u32 = 8;

/// The pause between two such tries. Ten microseconds were enough when it was seen.
#[cfg(target_os = "macos")]
const CONNECT_PAUSE: std::time::Duration = std::time::Duration::from_micros(250);

/// Opens a socket for one peer on the port of a shared one. From then on, it gets the peer's packets, and
/// the shared one all others.
#[cfg(target_os = "macos")]
pub fn connect_from(shared: &UdpSocket, peer: SocketAddr) -> io::Result<UdpSocket> {
    use socket2::SockRef;

    let local = shared.local_addr()?;
    let sock = new_socket(peer.is_ipv6())?;

    // Both sockets have to allow it. The shared one does only now, so that no other program gets the port.
    sock.set_reuse_port(true)?;
    let shared = SockRef::from(shared);
    shared.set_reuse_port(true)?;
    let bound = sock.bind(&SocketAddr::new(unspecified(local), local.port()).into());
    shared.set_reuse_port(false)?;
    bound?;

    // If a socket to the same peer was closed a moment ago, on another thread's watch the system may still
    // have it for some microseconds, and refuses a second one.
    let mut tries = 0;
    while let Err(error) = sock.connect(&peer.into()) {
        tries += 1;
        if error.kind() != io::ErrorKind::AddrInUse || tries == CONNECT_TRIES {
            return Err(error);
        }
        std::thread::sleep(CONNECT_PAUSE);
    }
    UdpSocket::from_std(sock.into())
}

#[cfg(target_os = "macos")]
fn unspecified(addr: SocketAddr) -> IpAddr {
    if addr.is_ipv4() {
        std::net::Ipv4Addr::UNSPECIFIED.into()
    } else {
        std::net::Ipv6Addr::UNSPECIFIED.into()
    }
}

/// Not needed on other systems, see [`is_defunct`].
#[cfg(not(target_os = "macos"))]
pub fn connect_from(_: &UdpSocket, _: SocketAddr) -> io::Result<UdpSocket> {
    Err(io::ErrorKind::Unsupported.into())
}

/// The size of one receive buffer: the largest datagram there is.
const DATAGRAM: usize = u16::MAX as usize;

/// Receives several datagrams per system call where the system offers it: on Linux, with `recvmmsg`.
/// Elsewhere, and if Linux refuses what that needs, one datagram per call.
pub struct Batch {
    #[cfg(target_os = "linux")]
    state: Option<quinn_udp::UdpSocketState>,
}

impl Batch {
    /// What `sock` needs. It changes some of its options.
    #[cfg(target_os = "linux")]
    pub fn new(sock: &UdpSocket) -> Self {
        let state = linux::state(sock)
            .inspect_err(|error| {
                tracing::warn!(%error, "one udp datagram per system call, which is slower");
            })
            .ok();
        Self { state }
    }

    /// What `sock` needs: nothing here.
    #[cfg(not(target_os = "linux"))]
    pub fn new(_: &UdpSocket) -> Self {
        Self {}
    }

    /// One datagram per system call, as where the system offers no more.
    #[cfg(test)]
    pub fn single() -> Self {
        Self {
            #[cfg(target_os = "linux")]
            state: None,
        }
    }

    /// The most datagrams that one system call takes.
    #[cfg(all(test, target_os = "linux"))]
    pub const PER_CALL: usize = quinn_udp::BATCH_SIZE;
    #[cfg(all(test, not(target_os = "linux")))]
    pub const PER_CALL: usize = 1;

    /// A buffer for [`Self::try_recv`].
    pub fn buffer(&self) -> Vec<u8> {
        #[cfg(target_os = "linux")]
        if self.state.is_some() {
            return vec![0; quinn_udp::BATCH_SIZE * DATAGRAM];
        }
        vec![0; DATAGRAM]
    }

    /// Takes what has arrived, as much as one system call gets, but no more than `most` datagrams (at least
    /// one). Says how many bytes. If nothing has arrived, it fails with [`io::ErrorKind::WouldBlock`].
    pub fn try_recv(
        &self,
        sock: &UdpSocket,
        buf: &mut [u8],
        most: usize,
        into: &mut Vec<(SocketAddr, PacketMut)>,
    ) -> io::Result<usize> {
        #[cfg(target_os = "linux")]
        if let Some(state) = &self.state {
            return linux::try_recv(state, sock, buf, most, into);
        }
        let _ = most;
        let (n, from) = sock.try_recv_from(buf)?;
        into.push((from, PacketMut::from(&buf[..n])));
        Ok(n)
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::{
        io::{self, IoSliceMut},
        net::SocketAddr,
        os::fd::{AsFd, AsRawFd, BorrowedFd},
    };

    use quinn_udp::{BATCH_SIZE, RecvMeta, UdpSocketState};
    use tokio::{io::Interest, net::UdpSocket};
    use ts_packet::PacketMut;

    use super::DATAGRAM;

    /// The state for `sock`. Making it also turns on options that we don't want, which are set back.
    pub fn state(sock: &UdpSocket) -> io::Result<UdpSocketState> {
        let fd = sock.as_fd();
        let ipv4 = sock.local_addr()?.is_ipv4();
        // It forbids fragments. We leave that to the system, as Go does.
        let mtu = if ipv4 {
            vec![(libc::IPPROTO_IP, libc::IP_MTU_DISCOVER)]
        } else {
            vec![
                (libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER),
                (libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG),
            ]
        };
        let before = mtu
            .iter()
            .map(|&(level, name)| get(fd, level, name))
            .collect::<io::Result<Vec<_>>>()?;
        let state = UdpSocketState::new(sock.into())?;
        for (&(level, name), value) in mtu.iter().zip(before) {
            set(fd, level, name, value)?;
        }
        // Each datagram on its own.
        set(fd, libc::SOL_UDP, libc::UDP_GRO, 0)?;
        Ok(state)
    }

    pub fn try_recv(
        state: &UdpSocketState,
        sock: &UdpSocket,
        buf: &mut [u8],
        most: usize,
        into: &mut Vec<(SocketAddr, PacketMut)>,
    ) -> io::Result<usize> {
        let mut bufs = buf
            .chunks_mut(DATAGRAM)
            .take(most.clamp(1, BATCH_SIZE))
            .map(IoSliceMut::new)
            .collect::<Vec<_>>();
        let mut meta = [RecvMeta::default(); BATCH_SIZE];
        let n = sock.try_io(Interest::READABLE, || {
            state.recv(sock.into(), &mut bufs, &mut meta)
        })?;
        let mut bytes = 0;
        for (meta, buf) in meta[..n].iter().zip(&bufs) {
            for datagram in buf[..meta.len].chunks(meta.stride.max(1)) {
                into.push((meta.addr, PacketMut::from(datagram)));
            }
            bytes += meta.len;
        }
        Ok(bytes)
    }

    pub fn get(
        fd: BorrowedFd<'_>,
        level: libc::c_int,
        name: libc::c_int,
    ) -> io::Result<libc::c_int> {
        let mut value: libc::c_int = 0;
        let mut len = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: the descriptor is open while it is borrowed, and both pointers are to local variables of the
        // types that the call expects. It writes at most `len` bytes, which is the size of `value`.
        let result = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                level,
                name,
                (&raw mut value).cast(),
                &mut len,
            )
        };
        if result == 0 {
            Ok(value)
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub fn set(
        fd: BorrowedFd<'_>,
        level: libc::c_int,
        name: libc::c_int,
        value: libc::c_int,
    ) -> io::Result<()> {
        // SAFETY: the descriptor is open while it is borrowed, and the call reads `len` bytes from a local
        // variable of that size.
        let result = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                level,
                name,
                (&raw const value).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Batching leaves fragmentation to the system, as it was.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn batching_keeps_the_fragmentation_setting() {
        use std::os::fd::AsFd;

        for (ip, options) in [
            (
                IpAddr::from([127, 0, 0, 1]),
                vec![(libc::IPPROTO_IP, libc::IP_MTU_DISCOVER)],
            ),
            (
                std::net::Ipv6Addr::LOCALHOST.into(),
                vec![
                    (libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER),
                    (libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG),
                ],
            ),
        ] {
            let sock = bind(ip, 0).unwrap();
            let values = || {
                options
                    .iter()
                    .map(|&(level, name)| linux::get(sock.as_fd(), level, name).unwrap())
                    .collect::<Vec<_>>()
            };
            let before = values();
            let batch = Batch::new(&sock);
            assert!(batch.state.is_some(), "{ip}");
            assert_eq!(values(), before, "{ip}");
        }
    }

    /// Our sockets get buffers as large as the system gives a socket that asks for `BUFFER_SIZE`, and that is
    /// more than it gives by default. macOS usually allows 8 MB (`kern.ipc.maxsockbuf`), but not every Mac, such as
    /// a CI runner, and Linux caps them lower, at `rmem_max` and `wmem_max`.
    #[tokio::test]
    async fn sockets_get_large_buffers() {
        for ip in [
            IpAddr::from([127, 0, 0, 1]),
            IpAddr::from(std::net::Ipv6Addr::LOCALHOST),
        ] {
            let sock = bind(ip, 0).unwrap();
            let sock = socket2::SockRef::from(&sock);
            let probe =
                Socket::new(Domain::for_address((ip, 0).into()), Type::DGRAM, None).unwrap();
            let default = (
                probe.recv_buffer_size().unwrap(),
                probe.send_buffer_size().unwrap(),
            );
            // Whether the system allows it shows in the size it then has.
            probe.set_recv_buffer_size(BUFFER_SIZE).ok();
            probe.set_send_buffer_size(BUFFER_SIZE).ok();
            let largest = (
                probe.recv_buffer_size().unwrap(),
                probe.send_buffer_size().unwrap(),
            );
            assert!(
                largest.0 > default.0,
                "{ip}: the system allows no larger receive buffer"
            );
            assert!(sock.recv_buffer_size().unwrap() >= largest.0, "{ip}");
            assert!(sock.send_buffer_size().unwrap() >= largest.1, "{ip}");
        }
    }
}
