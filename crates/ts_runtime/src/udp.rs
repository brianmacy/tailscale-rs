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

/// Opens a socket on a port, or on any free one if it is 0. One for IPv6 is only for that, so that IPv4 can
/// have the same port.
pub fn bind(ip: IpAddr, port: u16) -> io::Result<UdpSocket> {
    let sock = new_socket(ip.is_ipv6())?;
    sock.bind(&SocketAddr::new(ip, port).into())?;
    UdpSocket::from_std(sock.into())
}

fn new_socket(ipv6: bool) -> io::Result<Socket> {
    let domain = if ipv6 { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    if ipv6 {
        sock.set_only_v6(true)?;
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

    sock.connect(&peer.into())?;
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
