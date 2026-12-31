//! What our UDP sockets need beyond tokio's API.
//!
//! If macOS blocks all incoming connections, a packet from an address to which a socket has not sent yet
//! blocks this one address for the socket, in both directions: sending there fails with `EPIPE`. The
//! socket still works for all others. A second socket on the same port gets through, if it sends first.

use std::{
    collections::HashSet,
    io,
    net::{IpAddr, SocketAddr},
    sync::{LazyLock, Mutex, MutexGuard},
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
    let sock = UdpSocket::from_std(sock.into())?;
    had().insert((ip.is_ipv4(), sock.local_addr()?.port()));
    Ok(sock)
}

/// The ports that this process has had, for IPv4 (`true`) and IPv6.
fn had() -> MutexGuard<'static, HashSet<(bool, u16)>> {
    static HAD: LazyLock<Mutex<HashSet<(bool, u16)>>> = LazyLock::new(Mutex::default);
    // Nobody panics while holding it.
    HAD.lock().unwrap_or_else(|e| e.into_inner())
}

/// The size asked for each socket's receive and send buffers, as Go's `socketBufferSize`. The system's
/// defaults are smaller (786 kB to receive, on macOS), and a burst that arrives while we are busy is lost.
const BUFFER_SIZE: usize = 7 << 20;

fn new_socket(ipv6: bool) -> io::Result<Socket> {
    let domain = if ipv6 { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    ts_netns::prepare(&sock)?;
    sock.set_nonblocking(true)?;
    if ipv6 {
        sock.set_only_v6(true)?;
    }
    #[cfg(target_os = "linux")]
    if !ipv6
        && !keep_dont_fragment()
        && let Err(error) = allow_fragments(&sock)
    {
        tracing::warn!(%error, "IPv4 datagrams keep \"don't fragment\": a path with a smaller MTU loses full ones");
    }
    // As Go does, a smaller buffer is only slower: say so and go on.
    for (direction, set) in [
        ("receive", set_buffer_size(&sock, Direction::Receive)),
        ("send", set_buffer_size(&sock, Direction::Send)),
    ] {
        if let Err(error) = set {
            tracing::warn!(direction, size = BUFFER_SIZE, %error, "the UDP buffer keeps the system's size, which is slower");
        }
    }
    // A small buffer loses bursts, handshakes among them, while the reader is away for a moment: say so, once.
    static TOLD: [std::sync::Once; 2] = [std::sync::Once::new(), std::sync::Once::new()];
    for (i, (direction, granted, setting)) in far_smaller_buffers(&sock).into_iter().enumerate() {
        TOLD[i].call_once(|| {
            tracing::warn!(
                direction,
                asked = BUFFER_SIZE,
                granted,
                setting,
                "the system grants a much smaller UDP buffer than asked for, which loses bursts; raise the setting"
            );
        });
    }
    Ok(sock)
}

/// For a measurement of what [`allow_fragments`] changes: sockets made while it is set keep the system's
/// "don't fragment", as before #69.
#[cfg(all(test, target_os = "linux"))]
pub(crate) static KEEP_DONT_FRAGMENT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(target_os = "linux")]
fn keep_dont_fragment() -> bool {
    #[cfg(test)]
    return KEEP_DONT_FRAGMENT.load(std::sync::atomic::Ordering::Relaxed);
    #[cfg(not(test))]
    false
}

/// Lets routers split our IPv4 datagrams, as macOS does by default: Linux sets "don't fragment" on them, and a path
/// with a smaller MTU whose routers' "too big" is lost then loses every full packet without a word (#69). A
/// datagram that fits is never split, so nothing changes where they fit; where fragments are dropped too, the padded
/// ping finds out, and the peer is reached another way.
///
/// IPv6 has no such option: routers never split, only the sender. Linux can't be made to split at 1280 for one
/// socket or one message: `IPV6_MTU` 1280 still sends a 1400-byte datagram whole, under every `IPV6_MTU_DISCOVER`
/// mode, and `IPV6_USE_MIN_MTU` isn't there (Linux 6.18). macOS has `IPV6_USE_MIN_MTU`, but it couldn't be shown to
/// work without sending onto a real network, so it isn't used. Over IPv6, such a path is left for DERP.
#[cfg(target_os = "linux")]
fn allow_fragments(sock: &Socket) -> io::Result<()> {
    use std::os::fd::AsFd;
    linux::set(
        sock.as_fd(),
        libc::IPPROTO_IP,
        libc::IP_MTU_DISCOVER,
        libc::IP_PMTUDISC_DONT,
    )
}

/// The buffers of `sock` that the system made less than half of [`BUFFER_SIZE`], with what it granted and the
/// system's setting that limits it. Reading a size that fails counts as granting none.
fn far_smaller_buffers(sock: &Socket) -> Vec<(&'static str, usize, &'static str)> {
    let (receive, send) = if cfg!(target_os = "linux") {
        ("net.core.rmem_max", "net.core.wmem_max")
    } else {
        ("kern.ipc.maxsockbuf", "kern.ipc.maxsockbuf")
    };
    [
        ("receive", sock.recv_buffer_size(), receive),
        ("send", sock.send_buffer_size(), send),
    ]
    .into_iter()
    .filter_map(|(direction, reported, setting)| {
        let reported = match reported {
            Ok(reported) => reported,
            Err(error) => {
                tracing::warn!(direction, %error, "the UDP buffer's size can't be read");
                0
            }
        };
        // Linux reports twice what it grants, the room for its bookkeeping.
        let granted = if cfg!(target_os = "linux") {
            reported / 2
        } else {
            reported
        };
        (granted < BUFFER_SIZE / 2).then_some((direction, granted, setting))
    })
    .collect()
}

#[derive(Clone, Copy)]
enum Direction {
    Receive,
    Send,
}

/// Asks for a buffer of [`BUFFER_SIZE`]. Linux gives no more than `net.core.rmem_max` and `wmem_max`, by
/// default 208 KiB, to a process without `CAP_NET_ADMIN`; with it, as for an exit node that runs as root,
/// it is forced past them, as Go does.
fn set_buffer_size(sock: &Socket, direction: Direction) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let name = match direction {
            Direction::Receive => libc::SO_RCVBUFFORCE,
            Direction::Send => libc::SO_SNDBUFFORCE,
        };
        let size = libc::c_int::try_from(BUFFER_SIZE).expect("it fits");
        if linux::set(std::os::fd::AsFd::as_fd(sock), libc::SOL_SOCKET, name, size).is_ok() {
            return Ok(());
        }
    }
    match direction {
        Direction::Receive => sock.set_recv_buffer_size(BUFFER_SIZE),
        Direction::Send => sock.set_send_buffer_size(BUFFER_SIZE),
    }
}

/// How long a port that this process had may stay taken after we have closed it. On a busy Mac, it was up to half a
/// second or so.
const PORT_CLOSES_WITHIN: Duration = Duration::from_secs(2);

/// The same for a port that this process hasn't had: one that ends may have.
const OTHER_PORT_CLOSES_WITHIN: Duration = Duration::from_millis(100);

/// Like [`bind`], for a port that we may just have closed.
///
/// It can stay taken for a moment. macOS sometimes frees it late, when no process has the socket any more (#76), and a
/// process that is being started has copies of our sockets until it runs its own program. Neither tells when it is done.
/// With another port, our peers would send to the old one until they give it up, after 6.5 s.
pub async fn bind_again(ip: IpAddr, port: u16) -> io::Result<UdpSocket> {
    let key = (ip.is_ipv4(), port);
    let closes_within = if had().contains(&key) {
        PORT_CLOSES_WITHIN
    } else {
        OTHER_PORT_CLOSES_WITHIN
    };
    let deadline = Instant::now() + closes_within;
    loop {
        match bind(ip, port) {
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
                if Instant::now() >= deadline {
                    // Somebody else has it, so the next time isn't worth a long wait.
                    had().remove(&key);
                    return Err(error);
                }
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

/// The socket's memory, as Linux's `SO_MEMINFO` gives it: what its receive queue holds, its limit, and on to the
/// datagrams dropped, last.
#[cfg(target_os = "linux")]
fn meminfo(sock: &UdpSocket) -> Option<[u32; libc::SK_MEMINFO_DROPS as usize + 1]> {
    use std::os::fd::AsRawFd;

    let mut info = [0u32; libc::SK_MEMINFO_DROPS as usize + 1];
    let mut len = size_of_val(&info) as libc::socklen_t;
    // SAFETY: the descriptor stays open while `sock` is borrowed, and both pointers are to local variables. The
    // call writes at most `len` bytes, the size of `info`.
    let result = unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MEMINFO,
            info.as_mut_ptr().cast(),
            &mut len,
        )
    };
    let enough = len as usize >= size_of_val(&info);
    (result == 0 && enough).then_some(info)
}

/// How many datagrams the system has dropped in the socket's receive buffer since it was made, as it was full:
/// the "drops" of `/proc/net/udp`. A count that wraps around at `u32::MAX`. `None` where the system doesn't
/// tell, as on macOS.
#[cfg(target_os = "linux")]
pub fn dropped_in_buffer(sock: &UdpSocket) -> Option<u32> {
    meminfo(sock).map(|info| info[libc::SK_MEMINFO_DROPS as usize])
}

/// Other systems don't tell.
#[cfg(not(target_os = "linux"))]
pub fn dropped_in_buffer(_: &UdpSocket) -> Option<u32> {
    None
}

/// What the system dropped in one socket's receive buffer, read now and then: see [`dropped_in_buffer`].
pub struct BufferDrops {
    last: Option<u32>,
    read: tokio::time::Instant,
}

impl BufferDrops {
    /// How often it is read at most, unless the reader waited.
    pub const EVERY: std::time::Duration = std::time::Duration::from_millis(100);

    /// From what the socket has dropped so far, which is counted as before.
    pub fn of(sock: &UdpSocket) -> Self {
        Self {
            last: dropped_in_buffer(sock),
            read: tokio::time::Instant::now(),
        }
    }

    /// What the socket dropped since the last read: read now if the reader `waited`, which is when the buffer
    /// may have filled, and otherwise if it was last read [`Self::EVERY`] ago.
    pub fn since(&mut self, sock: &UdpSocket, waited: bool) -> u64 {
        if !waited && self.read.elapsed() < Self::EVERY {
            return 0;
        }
        self.read = tokio::time::Instant::now();
        let Some(now) = dropped_in_buffer(sock) else {
            return 0;
        };
        let since = self.last.map_or(0, |last| now.wrapping_sub(last));
        self.last = Some(now);
        since.into()
    }
}

/// How often [`connect_from`] tries to connect while the system says that the address is in use.
#[cfg(target_os = "macos")]
const CONNECT_TRIES: u32 = 8;

/// The pause between two such tries. Ten microseconds were enough when it was seen.
#[cfg(target_os = "macos")]
const CONNECT_PAUSE: std::time::Duration = std::time::Duration::from_micros(250);

/// Opens a socket for one peer on the port of a shared one. From then on, it gets the peer's packets, and
/// the shared one all others. With `send_first`, it sends the peer an empty datagram first: only for a peer that we
/// send to, or that proved to be one. Without, a Mac that blocks all incoming connections lets nothing in.
#[cfg(target_os = "macos")]
pub fn connect_from(
    shared: &UdpSocket,
    peer: SocketAddr,
    send_first: bool,
) -> io::Result<UdpSocket> {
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

    // A Mac that blocks all incoming connections takes what comes to a socket only as answers to what it sent
    // there, and a socket that got anything from the peer before it sent there gets nothing at all. So it sends
    // first, and before it is connected: once it is, a flood from the peer reaches it before a send could (#67).
    // Empty, which our receivers and Go's drop as shorter than any message. Never to a stranger: strangers get no
    // answer from us.
    if send_first {
        called();
        sock.send_to(&[], &peer.into())?;
    }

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
pub fn connect_from(_: &UdpSocket, _: SocketAddr, _: bool) -> io::Result<UdpSocket> {
    Err(io::ErrorKind::Unsupported.into())
}

/// The size of one receive buffer: the largest datagram there is. Datagrams that the system joins (GRO) fit
/// too, as it joins no more than that.
const DATAGRAM: usize = u16::MAX as usize;

#[cfg(test)]
thread_local! {
    static CALLS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Counts a system call that sends or receives datagrams, for the tests that hold the path to its budget (#35).
/// Nothing outside tests.
pub(crate) fn called() {
    #[cfg(test)]
    CALLS.with(|n| n.set(n.get() + 1));
}

/// The system calls that sent or received datagrams on this thread so far. A wait for the socket is none.
#[cfg(test)]
pub fn calls() -> usize {
    CALLS.with(core::cell::Cell::get)
}

/// Sends and receives several datagrams per system call where the system offers it. On Linux, it receives
/// with `recvmmsg`, and same-sized datagrams are joined into one for the system to split (GSO) and joined
/// on arrival (GRO), where the system and the network card can. On macOS with the `apple-private-batching`
/// feature, it sends up to 32 datagrams per call with `sendmsg_x`, which is not public API. Elsewhere, and if
/// Linux refuses what that needs, one datagram per call.
pub struct Batch {
    #[cfg(target_os = "linux")]
    state: Option<quinn_udp::UdpSocketState>,
    /// Whether to join datagrams to send. It goes off for good if the network card refuses.
    #[cfg(target_os = "linux")]
    gso: core::sync::atomic::AtomicBool,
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
        let gso = state
            .as_ref()
            .is_some_and(|state| state.max_gso_segments() > 1);
        Self {
            state,
            gso: gso.into(),
        }
    }

    /// As [`Self::new`], but each datagram is sent and received on its own, as where the system can't join
    /// them.
    #[cfg(all(test, target_os = "linux"))]
    pub fn without_offloads(sock: &UdpSocket) -> Self {
        use std::os::fd::AsFd;

        let batch = Self::new(sock);
        linux::set(sock.as_fd(), libc::SOL_UDP, libc::UDP_GRO, 0).unwrap();
        Self {
            gso: false.into(),
            ..batch
        }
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
            #[cfg(target_os = "linux")]
            gso: false.into(),
        }
    }

    /// The most datagrams that one system call takes.
    #[cfg(all(test, target_os = "linux"))]
    pub const PER_CALL: usize = quinn_udp::BATCH_SIZE;

    /// Buffers for [`Self::try_recv`], for one socket.
    pub fn buffer(&self) -> Slabs {
        Slabs {
            slabs: ts_packet::Slabs::new(SLAB, SLABS),
            scratch: bytes::BytesMut::new(),
            #[cfg(test)]
            copied: 0,
        }
    }

    /// Takes what has arrived, as much as one system call gets, but no more than `most` datagrams (at least
    /// one), as packets that are slices of `slabs`. Says how many bytes. If nothing has arrived, it fails with
    /// [`io::ErrorKind::WouldBlock`].
    pub fn try_recv(
        &self,
        sock: &UdpSocket,
        slabs: &mut Slabs,
        most: usize,
        into: &mut Vec<(SocketAddr, PacketMut)>,
    ) -> io::Result<usize> {
        #[cfg(target_os = "linux")]
        if let Some(state) = &self.state {
            return linux::try_recv(state, sock, slabs, most, into);
        }
        let _ = most;
        let (buf, _, copy) = slabs.room_for(1);
        called();
        let (n, from) = sock.try_recv_from(&mut buf[..DATAGRAM])?;
        let packet = if copy {
            copied(&buf[..n])
        } else {
            buf.split_to(n).into()
        };
        into.push((from, packet));
        #[cfg(test)]
        {
            slabs.copied += usize::from(copy);
        }
        Ok(n)
    }

    /// Sends `packets` to `to`, without copying them: same-sized ones as one datagram for the system to split
    /// (GSO), gathered from where they are, and the others up to [`linux::MOST`] per call (`sendmmsg`). On an
    /// error, it says how many it sent before. `sent` tells how many have gone so far, after each call.
    #[cfg(target_os = "linux")]
    pub async fn send(
        &self,
        sock: &UdpSocket,
        packets: &[impl AsRef<[u8]>],
        to: SocketAddr,
        sent: &core::sync::atomic::AtomicUsize,
    ) -> Result<(), (usize, io::Error)> {
        self.send_from(sock, packets, Some(to), 0, sent).await
    }

    /// As [`Self::send`], from `packets[start]` on, and to the address that the socket is connected to if `to` is
    /// `None`. What it says and stores in `sent` counts from the first of `packets`.
    #[cfg(target_os = "linux")]
    async fn send_from(
        &self,
        sock: &UdpSocket,
        packets: &[impl AsRef<[u8]>],
        to: Option<SocketAddr>,
        mut start: usize,
        sent: &core::sync::atomic::AtomicUsize,
    ) -> Result<(), (usize, io::Error)> {
        use core::sync::atomic::Ordering::Relaxed;

        if self.state.is_none() {
            for (i, packet) in packets.iter().enumerate().skip(start) {
                called();
                match to {
                    Some(to) => sock.send_to(packet.as_ref(), to).await,
                    None => sock.send(packet.as_ref()).await,
                }
                .map_err(|e| (i, e))?;
                sent.store(i + 1, Relaxed);
            }
            return Ok(());
        }
        let to = to.map(socket2::SockAddr::from);
        let to = to.as_ref();
        // Up to where packets go apart, as a train of them was refused as too long.
        let mut apart = 0;
        while start < packets.len() {
            let rest = &packets[start..];
            let train = if self.gso.load(Relaxed) && start >= apart {
                linux::joinable(rest, linux::MOST)
            } else {
                1
            };
            let went = if train > 1 {
                linux::send(sock, to, &rest[..train], Some(rest[0].as_ref().len()))
                    .await
                    .map(|()| train)
            } else {
                // Until the next run of same-sized packets, or all of them without GSO.
                let alone = if start < apart {
                    apart - start
                } else if self.gso.load(Relaxed) {
                    (1..rest.len())
                        .find(|&i| linux::joinable(&rest[i..], linux::MOST) > 1)
                        .unwrap_or(rest.len())
                } else {
                    rest.len()
                };
                linux::send_each(sock, to, &rest[..alone]).await
            };
            match went {
                Ok(n) => {
                    start += n;
                    sent.store(start, Relaxed);
                }
                // Before Linux 5.3, a card that can't compute checksums refuses GSO.
                // Too long for the path as a train, which can't be sent in fragments as datagrams alone can: these
                // go apart, and only those that are too long then too are dropped (#35).
                Err(error) if train > 1 && error.raw_os_error() == Some(libc::EMSGSIZE) => {
                    apart = start + train;
                }
                Err(error) if train > 1 && error.raw_os_error() == Some(libc::EIO) => {
                    self.gso.store(false, Relaxed);
                    GSO_REFUSED.fetch_add(1, Relaxed);
                    tracing::warn!(%error, "the network card refuses joined datagrams, sending them apart");
                }
                Err(error) => return Err((start, error)),
            }
        }
        Ok(())
    }

    /// Sends `packets` to `to`, up to [`apple::MOST`] per system call. On an error, it says how many it sent
    /// before. `sent` tells how many have gone so far, after each call.
    #[cfg(all(target_os = "macos", feature = "apple-private-batching"))]
    pub async fn send(
        &self,
        sock: &UdpSocket,
        packets: &[impl AsRef<[u8]>],
        to: SocketAddr,
        sent: &core::sync::atomic::AtomicUsize,
    ) -> Result<(), (usize, io::Error)> {
        apple::send(sock, packets, Some(to), 0, sent).await
    }

    /// Sends `packets` from a socket that is connected to their address, in batches as [`Self::send`] does: on
    /// Linux with GSO or `sendmmsg`; with the `apple-private-batching` feature on macOS, up to [`apple::MOST`] per
    /// call, which the system then sends as one list; elsewhere one per call.
    ///
    /// An error that a connected socket reports about an earlier datagram, that nobody listened, ends nothing. Nor
    /// does one about this datagram or this moment, which no other socket would mend: a datagram too long for the
    /// path is dropped, and the rest go; with the interface's queue full, the rest of the batch is dropped, as the
    /// system drops what comes to a full queue (see [`GivenUp`]). It says how many were dropped. On another error,
    /// it says how many it sent before. `sent` tells how many have gone so far, or were given up.
    pub async fn send_connected(
        &self,
        sock: &UdpSocket,
        packets: &[impl AsRef<[u8]>],
        sent: &core::sync::atomic::AtomicUsize,
    ) -> Result<usize, (usize, io::Error)> {
        let mut start = 0;
        let mut dropped = 0;
        while start < packets.len() {
            #[cfg(all(target_os = "macos", feature = "apple-private-batching"))]
            let result = apple::send(sock, packets, None, start, sent).await;
            #[cfg(target_os = "linux")]
            let result = self.send_from(sock, packets, None, start, sent).await;
            #[cfg(not(any(
                target_os = "linux",
                all(target_os = "macos", feature = "apple-private-batching")
            )))]
            let result = send_each(sock, packets, start, sent).await;
            match result {
                Ok(()) => return Ok(dropped),
                Err((at, error)) if GivenUp::of(&error) == Some(GivenUp::This) => {
                    dropped += 1;
                    start = at + 1;
                    sent.store(start, core::sync::atomic::Ordering::Relaxed);
                }
                Err((at, error)) if GivenUp::of(&error) == Some(GivenUp::Rest) => {
                    dropped += packets.len() - at;
                    sent.store(packets.len(), core::sync::atomic::Ordering::Relaxed);
                    return Ok(dropped);
                }
                // About a datagram that went before: the one that it stopped at is sent again, once.
                Err((at, error)) if error.kind() == io::ErrorKind::ConnectionRefused => {
                    called();
                    match sock.send(packets[at].as_ref()).await {
                        Ok(_) => {}
                        Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {}
                        Err(error) => return Err((at, error)),
                    }
                    start = at + 1;
                    sent.store(start, core::sync::atomic::Ordering::Relaxed);
                }
                Err(failed) => return Err(failed),
            }
        }
        Ok(dropped)
    }
}

/// A send error that is about one datagram or about this moment, not about the socket: another socket would do no
/// better, so the socket is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GivenUp {
    /// `EMSGSIZE`: this datagram is longer than the path takes (on macOS, 9216 bytes on the loopback, as
    /// `net.inet.udp.maxdgram` says). It is dropped; the next ones may go.
    This,
    /// `ENOBUFS`: the interface's queue is full. The system has dropped this datagram, and drops the next ones until
    /// the queue drains, as it does with UDP from any socket, which never waits for room there. What is left of the
    /// batch is dropped and counted; the next batch tries again.
    Rest,
}

impl GivenUp {
    /// What `error` gives up, if it is one of these.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn of(error: &io::Error) -> Option<Self> {
        match error.raw_os_error()? {
            libc::EMSGSIZE => Some(Self::This),
            libc::ENOBUFS => Some(Self::Rest),
            _ => None,
        }
    }

    /// What `error` gives up: on this system, nothing is known to.
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    pub fn of(_: &io::Error) -> Option<Self> {
        None
    }
}

/// One datagram per call from a connected socket, from `start` on. On an error, it says which datagram failed.
#[cfg(not(any(
    target_os = "linux",
    all(target_os = "macos", feature = "apple-private-batching")
)))]
async fn send_each(
    sock: &UdpSocket,
    packets: &[impl AsRef<[u8]>],
    start: usize,
    sent: &core::sync::atomic::AtomicUsize,
) -> Result<(), (usize, io::Error)> {
    for (i, packet) in packets.iter().enumerate().skip(start) {
        called();
        sock.send(packet.as_ref()).await.map_err(|e| (i, e))?;
        sent.store(i + 1, core::sync::atomic::Ordering::Relaxed);
    }
    Ok(())
}

/// How large a slab is: room for one call of `recvmmsg` with GRO, 32 times 64 KiB.
const SLAB: usize = 32 * DATAGRAM;

/// How many slabs a socket keeps for when their packets are gone. More are made, and counted, while packets
/// from all of them are still about, and let go of once they are gone.
const SLABS: usize = 4;

/// Below this many bytes, a datagram received alone in its 64 KiB is moved next to the one before it, so that a
/// slab is not kept for a few small packets. GRO's trains are larger, and stay where they are.
#[cfg(target_os = "linux")]
const SPARSE: usize = DATAGRAM / 4;

/// Slabs made because none was free, in all sockets. Not reset.
pub static SLABS_MADE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Datagrams copied out of where they were received, as every slab of their socket had a packet in it. Not
/// reset.
pub static RECEIVED_COPIED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Where one socket receives: slabs that received packets are slices of, so that none is copied.
///
/// A packet that is held keeps its slab. While every slab has one, datagrams are received into a buffer
/// that is kept for that, and each is copied into one of its own ([`RECEIVED_COPIED`]): so a socket's slabs
/// take at most [`SLABS`] × [`SLAB`] bytes, however few bytes the packets that hold them have.
pub struct Slabs {
    slabs: ts_packet::Slabs,
    /// Where datagrams are received while no slab has room, to be copied out. Empty until then.
    scratch: bytes::BytesMut,
    /// As [`RECEIVED_COPIED`], but of this socket only: tests that run at the same time share that one.
    #[cfg(test)]
    copied: usize,
}

impl Slabs {
    /// How many slabs it made.
    #[cfg(test)]
    pub fn made(&self) -> usize {
        self.slabs.made()
    }

    /// Room for as many datagrams as are left in the current slab, at least one and at most `most`, and how
    /// many; or room in the buffer for copies, if no slab has room (`true`).
    fn room_for(&mut self, most: usize) -> (&mut bytes::BytesMut, usize, bool) {
        let before = self.slabs.made();
        let room = self.slabs.room_for(DATAGRAM, most).is_some();
        SLABS_MADE.fetch_add(
            (self.slabs.made() - before) as u64,
            core::sync::atomic::Ordering::Relaxed,
        );
        if room {
            // The same again, now that the slab is there: the borrow checker can't see that the other way
            // doesn't keep it.
            let (slab, n) = self.slabs.room_for(DATAGRAM, most).expect("there was room");
            return (slab, n, false);
        }
        let most = most.max(1);
        if self.scratch.len() < most * DATAGRAM {
            self.scratch = bytes::BytesMut::zeroed(most * DATAGRAM);
        }
        (&mut self.scratch, most, true)
    }
}

/// A received datagram copied into a buffer of its own, counted in [`RECEIVED_COPIED`].
fn copied(datagram: &[u8]) -> PacketMut {
    RECEIVED_COPIED.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    bytes::BytesMut::from(datagram).into()
}

/// How many times a network card refused datagrams joined for it to split (GSO), after which each socket sends
/// them apart. Not reset.
#[cfg(target_os = "linux")]
pub static GSO_REFUSED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Sending with `sendmsg_x`, which macOS has had since 10.11 but doesn't document: what XNU's
/// `sys/socket.h` declares for it, outside the SDK. `quinn-udp` has it too, but
/// takes a call that sent only some of the datagrams as a success. Receiving stays one datagram per call:
/// `recvmsg_x` made TCP through the tunnel slower (docs/adr/0003-macos-batched-sends.md), and on a socket of a
/// peer's own it was no faster (docs/adr/0006-macos-connected-sockets.md).
#[cfg(all(target_os = "macos", feature = "apple-private-batching"))]
mod apple {
    use std::{
        io::{self, IoSlice},
        net::SocketAddr,
        os::fd::AsRawFd,
    };

    use tokio::{io::Interest, net::UdpSocket};

    /// The most datagrams per call. macOS takes up to `kern.ipc.maxsendmsgx`, 256 by default.
    pub const MOST: usize = 32;

    /// One datagram for `sendmsg_x`: `struct msghdr_x`.
    #[repr(C)]
    struct MsghdrX {
        msg_name: *mut libc::c_void,
        msg_namelen: libc::socklen_t,
        msg_iov: *mut libc::iovec,
        msg_iovlen: libc::c_int,
        msg_control: *mut libc::c_void,
        msg_controllen: libc::socklen_t,
        msg_flags: libc::c_int,
        msg_datalen: libc::size_t,
    }

    unsafe extern "C" {
        /// Sends up to `cnt` datagrams, and returns how many it sent, or -1 if none.
        fn sendmsg_x(
            s: libc::c_int,
            msgp: *const MsghdrX,
            cnt: libc::c_uint,
            flags: libc::c_int,
        ) -> libc::ssize_t;
    }

    /// Sends `packets` from `start` on to `to`, or to where a connected socket is connected if `None`, as many at
    /// once as the system takes, once the socket can. On an error, it says how many it sent before, counted from
    /// the first. `sent` tells how many have gone so far, after each call.
    pub async fn send(
        sock: &UdpSocket,
        packets: &[impl AsRef<[u8]>],
        to: Option<SocketAddr>,
        mut start: usize,
        sent: &core::sync::atomic::AtomicUsize,
    ) -> Result<(), (usize, io::Error)> {
        while start < packets.len() {
            let end = packets.len().min(start + MOST);
            let went = sock.try_io(Interest::WRITABLE, || {
                try_send(sock, &packets[start..end], to)
            });
            match went {
                Ok(n) => {
                    start += n;
                    sent.store(start, core::sync::atomic::Ordering::Relaxed);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    sock.writable().await.map_err(|e| (start, e))?;
                }
                Err(error) => return Err((start, error)),
            }
        }
        Ok(())
    }

    /// One call: says how many went.
    pub fn try_send(
        sock: &UdpSocket,
        packets: &[impl AsRef<[u8]>],
        to: Option<SocketAddr>,
    ) -> io::Result<usize> {
        let addr = to.map(socket2::SockAddr::from);
        // A connected socket takes no address: XNU then sends the whole list at once.
        let (name, namelen) = addr.as_ref().map_or((core::ptr::null_mut(), 0), |addr| {
            (addr.as_ptr().cast_mut().cast(), addr.len())
        });
        // On the stack, at most `MOST`: nothing is allocated for a call (#35).
        let n = packets.len().min(MOST);
        let mut iovs = [IoSlice::new(&[]); MOST];
        for (iov, packet) in iovs.iter_mut().zip(packets) {
            *iov = IoSlice::new(packet.as_ref());
        }
        let hdrs: [MsghdrX; MOST] = core::array::from_fn(|i| MsghdrX {
            msg_name: name,
            msg_namelen: namelen,
            // An `IoSlice` is an `iovec` on Unix.
            msg_iov: (&raw mut iovs[i]).cast(),
            msg_iovlen: 1,
            msg_control: core::ptr::null_mut(),
            msg_controllen: 0,
            msg_flags: 0,
            msg_datalen: iovs[i].len(),
        });
        super::called();
        // SAFETY: each of the first `n` headers points to the address and to one `iovec`, which live until the
        // call returns, and the call reads `n` of them, which is the count given. It writes nothing.
        let sent = unsafe { sendmsg_x(sock.as_raw_fd(), hdrs.as_ptr(), n as libc::c_uint, 0) };
        match sent {
            ..0 => Err(io::Error::last_os_error()),
            // Not documented; as if the socket were busy, so that it waits.
            0 => Err(io::ErrorKind::WouldBlock.into()),
            sent => Ok(sent as usize),
        }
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

    use super::{DATAGRAM, SPARSE, Slabs};

    /// The state for `sock`. Making it also turns on options that we don't want, which are set back.
    pub fn state(sock: &UdpSocket) -> io::Result<UdpSocketState> {
        let fd = sock.as_fd();
        let ipv4 = sock.local_addr()?.is_ipv4();
        // It forbids fragments. We set back what the socket had: over IPv4 they are allowed (`allow_fragments`), over
        // IPv6 it is the system's.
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
        Ok(state)
    }

    /// The most that the system takes in one datagram to split, IPv6's header and UDP's left out.
    const JOINED: usize = u16::MAX as usize - 48;

    /// How many of `packets`, from the first on, can be sent as one: up to `most` of the first one's size,
    /// and the last may be smaller.
    pub fn joinable(packets: &[impl AsRef<[u8]>], most: usize) -> usize {
        let size = packets[0].as_ref().len();
        let mut bytes = size;
        let mut n = 1;
        for packet in &packets[1..packets.len().min(most)] {
            let len = packet.as_ref().len();
            if len > size || bytes + len > JOINED {
                break;
            }
            bytes += len;
            n += 1;
            if len < size {
                break;
            }
        }
        n
    }

    /// The most datagrams per call, either joined for GSO (the kernel's `UDP_MAX_SEGMENTS`) or apart with
    /// `sendmmsg`.
    pub const MOST: usize = 64;

    /// Waits until `sock` takes what `f` sends.
    async fn when_writable<T>(
        sock: &UdpSocket,
        mut f: impl FnMut() -> io::Result<T>,
    ) -> io::Result<T> {
        loop {
            match sock.try_io(Interest::WRITABLE, &mut f) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => sock.writable().await?,
                result => return result,
            }
        }
    }

    /// Sends `packets` as one datagram, gathered from where they are, for the system to split into datagrams
    /// of `segment` bytes (GSO), or as one datagram if `segment` is `None`. At most [`MOST`].
    pub async fn send(
        sock: &UdpSocket,
        to: Option<&socket2::SockAddr>,
        packets: &[impl AsRef<[u8]>],
        segment: Option<usize>,
    ) -> io::Result<()> {
        assert!(packets.len() <= MOST);
        when_writable(sock, || {
            // Made for each try: raw pointers can't wait across an `await`.
            let mut iovs = iovecs(packets);
            // Room for one `cmsghdr` and a `u16`, aligned as one.
            let mut control = [0u64; 4];
            // SAFETY: an all-zero `msghdr` is valid: no name, no data, no control.
            let mut msg: libc::msghdr = unsafe { core::mem::zeroed() };
            // No address on a connected socket.
            (msg.msg_name, msg.msg_namelen) = name(to);
            msg.msg_iov = iovs.as_mut_ptr();
            msg.msg_iovlen = packets.len() as _;
            if let Some(segment) = segment {
                let segment = segment as u16;
                msg.msg_control = control.as_mut_ptr().cast();
                // SAFETY: CMSG_SPACE only computes a size.
                msg.msg_controllen = unsafe { libc::CMSG_SPACE(size_of::<u16>() as u32) } as _;
                // SAFETY: `control` is larger than that space, and aligned for a `cmsghdr`, so the first
                // header and its data fit in it.
                unsafe {
                    let cmsg = libc::CMSG_FIRSTHDR(&msg);
                    (*cmsg).cmsg_level = libc::SOL_UDP;
                    (*cmsg).cmsg_type = libc::UDP_SEGMENT;
                    (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<u16>() as u32) as _;
                    libc::CMSG_DATA(cmsg).cast::<u16>().write_unaligned(segment);
                }
            }
            super::called();
            // SAFETY: the header points to the address, to `packets.len()` iovecs over packets that live until
            // the call returns, and to `control`, all of the lengths given. The call only reads them.
            match unsafe { libc::sendmsg(sock.as_raw_fd(), &msg, 0) } {
                ..0 => Err(io::Error::last_os_error()),
                _ => Ok(()),
            }
        })
        .await
    }

    /// Sends some of `packets` apart, as many as one call takes, up to [`MOST`]: says how many went.
    pub async fn send_each(
        sock: &UdpSocket,
        to: Option<&socket2::SockAddr>,
        packets: &[impl AsRef<[u8]>],
    ) -> io::Result<usize> {
        let n = packets.len().min(MOST);
        when_writable(sock, || {
            let mut iovs = iovecs(packets);
            // SAFETY: all-zero `mmsghdr`s are valid: no name, no data, no control.
            let mut msgs: [libc::mmsghdr; MOST] = unsafe { core::mem::zeroed() };
            for (msg, iov) in msgs.iter_mut().zip(&mut iovs[..n]) {
                (msg.msg_hdr.msg_name, msg.msg_hdr.msg_namelen) = name(to);
                msg.msg_hdr.msg_iov = iov;
                msg.msg_hdr.msg_iovlen = 1 as _;
            }
            super::called();
            // SAFETY: each of the `n` headers points to the address and to one iovec over a packet, which
            // live until the call returns. The call writes only each header's `msg_len`.
            match unsafe { libc::sendmmsg(sock.as_raw_fd(), msgs.as_mut_ptr(), n as _, 0) } {
                ..0 => Err(io::Error::last_os_error()),
                // As if the socket were busy, so that it waits.
                0 => Err(io::ErrorKind::WouldBlock.into()),
                sent => Ok(sent as usize),
            }
        })
        .await
    }

    /// The address for a header, or none, for a connected socket.
    fn name(to: Option<&socket2::SockAddr>) -> (*mut libc::c_void, libc::socklen_t) {
        to.map_or((core::ptr::null_mut(), 0), |to| {
            (to.as_ptr().cast_mut().cast(), to.len())
        })
    }

    /// `iovec`s over the first [`MOST`] of `packets`, which the system only reads.
    fn iovecs(packets: &[impl AsRef<[u8]>]) -> [libc::iovec; MOST] {
        let mut iovs = [libc::iovec {
            iov_base: core::ptr::null_mut(),
            iov_len: 0,
        }; MOST];
        for (iov, packet) in iovs.iter_mut().zip(packets) {
            let packet = packet.as_ref();
            *iov = libc::iovec {
                iov_base: packet.as_ptr().cast_mut().cast(),
                iov_len: packet.len(),
            };
        }
        iovs
    }

    /// Receives up to `most` datagrams into the current slab of `slabs`, each into 64 KiB as GRO may join
    /// several, and hands each datagram on as a slice of the slab: none is copied, but one that came alone in
    /// little of its 64 KiB is moved next to the one before ([`SPARSE`]).
    pub fn try_recv(
        state: &UdpSocketState,
        sock: &UdpSocket,
        slabs: &mut Slabs,
        most: usize,
        into: &mut Vec<(SocketAddr, PacketMut)>,
    ) -> io::Result<usize> {
        // As many as are left in the slab, so that a few at a time don't use up a slab each.
        let (slab, most, copy) = slabs.room_for(most.clamp(1, BATCH_SIZE));
        let mut meta = [RecvMeta::default(); BATCH_SIZE];
        let n = {
            let mut chunks = slab[..most * DATAGRAM].chunks_mut(DATAGRAM);
            let mut bufs: [IoSliceMut<'_>; BATCH_SIZE] =
                core::array::from_fn(|_| IoSliceMut::new(chunks.next().unwrap_or_default()));
            sock.try_io(Interest::READABLE, || {
                super::called();
                state.recv(sock.into(), &mut bufs[..most], &mut meta)
            })?
        };
        if copy {
            #[cfg(test)]
            let before = into.len();
            let mut bytes = 0;
            for (i, meta) in meta[..n].iter().enumerate() {
                let datagram = &slab[i * DATAGRAM..i * DATAGRAM + meta.len];
                // An empty datagram is a packet too, as on other systems: else it doesn't count toward the batch's
                // limits, and a flood of them is read for as long as it lasts.
                if datagram.is_empty() {
                    into.push((meta.addr, super::copied(datagram)));
                }
                for packet in datagram.chunks(meta.stride.max(1)) {
                    into.push((meta.addr, super::copied(packet)));
                }
                bytes += meta.len;
            }
            #[cfg(test)]
            {
                slabs.copied += into.len() - before;
            }
            return Ok(bytes);
        }
        // Where each message's datagrams start in the slab, once those that came alone in little of their
        // 64 KiB are moved up.
        let mut starts = [0; BATCH_SIZE];
        let mut end = 0;
        for (i, meta) in meta[..n].iter().enumerate() {
            let at = i * DATAGRAM;
            starts[i] = if meta.len < SPARSE && at > end {
                slab.copy_within(at..at + meta.len, end);
                end
            } else {
                at
            };
            end = starts[i] + meta.len;
        }
        // Cut off in order: the packets, and what lies between them, which no packet holds.
        let (mut cut, mut bytes) = (0, 0);
        for (meta, &start) in meta[..n].iter().zip(&starts) {
            drop(slab.split_to(start - cut));
            let mut left = meta.len;
            // As above: an empty datagram is a packet.
            if left == 0 {
                into.push((meta.addr, slab.split_to(0).into()));
            }
            while left > 0 {
                let len = left.min(meta.stride.max(1));
                into.push((meta.addr, slab.split_to(len).into()));
                left -= len;
            }
            cut = start + meta.len;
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
    use crate::test_util::arrives;

    /// A port that we had is waited for while the system still has it, but not for ever, and only once if it went to
    /// somebody else. Another one isn't waited for as long.
    #[tokio::test]
    async fn a_port_of_ours_is_waited_for() {
        let ip = IpAddr::from([127, 0, 0, 1]);
        let ours = bind(ip, 0).unwrap();
        let port = ours.local_addr().unwrap().port();
        // As the copy that a process has which is being started: it closes after ours.
        let copy = socket2::SockRef::from(&ours).try_clone().unwrap();
        drop(ours);
        tokio::spawn(async move {
            sleep(Duration::from_millis(500)).await;
            drop(copy);
        });
        let ours = bind_again(ip, port).await.expect("the port is ours again");
        drop(ours);

        let _theirs = std::net::UdpSocket::bind((ip, port)).unwrap();
        let start = Instant::now();
        assert!(bind_again(ip, port).await.is_err());
        assert!(start.elapsed() >= PORT_CLOSES_WITHIN);
        let start = Instant::now();
        assert!(bind_again(ip, port).await.is_err());
        assert!(start.elapsed() < PORT_CLOSES_WITHIN);
    }

    /// A connected socket sends a batch whole, in order; that nobody listened at its address, which the system
    /// reports about an earlier datagram, ends nothing.
    #[tokio::test]
    async fn a_connected_socket_sends_its_batch() {
        let localhost = IpAddr::from([127, 0, 0, 1]);
        let (sender, receiver) = (bind(localhost, 0).unwrap(), bind(localhost, 0).unwrap());
        sender
            .connect(receiver.local_addr().unwrap())
            .await
            .unwrap();
        let packets: Vec<_> = (0..100u8).map(|i| vec![i; 1000]).collect();
        let told = Default::default();
        let batch = Batch::new(&sender);
        let dropped = batch
            .send_connected(&sender, &packets, &told)
            .await
            .unwrap();
        assert_eq!((told.into_inner(), dropped), (packets.len(), 0));
        let mut buf = [0; 2000];
        for packet in &packets {
            let n = arrives(&receiver, receiver.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], &packet[..]);
        }

        let nobody = bind(localhost, 0).unwrap();
        sender.connect(nobody.local_addr().unwrap()).await.unwrap();
        drop(nobody);
        for _ in 0..3 {
            let told = Default::default();
            let dropped = batch
                .send_connected(&sender, &packets[..10], &told)
                .await
                .unwrap();
            assert_eq!((told.into_inner(), dropped), (10, 0));
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    /// That nobody listened, which the system reports about an earlier datagram, loses nothing of the batch in which
    /// it is told: with GSO the system refuses the whole train, which the first of it is sent again alone and the rest
    /// as a train after it. Someone listens at the address again before the batch, and gets all of it, in order.
    #[tokio::test]
    async fn a_refused_train_is_sent_whole() {
        let localhost = IpAddr::from([127, 0, 0, 1]);
        for (name, make) in ways() {
            let sender = bind(localhost, 0).unwrap();
            let first = bind(localhost, 0).unwrap();
            let to = first.local_addr().unwrap();
            sender.connect(to).await.unwrap();
            let out = make(&sender);
            drop(first);
            // Nobody listens: the system hears so and tells it at the next send.
            sender.send(&[0; 100]).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let receiver = bind(to.ip(), to.port()).unwrap();
            let packets = (0..32u16)
                .map(|i| i.to_be_bytes().repeat(600))
                .collect::<Vec<_>>();
            let told = Default::default();
            let dropped = out.send_connected(&sender, &packets, &told).await;
            assert_eq!(
                dropped.map_err(|(at, e)| (at, e.to_string())),
                Ok(0),
                "{name}"
            );
            assert_eq!(told.into_inner(), packets.len(), "{name}");
            let mut buf = [0; 2000];
            for (i, packet) in packets.iter().enumerate() {
                let n = arrives(&receiver, receiver.recv(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(&buf[..n], &packet[..], "{name}: datagram {i}");
            }
        }
    }

    /// The ways to send that this system has, as [`budgets`] has them.
    fn ways() -> Vec<Way> {
        budgets()
            .into_iter()
            .map(|(name, make, ..)| (name, make))
            .collect()
    }

    /// A train too long for the path, on a loopback of 1280 bytes in a network namespace of the test's own, loses
    /// no more than the same datagrams sent one at a time, as a socket of a peer's own sent them before it sent in
    /// batches, and the batch goes on. Here the system sends a datagram that is too long in fragments, but refuses
    /// a train of them for GSO. Linux only; the test runs itself again under `unshare -rn`, which needs no
    /// privileges.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_train_too_long_for_the_path_loses_no_more_than_alone() {
        const NAME: &str = "udp::tests::a_train_too_long_for_the_path_loses_no_more_than_alone";
        if std::env::var_os("TS_UDP_OWN_NETNS").is_none() {
            let run = std::process::Command::new("unshare")
                .arg("-rn")
                .arg(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
                .env("TS_UDP_OWN_NETNS", "1")
                .output()
                .expect("unshare runs");
            let out = String::from_utf8_lossy(&run.stdout).into_owned()
                + &String::from_utf8_lossy(&run.stderr);
            assert!(
                run.status.success() && out.contains("1 passed"),
                "in a namespace of its own:\n{out}"
            );
            return;
        }
        loopback_with_mtu(1280);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let localhost = IpAddr::from([127, 0, 0, 1]);
            // 8 that fit, 8 that are too long for 1280 bytes with the headers, and 8 that fit.
            let packets = (0..24u16)
                .map(|i| {
                    i.to_be_bytes()
                        .repeat(if (8..16).contains(&i) { 700 } else { 600 })
                })
                .collect::<Vec<_>>();
            let mut results = vec![];
            for (name, make) in ways() {
                let (sender, receiver) = (bind(localhost, 0).unwrap(), bind(localhost, 0).unwrap());
                sender
                    .connect(receiver.local_addr().unwrap())
                    .await
                    .unwrap();
                let out = make(&sender);
                let told = Default::default();
                let dropped = out.send_connected(&sender, &packets, &told).await;
                let dropped = dropped.map_err(|(at, e)| (at, e.to_string()));
                assert_eq!(told.into_inner(), packets.len(), "{name}");
                // What arrives, whole, by number.
                let mut arrived = vec![];
                let mut buf = [0; 2000];
                let wait = std::time::Duration::from_millis(200);
                while let Ok(got) = tokio::time::timeout(wait, receiver.recv(&mut buf)).await {
                    let n = got.unwrap();
                    let i = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
                    assert_eq!(&buf[..n], &packets[i][..], "{name}: datagram {i}");
                    arrived.push(i);
                }
                eprintln!("{name}: {dropped:?}, arrived {arrived:?}");
                results.push((name, dropped, arrived));
            }
            let (_, alone_dropped, alone) = results
                .last()
                .cloned()
                .expect("one at a time is the last way");
            assert!(
                (0..8).chain(16..24).all(|i| alone.contains(&i)),
                "one at a time: those that fit arrive: {alone:?}"
            );
            for (name, dropped, arrived) in results {
                assert_eq!(
                    (&dropped, &arrived),
                    (&alone_dropped, &alone),
                    "{name}, as one at a time"
                );
            }
        });
    }

    /// Brings this namespace's loopback up with `mtu`, as `ip link set lo mtu ... up` does.
    #[cfg(target_os = "linux")]
    fn loopback_with_mtu(mtu: i32) {
        // SAFETY: a socket for the ioctls, closed when `fd` drops.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        assert!(fd >= 0, "{}", io::Error::last_os_error());
        // SAFETY: `fd` is a socket that nothing else owns.
        let fd = unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd) };
        // SAFETY: an all-zero `ifreq` is valid: no name, no value.
        let mut req: libc::ifreq = unsafe { core::mem::zeroed() };
        for (to, from) in req.ifr_name.iter_mut().zip(b"lo") {
            *to = *from as libc::c_char;
        }
        req.ifr_ifru.ifru_mtu = mtu;
        // SAFETY: `req` names an interface and holds an MTU, as SIOCSIFMTU reads.
        let set =
            unsafe { libc::ioctl(std::os::fd::AsRawFd::as_raw_fd(&fd), libc::SIOCSIFMTU, &req) };
        assert_eq!(set, 0, "the MTU: {}", io::Error::last_os_error());
        req.ifr_ifru.ifru_flags =
            (libc::IFF_UP | libc::IFF_LOOPBACK | libc::IFF_RUNNING) as libc::c_short;
        // SAFETY: `req` names an interface and holds its flags, as SIOCSIFFLAGS reads.
        let set = unsafe {
            libc::ioctl(
                std::os::fd::AsRawFd::as_raw_fd(&fd),
                libc::SIOCSIFFLAGS,
                &req,
            )
        };
        assert_eq!(set, 0, "up: {}", io::Error::last_os_error());
    }

    /// A datagram too long for the path is dropped, and the socket goes on with the rest: no other socket could
    /// send it either. Before, any error closed a busy address's socket of its own (#41).
    #[tokio::test]
    async fn a_connected_socket_drops_only_a_datagram_too_long() {
        let localhost = IpAddr::from([127, 0, 0, 1]);
        let (sender, receiver) = (bind(localhost, 0).unwrap(), bind(localhost, 0).unwrap());
        sender
            .connect(receiver.local_addr().unwrap())
            .await
            .unwrap();
        // Longer than any UDP datagram can be.
        let packets = [vec![1; 100], vec![2; 70_000], vec![3; 100]];
        let told = Default::default();
        let batch = Batch::new(&sender);
        let dropped = batch.send_connected(&sender, &packets, &told).await;
        assert_eq!(dropped.map_err(|(at, e)| (at, e.to_string())), Ok(1));
        assert_eq!(told.into_inner(), packets.len());
        let mut buf = [0; 2000];
        for packet in [&packets[0], &packets[2]] {
            let n = arrives(&receiver, receiver.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], &packet[..]);
        }
    }

    /// Which errors keep the socket, and what they give up. A full interface queue can't be made on the loopback,
    /// so only the reading of the error is tested for it.
    #[test]
    fn some_send_errors_give_up_datagrams_not_the_socket() {
        let of = |code| GivenUp::of(&io::Error::from_raw_os_error(code));
        assert_eq!(of(libc::EMSGSIZE), Some(GivenUp::This));
        assert_eq!(of(libc::ENOBUFS), Some(GivenUp::Rest));
        assert_eq!(of(libc::EPIPE), None);
        assert_eq!(of(libc::ENETUNREACH), None);
        assert_eq!(GivenUp::of(&io::ErrorKind::ConnectionRefused.into()), None);
    }

    /// A socket with a buffer far smaller than ours, so that it fills soon.
    fn small_socket() -> UdpSocket {
        let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        sock.set_nonblocking(true).unwrap();
        sock.set_recv_buffer_size(4096).unwrap();
        sock.bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into())
            .unwrap();
        UdpSocket::from_std(sock.into()).unwrap()
    }

    /// Reads all that waits in a socket, and says how many datagrams.
    fn read_all(sock: &UdpSocket) -> usize {
        let mut buf = [0; 2048];
        core::iter::from_fn(|| sock.try_recv(&mut buf).ok()).count()
    }

    /// Sent more than its buffer holds while it isn't read, a socket counts what the system dropped: with what
    /// was read, all that was sent. Counted once, and from where it was when the count began.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn what_a_full_buffer_drops_is_counted() {
        const SENT: usize = 200;
        let sock = small_socket();
        send_each(&sock, &[&[1; 1000]]).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut drops = BufferDrops::of(&sock);
        assert_eq!(read_all(&sock), 1);

        send_each(&sock, &[&[1u8; 1000][..]; SENT]).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let read = read_all(&sock);
        let dropped = drops.since(&sock, true);
        assert!(dropped > 0, "{read} read");
        assert_eq!(read as u64 + dropped, SENT as u64);
        assert_eq!(drops.since(&sock, true), 0, "counted again");
    }

    /// A socket that is read as fast as it is sent to drops nothing, and until [`BufferDrops::EVERY`] has
    /// passed, it isn't asked unless the reader waited.
    #[tokio::test]
    async fn a_socket_that_is_read_drops_nothing() {
        let sock = small_socket();
        let mut drops = BufferDrops::of(&sock);
        for _ in 0..200 {
            send_each(&sock, &[&[1; 1000]]).await;
            sock.readable().await.unwrap();
            assert_eq!(read_all(&sock), 1);
        }
        assert_eq!(drops.since(&sock, true), 0);

        // Filled, but not asked so soon.
        send_each(&sock, &[&[1u8; 1000][..]; 200]).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(drops.since(&sock, false), 0);
        tokio::time::sleep(BufferDrops::EVERY).await;
        let late = drops.since(&sock, false);
        if cfg!(target_os = "linux") {
            assert!(late > 0, "asked once its time came");
        } else {
            assert_eq!(late, 0, "nothing tells");
        }
    }

    /// The sockets of the tunnel and of STUN, and the one that finds the route that the node's
    /// connections take, have the node's mark.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs CAP_NET_ADMIN, in a process of its own (nextest)"]
    fn sockets_have_the_mark() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        let _inside = runtime.enter();
        ts_netns::set_mark(0x80000).unwrap();
        for ip in [
            IpAddr::from([127, 0, 0, 1]),
            IpAddr::from([0u16, 0, 0, 0, 0, 0, 0, 1]),
        ] {
            let sock = bind(ip, 0).unwrap();
            assert_eq!(ts_netns::mark_of(&sock).unwrap(), Some(0x80000), "{ip}");
        }
    }

    /// Sends `packets` from a new socket to `receiver`, one datagram each.
    async fn send_each(receiver: &UdpSocket, packets: &[&[u8]]) {
        let sender = bind(IpAddr::from([127, 0, 0, 1]), 0).unwrap();
        for packet in packets {
            sender
                .send_to(packet, receiver.local_addr().unwrap())
                .await
                .unwrap();
        }
    }

    /// Receives at least `n` datagrams into `slabs`.
    async fn receive(
        batch: &Batch,
        sock: &UdpSocket,
        slabs: &mut Slabs,
        n: usize,
    ) -> Vec<(SocketAddr, PacketMut)> {
        let mut into = Vec::with_capacity(n.max(BATCH_SIZE_FOR_TESTS));
        let arrival = async {
            while into.len() < n {
                sock.readable().await.unwrap();
                match batch.try_recv(sock, slabs, n - into.len(), &mut into) {
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    result => {
                        result.unwrap();
                    }
                }
            }
        };
        if let Err(state) = arrives(sock, arrival).await {
            panic!("{} of {n} datagrams came: {state}", into.len());
        }
        into
    }

    /// Enough room in `into` for one call of `recvmmsg` with GRO.
    const BATCH_SIZE_FOR_TESTS: usize = 32 * 64;

    /// Small datagrams received a few at a time and all held fill one slab, rather than each call taking a slab
    /// of its own.
    #[tokio::test]
    async fn small_datagrams_held_share_a_slab() {
        let sock = bind(IpAddr::from([127, 0, 0, 1]), 0).unwrap();
        let batch = Batch::new(&sock);
        let mut slabs = batch.buffer();
        let mut held = Vec::new();
        for round in 0..100u16 {
            let datagrams: Vec<Vec<u8>> = (0..10)
                .map(|i| (round * 10 + i).to_be_bytes().repeat(600))
                .collect();
            send_each(
                &sock,
                &datagrams.iter().map(Vec::as_slice).collect::<Vec<_>>(),
            )
            .await;
            held.extend(receive(&batch, &sock, &mut slabs, 10).await);
        }
        assert_eq!(held.len(), 1000);
        assert_eq!(slabs.made(), 1);
    }

    /// A packet that is held keeps its slab, so a slow reader that holds one now and then could keep a slab
    /// for each; but a socket has no more than [`SLABS`], and past that a datagram is copied into a buffer of
    /// its own. What is held is intact.
    #[tokio::test]
    async fn packets_held_keep_no_more_than_a_few_slabs() {
        use core::sync::atomic::Ordering::Relaxed;

        let sock = bind(IpAddr::from([127, 0, 0, 1]), 0).unwrap();
        let batch = Batch::new(&sock);
        let mut slabs = batch.buffer();
        let copied = RECEIVED_COPIED.load(Relaxed);
        let mut held = Vec::new();
        // 12 MB, enough for six slabs, of which every one has a packet that is held.
        for round in 0..200u16 {
            let datagrams: Vec<Vec<u8>> = (0..50)
                .map(|i| (round * 50 + i).to_be_bytes().repeat(600))
                .collect();
            send_each(
                &sock,
                &datagrams.iter().map(Vec::as_slice).collect::<Vec<_>>(),
            )
            .await;
            let received = receive(&batch, &sock, &mut slabs, 50).await;
            held.push(received.into_iter().next().unwrap());
        }
        assert_eq!(slabs.made(), SLABS);
        assert!(slabs.copied > 0, "nothing copied");
        assert!(RECEIVED_COPIED.load(Relaxed) >= copied + slabs.copied as u64);
        for (round, (_, packet)) in held.iter().enumerate() {
            assert_eq!(
                packet.as_ref(),
                ((round * 50) as u16).to_be_bytes().repeat(600)
            );
        }

        // Once they are gone, the slabs are used again.
        drop(held);
        let copied = slabs.copied;
        for _ in 0..20 {
            let one = [1u8; 1200];
            send_each(&sock, &[&one[..]; 50]).await;
            drop(receive(&batch, &sock, &mut slabs, 50).await);
        }
        assert_eq!(slabs.made(), SLABS);
        assert_eq!(slabs.copied, copied);
    }

    /// A slab whose packets are gone is used again, and a packet received into it shows only its own bytes,
    /// not what an earlier one, perhaps another peer's, left there.
    #[tokio::test]
    async fn a_slab_is_used_again_and_shows_nothing_of_before() {
        for batch in [Batch::new, |_: &UdpSocket| Batch::single()] {
            let sock = bind(IpAddr::from([127, 0, 0, 1]), 0).unwrap();
            let batch = batch(&sock);
            let mut slabs = batch.buffer();
            let secret = [0xaa; 1200];
            send_each(&sock, &[&secret]).await;
            let first = receive(&batch, &sock, &mut slabs, 1).await;
            assert_eq!(first[0].1.as_ref(), &secret);
            let at = first[0].1.as_ptr();
            drop(first);
            // More than is left of the slab: the next datagram goes into one that is free again.
            slabs.slabs.room(SLAB).unwrap();

            send_each(&sock, &[b"short"]).await;
            let mut second = receive(&batch, &sock, &mut slabs, 1).await;
            let (_, packet) = &mut second[0];
            assert_eq!(packet.as_ptr(), at, "the same slab, used again");
            assert_eq!(slabs.made(), 1);
            assert_eq!(packet.as_ref(), b"short");
            assert_eq!(packet.capacity(), 5, "nothing more of the slab is in it");
            packet.resize(1200);
            assert_eq!(&packet[5..], &[0; 1195]);
        }
    }

    /// Without `recvmmsg`, each datagram is received by itself, into the slab at once, beside the one before,
    /// at no allocation once the slab is there.
    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn each_datagram_is_received_into_the_slab() {
        let localhost = IpAddr::from([127, 0, 0, 1]);
        let receiver = bind(localhost, 0).unwrap();
        let into = Batch::new(&receiver);
        let mut slabs = into.buffer();
        let packets: Vec<Vec<u8>> = (0..16u8).map(|i| vec![i; 1200]).collect();
        let mut received = Vec::with_capacity(64);
        let mut allocations = 0;
        // The first round makes the slab.
        for _ in 0..2 {
            received.clear();
            send_each(
                &receiver,
                &packets.iter().map(Vec::as_slice).collect::<Vec<_>>(),
            )
            .await;
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let before = crate::counting_alloc::allocations();
            while received.len() < packets.len() {
                into.try_recv(&receiver, &mut slabs, 32, &mut received)
                    .unwrap();
            }
            allocations = crate::counting_alloc::allocations() - before;
        }
        assert_eq!(allocations, 0, "allocations to receive");
        for (i, pair) in received.windows(2).enumerate() {
            assert_eq!(pair[0].1.as_ref(), packets[i].as_slice());
            assert_eq!(pair[1].1.as_ptr(), pair[0].1.as_ptr().wrapping_add(1200));
        }
        assert_eq!(slabs.made(), 1);
    }

    /// Small datagrams that came alone are moved next to each other rather than each keeping 64 KiB, and
    /// those that come joined by GRO are not moved at all: each packet is where it was received, beside the
    /// one before. Receiving costs no allocation once a slab is there.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn received_packets_are_slices_of_one_slab() {
        for offloads in [Batch::new, Batch::without_offloads] {
            let localhost = IpAddr::from([127, 0, 0, 1]);
            let (sender, receiver) = (bind(localhost, 0).unwrap(), bind(localhost, 0).unwrap());
            let (out, into) = (offloads(&sender), offloads(&receiver));
            let mut slabs = into.buffer();
            let packets = (0..32u16)
                .map(|i| i.to_be_bytes().repeat(600))
                .collect::<Vec<_>>();
            let mut received = Vec::with_capacity(BATCH_SIZE_FOR_TESTS);
            // The first batch makes the slab, the second uses it again: that one is counted.
            let mut allocations = 0;
            for _ in 0..2 {
                received.clear();
                out.send(
                    &sender,
                    &packets,
                    receiver.local_addr().unwrap(),
                    &Default::default(),
                )
                .await
                .unwrap();
                let readable = arrives(&receiver, receiver.readable()).await;
                readable.unwrap().unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                let before = crate::counting_alloc::allocations();
                into.try_recv(&receiver, &mut slabs, 32, &mut received)
                    .unwrap();
                allocations = crate::counting_alloc::allocations() - before;
            }
            assert_eq!(allocations, 0, "allocations to receive");
            assert_eq!(received.len(), 32);
            for (i, pair) in received.windows(2).enumerate() {
                assert_eq!(pair[0].1.as_ref(), packets[i].as_slice());
                assert_eq!(
                    pair[1].1.as_ptr(),
                    pair[0].1.as_ptr().wrapping_add(1200),
                    "packet {} is not beside the one before",
                    i + 1
                );
            }
            assert_eq!(slabs.made(), 1);
        }
    }

    /// Batching leaves fragmentation as it was: allowed over IPv4, so that a path with a smaller MTU splits full
    /// packets instead of losing them (#69), and the system's over IPv6.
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
            if ip.is_ipv4() {
                assert_eq!(before, [libc::IP_PMTUDISC_DONT], "a new socket");
            }
            let batch = Batch::new(&sock);
            assert!(batch.state.is_some(), "{ip}");
            assert_eq!(values(), before, "{ip}");
        }
    }

    /// Sends 64 numbered datagrams of 1200 bytes from `sender` to `receiver` and receives them, one system
    /// call at a time. Returns the numbers, and how many came with the first call.
    #[cfg(target_os = "linux")]
    async fn sent_and_received(offloads: fn(&UdpSocket) -> Batch) -> (Vec<u16>, usize) {
        let localhost = IpAddr::from([127, 0, 0, 1]);
        let (sender, receiver) = (bind(localhost, 0).unwrap(), bind(localhost, 0).unwrap());
        let (out, into) = (offloads(&sender), offloads(&receiver));
        let packets = (0..64u16)
            .map(|i| i.to_be_bytes().repeat(600))
            .collect::<Vec<_>>();
        // Sent from where they are: nothing is joined into a buffer of its own.
        let before = crate::counting_alloc::allocations();
        let sent = Default::default();
        out.send(&sender, &packets, receiver.local_addr().unwrap(), &sent)
            .await
            .unwrap();
        assert_eq!(sent.into_inner(), packets.len(), "all of them are told of");
        assert_eq!(
            crate::counting_alloc::allocations() - before,
            0,
            "allocations to send"
        );

        let (mut buf, mut received, mut first) = (into.buffer(), vec![], None);
        let arrival = async {
            while received.len() < packets.len() {
                receiver.readable().await.unwrap();
                match into.try_recv(&receiver, &mut buf, 1, &mut received) {
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                    result => result.unwrap(),
                };
                first.get_or_insert(received.len());
            }
        };
        if let Err(state) = arrives(&receiver, arrival).await {
            let came = received.len();
            panic!("{came} of {} datagrams came: {state}", packets.len());
        }
        let numbers = received
            .iter()
            .map(|(from, p)| {
                assert_eq!(*from, sender.local_addr().unwrap());
                assert_eq!(p.as_ref().len(), 1200);
                u16::from_be_bytes([p.as_ref()[0], p.as_ref()[1]])
            })
            .collect();
        (numbers, first.unwrap())
    }

    /// The system splits what we send joined (GSO), and joins it again on arrival (GRO).
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn one_system_call_sends_and_receives_several_datagrams() {
        let (numbers, first) = sent_and_received(Batch::new).await;
        assert_eq!(numbers, (0..64).collect::<Vec<_>>());
        assert!(first > 1, "{first} at once");
    }

    /// As where the system or the network card can't.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn without_offloads_each_datagram_goes_alone() {
        let (numbers, first) = sent_and_received(Batch::without_offloads).await;
        assert_eq!(numbers, (0..64).collect::<Vec<_>>());
        assert_eq!(first, 1);
    }

    /// A datagram that macOS refuses, here one larger than UDP allows, ends a batch: the call sends those
    /// before it, and the next one fails with it. The caller learns how many went, so that it can send the
    /// rest on its own.
    #[cfg(all(target_os = "macos", feature = "apple-private-batching"))]
    #[tokio::test]
    async fn a_batch_that_fails_partway_says_how_many_went() {
        let localhost = IpAddr::from([127, 0, 0, 1]);
        let (sender, receiver) = (bind(localhost, 0).unwrap(), bind(localhost, 0).unwrap());
        let to = receiver.local_addr().unwrap();
        let packets = [
            vec![1u8; 1000],
            vec![2; 1000],
            vec![3; 70_000],
            vec![4; 1000],
        ];

        assert_eq!(apple::try_send(&sender, &packets, Some(to)).unwrap(), 2);
        let told = Default::default();
        let (sent, error) = Batch::new(&sender)
            .send(&sender, &packets, to, &told)
            .await
            .unwrap_err();
        assert_eq!(sent, 2, "{error}");
        assert_eq!(told.into_inner(), 2, "what went is told of");
        assert_eq!(error.raw_os_error(), Some(libc::EMSGSIZE), "{error}");

        let mut buf = vec![0; DATAGRAM];
        for first in [1, 2, 1, 2] {
            let came = arrives(&receiver, receiver.recv_from(&mut buf)).await;
            let (n, _) = came.unwrap().unwrap();
            assert_eq!((n, buf[0]), (1000, first));
        }
    }

    /// macOS takes as many datagrams per call as we give it.
    #[cfg(all(target_os = "macos", feature = "apple-private-batching"))]
    #[test]
    fn a_batch_is_no_larger_than_macos_allows() {
        let mut most: libc::c_int = 0;
        let mut len = size_of::<libc::c_int>();
        // SAFETY: the name is a C string, and the value is written to a local variable of the length given.
        let result = unsafe {
            libc::sysctlbyname(
                c"kern.ipc.maxsendmsgx".as_ptr(),
                (&raw mut most).cast(),
                &mut len,
                core::ptr::null_mut(),
                0,
            )
        };
        assert_eq!(result, 0, "{}", io::Error::last_os_error());
        assert!(apple::MOST <= most as usize, "{most}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn datagrams_of_one_size_are_joined() {
        let sized = |sizes: &[usize]| sizes.iter().map(|&n| vec![0u8; n]).collect::<Vec<_>>();
        assert_eq!(linux::joinable(&sized(&[1200, 1200, 800, 1200]), 64), 3);
        assert_eq!(linux::joinable(&sized(&[1200, 1300, 1200]), 64), 1);
        assert_eq!(linux::joinable(&sized(&[800, 1200]), 64), 1);
        assert_eq!(linux::joinable(&sized(&[1200; 10]), 4), 4);
        assert_eq!(linux::joinable(&sized(&[1200; 10]), 1), 1);
        // No more than the system takes at once.
        assert_eq!(linux::joinable(&sized(&[1200; 64]), 64), 54);
    }

    /// A buffer that the system makes far smaller than asked for is noticed, and one that it grants whole is not.
    #[test]
    fn a_far_smaller_buffer_is_noticed() {
        let small = Socket::new(Domain::IPV4, Type::DGRAM, None).unwrap();
        small.set_recv_buffer_size(4096).unwrap();
        small.set_send_buffer_size(4096).unwrap();
        let noticed: Vec<_> = far_smaller_buffers(&small)
            .into_iter()
            .map(|(direction, ..)| direction)
            .collect();
        assert_eq!(noticed, ["receive", "send"]);

        let probe = Socket::new(Domain::IPV4, Type::DGRAM, None).unwrap();
        probe.set_recv_buffer_size(BUFFER_SIZE).ok();
        let whole = if cfg!(target_os = "linux") {
            probe.recv_buffer_size().unwrap() / 2
        } else {
            probe.recv_buffer_size().unwrap()
        } >= BUFFER_SIZE;
        let sock = new_socket(false).unwrap();
        let receive = far_smaller_buffers(&sock)
            .into_iter()
            .find(|(direction, ..)| *direction == "receive");
        // Where the system grants it to anybody, as macOS does: with CAP_NET_ADMIN, Linux may grant it to us alone.
        if whole {
            assert_eq!(receive, None);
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

    /// A process that may, as one with `CAP_NET_ADMIN`, gets the whole buffer on Linux, past
    /// `net.core.rmem_max` and `wmem_max`. Without it, the test above is what holds.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_buffers_are_forced_where_allowed() {
        use std::os::fd::AsFd;

        let probe = Socket::new(Domain::IPV4, Type::DGRAM, None).unwrap();
        let allowed =
            linux::set(probe.as_fd(), libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, 4096).is_ok();
        let sock = bind(IpAddr::from([127, 0, 0, 1]), 0).unwrap();
        let sock = socket2::SockRef::from(&sock);
        if allowed {
            // Linux reports twice the size, for its own bookkeeping.
            assert!(sock.recv_buffer_size().unwrap() >= BUFFER_SIZE);
            assert!(sock.send_buffer_size().unwrap() >= BUFFER_SIZE);
        } else {
            eprintln!("no CAP_NET_ADMIN here: only the size that the system allows");
        }
    }

    /// The ways that a batch can be sent and received here, and the most system calls that 64 datagrams of 1200
    /// bytes may take to send and to receive. One more call, or one allocation, per datagram fails it (#35).
    fn budgets() -> Vec<Budget> {
        const N: usize = 64;
        let mut budgets: Vec<Budget> = Vec::new();
        #[cfg(target_os = "linux")]
        {
            // GSO joins at most 54 of them, the most that fit in one datagram, and GRO joins them again; recvmmsg
            // takes up to `PER_CALL` messages, sendmmsg up to `linux::MOST`. Receiving takes one more call where
            // the slab ends, which has room for `PER_CALL` and is filled from where the last batch left it.
            budgets.extend([
                (
                    "gso and gro",
                    Batch::new as fn(&UdpSocket) -> Batch,
                    2,
                    N.div_ceil(Batch::PER_CALL) + 1,
                ),
                (
                    "sendmmsg and recvmmsg",
                    Batch::without_offloads,
                    N.div_ceil(linux::MOST),
                    N.div_ceil(Batch::PER_CALL) + 1,
                ),
                ("one at a time", |_| Batch::single(), N, N),
            ]);
        }
        #[cfg(all(target_os = "macos", feature = "apple-private-batching"))]
        budgets.extend([(
            "sendmsg_x",
            Batch::new as fn(&UdpSocket) -> Batch,
            N.div_ceil(apple::MOST),
            N,
        )]);
        #[cfg(not(any(
            target_os = "linux",
            all(target_os = "macos", feature = "apple-private-batching")
        )))]
        budgets.extend([("one at a time", Batch::new as fn(&UdpSocket) -> Batch, N, N)]);
        budgets
    }

    /// A way to send, by name.
    type Way = (&'static str, fn(&UdpSocket) -> Batch);

    /// A way to send and receive, and the most calls that a batch takes to send and to receive.
    type Budget = (&'static str, fn(&UdpSocket) -> Batch, usize, usize);

    /// Sends a batch as the sending task does where it can, from where the packets are, and receives it as the
    /// receiving task does, into a slab: counting system calls and allocations, which don't depend on the machine.
    /// A connected socket of its own is counted too.
    #[tokio::test]
    async fn a_batch_takes_few_system_calls_and_no_allocation() {
        let localhost = IpAddr::from([127, 0, 0, 1]);
        let packets = (0..64u16)
            .map(|i| i.to_be_bytes().repeat(600))
            .collect::<Vec<_>>();
        for (name, make, send_calls, receive_calls) in budgets() {
            for connected in [false, true] {
                let (sender, receiver) = (bind(localhost, 0).unwrap(), bind(localhost, 0).unwrap());
                let to = receiver.local_addr().unwrap();
                let (out, into) = (make(&sender), make(&receiver));
                let mut slabs = into.buffer();
                let mut received = Vec::with_capacity(packets.len());
                // The first round makes the slab, the second is counted.
                let mut counted = (0, 0, 0, 0);
                if connected {
                    sender.connect(to).await.unwrap();
                }
                for _ in 0..2 {
                    received.clear();
                    let (calls_before, allocations) =
                        (calls(), crate::counting_alloc::allocations());
                    let sent = Default::default();
                    if connected {
                        out.send_connected(&sender, &packets, &sent).await.unwrap();
                    } else {
                        #[cfg(any(
                            target_os = "linux",
                            all(target_os = "macos", feature = "apple-private-batching")
                        ))]
                        out.send(&sender, &packets, to, &sent).await.unwrap();
                        #[cfg(not(any(
                            target_os = "linux",
                            all(target_os = "macos", feature = "apple-private-batching")
                        )))]
                        for packet in &packets {
                            called();
                            sender.send_to(packet, to).await.unwrap();
                        }
                    }
                    counted.0 = calls() - calls_before;
                    counted.1 = crate::counting_alloc::allocations() - allocations;

                    let readable = arrives(&receiver, receiver.readable()).await;
                    readable.unwrap().unwrap();
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    let (calls_before, allocations) =
                        (calls(), crate::counting_alloc::allocations());
                    while received.len() < packets.len() {
                        into.try_recv(
                            &receiver,
                            &mut slabs,
                            packets.len() - received.len(),
                            &mut received,
                        )
                        .unwrap();
                    }
                    counted.2 = calls() - calls_before;
                    counted.3 = crate::counting_alloc::allocations() - allocations;
                }
                let (sent_in, sending, received_in, receiving) = counted;
                eprintln!(
                    "{name}, connected {connected}: {sent_in} calls to send, {received_in} to receive"
                );
                // A socket of a peer's own sends in batches as the shared one does.
                assert!(
                    sent_in <= send_calls,
                    "{name}, connected {connected}: {sent_in} calls to send, at most {send_calls}"
                );
                assert!(
                    received_in <= receive_calls,
                    "{name}, connected {connected}: {received_in} calls to receive, at most {receive_calls}"
                );
                assert_eq!(
                    (sending, receiving),
                    (0, 0),
                    "{name}: allocations to send and receive"
                );
                for (i, (_, packet)) in received.iter().enumerate() {
                    assert_eq!(
                        packet.as_ref(),
                        packets[i].as_slice(),
                        "{name}: datagram {i}"
                    );
                }
                assert_eq!(slabs.copied, 0, "{name}: copied on arrival");
            }
        }
    }

    /// Every system call on a socket that sends or receives datagrams, in this file and in `direct.rs`, outside
    /// their tests, is counted: `called()` comes in the 3 lines before it, so that a call added without it fails
    /// here rather than going past the budgets unseen. It reads the source, so it knows calls only by their shape:
    /// a method of a variable named `sock`, or the system's own functions. A socket under another name isn't seen.
    #[test]
    fn every_system_call_on_a_socket_is_counted() {
        const CALLS: &[&str] = &[
            "sock.send(",
            "sock.send_to(",
            "sock.try_send(",
            "sock.try_send_to(",
            "sock.recv(",
            "sock.recv_from(",
            "sock.try_recv(",
            "sock.try_recv_from(",
            "libc::sendmsg(",
            "libc::sendmmsg(",
            "libc::recvmsg(",
            "libc::recvmmsg(",
            "sendmsg_x(sock",
            "state.recv(",
        ];
        let mut found = 0;
        for (file, source) in [
            ("udp.rs", include_str!("udp.rs")),
            ("direct.rs", include_str!("direct.rs")),
        ] {
            let code = source.split("\nmod tests {").next().unwrap();
            let lines = code.lines().collect::<Vec<_>>();
            for (i, line) in lines.iter().enumerate() {
                if line.trim_start().starts_with("//")
                    || !CALLS.iter().any(|call| line.contains(call))
                {
                    continue;
                }
                found += 1;
                let before = &lines[i.saturating_sub(3)..i];
                assert!(
                    before.iter().any(|line| line.contains("called();")),
                    "{file}:{}: a system call that isn't counted: {}",
                    i + 1,
                    line.trim()
                );
            }
        }
        // Catches a change of shape that this test would no longer see.
        assert!(found >= 12, "only {found} calls found");
    }
}
