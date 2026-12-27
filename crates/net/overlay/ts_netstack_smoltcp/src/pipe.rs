use alloc::sync::Arc;
use core::{
    pin::Pin,
    task::{Context, Poll},
};

use futures_util::task::AtomicWaker;
use smoltcp::{
    phy::{ChecksumCapabilities, DeviceCapabilities, Medium},
    time::Instant,
};
use ts_packet::{HEAD_ROOM, PacketMut, Slabs, TAIL_ROOM};

use crate::netcore;

/// Bidirectional pipe carrying packets, which move through it without being copied.
///
/// This is like [`netcore::Pipe`], except that it also implements
/// [`AsyncWakeDevice`][netcore::AsyncWakeDevice], which needs a bit of fiddling to adapt.
pub struct WakingPipe {
    /// The send side of the pipe.
    pub rx: WakingPipeReceiver,
    /// The transmit side of the pipe.
    pub tx: WakingPipeSender,
}

/// A [`flume::Receiver`] wrapped to support [`AsyncWakeDevice`][netcore::AsyncWakeDevice].
///
/// It wakes the remote [`WakingPipeSender`] when a message is received.
pub struct WakingPipeReceiver {
    rx: flume::Receiver<PacketMut>,
    /// [`flume::Receiver`] doesn't expose a way to poll until a value is ready without
    /// consuming it. This holds the consumed value.
    buffered_rx: Option<PacketMut>,

    /// The waker that this end of the pipe polls on in `poll_rx`.
    ///
    /// It is woken by the remote (tx) end of the pipe when a packet is sent, i.e. the
    /// readiness state of `poll_rx` changes.
    self_waker: Arc<AtomicWaker>,

    /// The waker for the remote (tx) end of the pipe.
    ///
    /// We wake this when we receive a packet (i.e. make room in the pipe). That only
    /// matters if `rx` is a bounded channel.
    remote_waker: Arc<AtomicWaker>,
}

/// A [`flume::Sender`] that wakes a remote [`WakingPipeReceiver`] when a message is sent.
#[derive(Clone)]
pub struct WakingPipeSender {
    tx: flume::Sender<PacketMut>,

    /// The waker this end of the pipe polls on in `poll_tx`.
    ///
    /// It is woken by the remote (rx) end of the pipe when a packet is received, i.e. the
    /// readiness state of `poll_tx` changes.
    ///
    /// This only matters if `self.tx` is a bounded channel, otherwise in the unbounded case
    /// we're always ready to send.
    self_waker: Arc<AtomicWaker>,

    /// The waker for the remote (rx) end of the pipe.
    ///
    /// We wake this when we send a packet.
    remote_waker: Arc<AtomicWaker>,

    /// How many packets the stack sent while the pipe was full, which were dropped.
    dropped: Arc<core::sync::atomic::AtomicU64>,
}

impl WakingPipe {
    /// Construct a new pipe with the given optional capacity `limit`.
    pub fn new(limit: Option<usize>) -> (Self, Self) {
        if let Some(limit) = limit {
            Self::bounded(limit)
        } else {
            Self::unbounded()
        }
    }

    /// Construct a new unbounded pipe.
    pub fn unbounded() -> (Self, Self) {
        let (tx1, rx2) = flume::unbounded();
        let (tx2, rx1) = flume::unbounded();

        Self::_new((tx1, rx1), (tx2, rx2))
    }

    /// Construct a new pipe that can carry at most `limit` packets.
    pub fn bounded(limit: usize) -> (Self, Self) {
        Self::bounded_each(limit, limit)
    }

    /// Construct a new pipe that can carry at most `there` packets from the first end, and `back` from the second.
    pub fn bounded_each(there: usize, back: usize) -> (Self, Self) {
        let (tx1, rx2) = flume::bounded(there);
        let (tx2, rx1) = flume::bounded(back);

        Self::_new((tx1, rx1), (tx2, rx2))
    }

    fn _new(pipe1: Ends, pipe2: Ends) -> (Self, Self) {
        let (pipe1, pipe2) = (
            PipeEnd {
                tx: pipe1.0,
                rx: pipe1.1,
            },
            PipeEnd {
                tx: pipe2.0,
                rx: pipe2.1,
            },
        );
        let pipe1_rx_waker = Arc::new(AtomicWaker::new());
        let pipe2_rx_waker = Arc::new(AtomicWaker::new());

        let pipe1_tx_waker = Arc::new(AtomicWaker::new());
        let pipe2_tx_waker = Arc::new(AtomicWaker::new());

        (
            Self {
                rx: WakingPipeReceiver {
                    rx: pipe1.rx,
                    buffered_rx: None,
                    self_waker: pipe1_rx_waker.clone(),
                    remote_waker: pipe2_tx_waker.clone(),
                },
                tx: WakingPipeSender {
                    tx: pipe1.tx,
                    remote_waker: pipe2_rx_waker.clone(),
                    self_waker: pipe1_tx_waker.clone(),
                    dropped: Default::default(),
                },
            },
            Self {
                rx: WakingPipeReceiver {
                    rx: pipe2.rx,
                    buffered_rx: None,
                    self_waker: pipe2_rx_waker,
                    remote_waker: pipe1_tx_waker,
                },
                tx: WakingPipeSender {
                    tx: pipe2.tx,
                    remote_waker: pipe1_rx_waker,
                    self_waker: pipe2_tx_waker,
                    dropped: Default::default(),
                },
            },
        )
    }
}

impl WakingPipeReceiver {
    /// Wakes the remote end once half of the pipe is free, rather than for each packet of a batch.
    fn wake_remote(&self) {
        if self
            .rx
            .capacity()
            .is_none_or(|limit| self.rx.len() <= limit / 2)
        {
            self.remote_waker.wake();
        }
    }

    /// Receive a packet.
    pub fn recv(&mut self) -> Option<PacketMut> {
        if let Some(buf) = self.buffered_rx.take() {
            return Some(buf);
        }

        let ret = self.rx.recv().ok();
        self.wake_remote();

        ret
    }

    /// Receive a packet asynchronously.
    pub async fn recv_async(&mut self) -> Option<PacketMut> {
        if let Some(buf) = self.buffered_rx.take() {
            return Some(buf);
        }

        let ret = self.rx.recv_async().await.ok();
        self.wake_remote();

        ret
    }

    /// Takes a packet if one is there now, without waiting. `None` also when the remote end is gone.
    pub fn recv_ready(&mut self) -> Option<PacketMut> {
        if let Some(buf) = self.buffered_rx.take() {
            return Some(buf);
        }

        let ret = self.rx.try_recv().ok();
        if ret.is_some() {
            self.wake_remote();
        }

        ret
    }

    /// Receive a packet if it's possible to do so without blocking.
    pub fn try_recv(&mut self) -> Option<PacketMut> {
        if let Some(buf) = self.buffered_rx.take() {
            return Some(buf);
        }

        let ret = self.rx.recv().ok();
        self.wake_remote();

        ret
    }

    /// How many packets wait to be received.
    pub fn len(&self) -> usize {
        usize::from(self.buffered_rx.is_some()) + self.rx.len()
    }

    /// Whether no packet waits: as [`Self::rx_ready`], the other way round.
    pub fn is_empty(&self) -> bool {
        !self.rx_ready()
    }

    /// Report whether there is a packet ready to be received.
    pub fn rx_ready(&self) -> bool {
        self.buffered_rx.is_some() || !self.rx.is_empty()
    }
}

impl WakingPipeSender {
    /// Send a copy of a packet, blocking until complete.
    pub fn send(&self, buf: &[u8]) {
        self.send_packet(PacketMut::copy_for_tunnel(buf));
    }

    /// Send a packet, blocking until complete.
    pub fn send_packet(&self, packet: PacketMut) {
        if let Err(_e) = self.tx.send(packet) {
            tracing::warn!("send dropped: remote end of pipe is gone");
            return;
        }

        self.remote_waker.wake();
    }

    /// Send a copy of a packet asynchronously.
    pub async fn send_async(&self, buf: &[u8]) {
        self.send_packet_async(PacketMut::copy_for_tunnel(buf))
            .await;
    }

    /// Send a packet asynchronously, as it is.
    pub async fn send_packet_async(&self, packet: PacketMut) {
        if let Err(_e) = self.tx.send_async(packet).await {
            tracing::warn!("send dropped: remote end of pipe is gone");
            return;
        }

        self.remote_waker.wake();
    }

    /// Send a packet if it's possible to do so without blocking.
    ///
    /// Returns whether the packet was actually sent.
    pub fn try_send(&self, buf: &[u8]) -> bool {
        match self.tx.try_send(PacketMut::copy_for_tunnel(buf)) {
            Ok(()) => {
                self.remote_waker.wake();
                true
            }
            Err(flume::TrySendError::Full(..)) => false,
            Err(flume::TrySendError::Disconnected(..)) => {
                tracing::warn!("send dropped: remote end of pipe is gone");

                // Semantically, that the remote end was dropped can be thought of as deciding to
                // ignore all of our messages
                true
            }
        }
    }

    /// Report whether we can currently transmit.
    pub fn tx_ready(&self) -> bool {
        !self.tx.is_full()
    }

    /// How many packets the stack sent through this end while the pipe was full, which were dropped. None
    /// should be: see [`WakingPipeDev`].
    pub fn dropped(&self) -> u64 {
        self.dropped.load(core::sync::atomic::Ordering::Relaxed)
    }
}

impl netcore::AsyncWakeDevice for WakingPipeDev {
    #[tracing::instrument(name = "WakingPipeDev::poll_tx", skip_all, level = "trace", ret)]
    fn poll_tx<'cx>(self: Pin<&mut Self>, cx: &mut Context<'cx>) -> Poll<()> {
        self.pipe.tx.self_waker.register(cx.waker());

        if self.pipe.tx.tx_ready() {
            return Poll::Ready(());
        }

        Poll::Pending
    }

    #[tracing::instrument(name = "WakingPipeDev::poll_rx", skip_all, level = "trace", ret)]
    fn poll_rx<'cx>(mut self: Pin<&mut Self>, cx: &mut Context<'cx>) -> Poll<()> {
        self.pipe.rx.self_waker.register(cx.waker());

        if self.pipe.rx.rx_ready() {
            // Check tx readiness so that we return Poll::Ready when Device::receive is actually
            // ready, which only occurs when both TxToken and RxToken can be constructed.
            core::task::ready!(self.as_mut().poll_tx(cx));

            return Poll::Ready(());
        }

        Poll::Pending
    }
}

/// Where the netstack writes a packet that it sends: a packet cut from the device's slabs, with room in front and
/// behind for WireGuard, so that it is neither copied nor allocated on its way to a peer.
pub struct TxToken<'a> {
    tx: &'a WakingPipeSender,
    slabs: &'a mut Slabs,
}

impl smoltcp::phy::TxToken for TxToken<'_> {
    #[tracing::instrument(
        name = "WakingPipeSender::consume",
        skip_all,
        fields(len),
        level = "trace"
    )]
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut packet = self.slabs.packet(HEAD_ROOM, len + TAIL_ROOM);
        // Zeros, as the netstack may not write all of it.
        packet.resize(len);

        let ret = f(&mut packet);
        // A token is only given out while there is room, and the stack is the only sender, so the pipe isn't
        // full here; should it be, the packet is dropped and counted rather than block the stack's thread.
        match self.tx.tx.try_send(packet) {
            Ok(()) => {}
            Err(flume::TrySendError::Full(_)) => {
                self.tx
                    .dropped
                    .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                tracing::debug!("pipe full, packet dropped");
            }
            Err(flume::TrySendError::Disconnected(_)) => {
                tracing::warn!("remote end of pipe dropped on send");
            }
        }

        self.tx.remote_waker.wake();

        ret
    }
}

pub struct RxToken(PacketMut);

impl smoltcp::phy::RxToken for RxToken {
    #[tracing::instrument(name = "WakingPipeRx::consume", skip_all, level = "trace")]
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

/// Wrapper around [`WakingPipe`] to implement [`smoltcp::phy::Device`].
///
/// Like [`netcore::PipeDev`] except that it implements
/// [`AsyncWakeDevice`][netcore::AsyncWakeDevice].
pub struct WakingPipeDev {
    /// End of a pipe that will be directly connected to the netstack, receiving packets
    /// to be sent and supplying packets to be received.
    pub pipe: WakingPipe,

    /// The type of network frame the pipe will carry.
    ///
    /// For our purposes, this will typically be [`Medium::Ip`].
    pub medium: Medium,
    /// The maximum packet size to be transmitted through the pipe.
    ///
    /// The implementation does not check or limit the actual size of packets flowing
    /// through it, this field is just informational for
    /// [`smoltcp::phy::Device::capabilities`].
    pub mtu: usize,

    /// Where the packets that the netstack sends are cut from.
    slabs: Slabs,
}

impl WakingPipeDev {
    /// A device for `pipe`, of `medium` and `mtu`.
    pub fn new(pipe: WakingPipe, medium: Medium, mtu: usize) -> Self {
        Self {
            pipe,
            medium,
            mtu,
            slabs: Slabs::default(),
        }
    }
}

impl smoltcp::phy::Device for WakingPipeDev {
    type RxToken<'a>
        = RxToken
    where
        Self: 'a;

    type TxToken<'a>
        = TxToken<'a>
    where
        Self: 'a;

    #[tracing::instrument(skip(self), level = "trace")]
    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        // What is received may need an answer: it waits until there is room for one.
        if self.pipe.tx.tx.is_disconnected() || !self.pipe.tx.tx_ready() {
            return None;
        }

        let b = if let Some(buf) = self.pipe.rx.buffered_rx.take() {
            buf
        } else {
            self.pipe.rx.rx.try_recv().ok()?
        };

        Some((
            RxToken(b),
            TxToken {
                tx: &self.pipe.tx,
                slabs: &mut self.slabs,
            },
        ))
    }

    #[tracing::instrument(skip(self), level = "trace")]
    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        // While the pipe is full, the stack keeps what it would send.
        if self.pipe.tx.tx.is_disconnected() || !self.pipe.tx.tx_ready() {
            return None;
        }

        Some(TxToken {
            tx: &self.pipe.tx,
            slabs: &mut self.slabs,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();

        caps.max_transmission_unit = self.mtu;
        caps.medium = self.medium;
        caps.checksum = ChecksumCapabilities::ignored();

        caps
    }
}

/// The two ends of a channel each way, for one end of a [`WakingPipe`].
type Ends = (flume::Sender<PacketMut>, flume::Receiver<PacketMut>);

/// One end of a [`WakingPipe`], before its wakers.
struct PipeEnd {
    tx: flume::Sender<PacketMut>,
    rx: flume::Receiver<PacketMut>,
}

#[cfg(test)]
mod tests {
    use smoltcp::phy::{Device, RxToken as _, TxToken as _};

    use super::*;

    /// A waker, and how often it was woken.
    fn counting_waker() -> (core::task::Waker, Arc<core::sync::atomic::AtomicUsize>) {
        struct Count(Arc<core::sync::atomic::AtomicUsize>);
        impl alloc::task::Wake for Count {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            }
        }
        let wakes = Arc::<core::sync::atomic::AtomicUsize>::default();
        (Arc::new(Count(wakes.clone())).into(), wakes)
    }

    /// Who waits for room in a full pipe is woken once half of it is free, and not for each packet that leaves it.
    #[test]
    fn a_full_pipe_wakes_the_sender_at_half() {
        use netcore::AsyncWakeDevice as _;

        let (ours, mut theirs) = WakingPipe::bounded_each(8, 100);
        let mut dev = WakingPipeDev::new(ours, Medium::Ip, 1280);
        for _ in 0..8 {
            dev.transmit(Instant::ZERO).unwrap().consume(100, |_| ());
        }
        let (waker, wakes) = counting_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut dev).poll_tx(&mut cx).is_pending());
        for left in (0..8).rev() {
            theirs.rx.recv_ready().unwrap();
            let is_woken = wakes.load(core::sync::atomic::Ordering::Relaxed) > 0;
            assert_eq!(is_woken, left <= 4, "{left} left");
        }
        assert!(Pin::new(&mut dev).poll_tx(&mut cx).is_ready());
    }

    /// What the netstack sends is written into a packet cut from a slab, with room for WireGuard, and comes
    /// out of the pipe as it is: one after another in the slab, never copied.
    #[test]
    fn a_packet_sent_is_written_where_it_is_sealed() {
        let (ours, theirs) = WakingPipe::unbounded();
        let mut dev = WakingPipeDev::new(ours, Medium::Ip, 1280);
        let mut sent = alloc::vec::Vec::new();
        for i in 0..2u8 {
            let token = dev.transmit(Instant::ZERO).unwrap();
            sent.push(token.consume(100, |buf| {
                buf.fill(i);
                buf.as_ptr() as usize
            }));
        }

        let mut theirs = theirs.rx;
        for (i, at) in sent.into_iter().enumerate() {
            let packet = theirs.recv_ready().unwrap();
            assert_eq!(packet.as_ptr() as usize, at, "copied on the way");
            assert_eq!(packet.as_ref(), &[i as u8; 100]);
            assert_eq!(packet.headroom(), HEAD_ROOM);
            assert_eq!(packet.capacity(), 100 + TAIL_ROOM);
        }
        assert_eq!(dev.slabs.made(), 1);
    }

    /// A packet for the netstack reaches it as it is.
    #[test]
    fn a_packet_received_is_read_where_it_is() {
        let (ours, theirs) = WakingPipe::unbounded();
        let mut dev = WakingPipeDev::new(ours, Medium::Ip, 1280);
        let packet = PacketMut::copy_for_tunnel(&[7; 60]);
        let at = packet.as_ptr();
        theirs.tx.send_packet(packet);

        let (rx, _) = dev.receive(Instant::ZERO).unwrap();
        rx.consume(|buf| {
            assert_eq!(buf.as_ptr(), at);
            assert_eq!(buf, &[7; 60]);
        });
    }
}
