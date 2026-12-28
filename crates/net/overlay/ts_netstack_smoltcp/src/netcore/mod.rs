#![doc = include_str!("README.md")]

use alloc::{
    collections::{BTreeMap, VecDeque},
    vec,
    vec::Vec,
};
use core::{
    net::IpAddr,
    pin::Pin,
    task::{Context, Poll},
};

use smoltcp::{
    iface::{PollIngressSingleResult, PollResult},
    wire::{HardwareAddress, IpAddress},
};

mod blocked;
mod command;
mod config;
mod pipe;
mod socket_impl;
mod stack_control_impl;
mod unread;
mod util;
mod wake_device;

#[cfg(any(feature = "tokio", feature = "futures-io"))]
pub(crate) use command::request_now;
use command::{Answer, CommandQueue, Position, Returns};
#[doc(inline)]
pub use command::{
    Channel, ChannelClosedError, Command, Error, HasChannel, InternalErrorKind, Reply, Request,
    Response, raw, request, request_blocking, request_nonblocking, stack_control, tcp, udp,
};
pub use config::{Config, TcpOptions};
pub use pipe::{Pipe, PipeDev};
pub use socket_impl::tcp::ListenerHandle as TcpListenerHandle;
pub use stack_control_impl::NetstackControl;
use util::NoopCapDev;
pub use util::{DisplayExt, DisplayToDebug, OptionExt, ResultExt};
pub use wake_device::AsyncWakeDevice;

/// Maximum number of pending TCP closes considered "normal", after which we should log a warning.
///
/// A [`Netstack`] should be calling [`Netstack::drain_tcp_closes()`] at the same/higher rate than
/// pending TCP closes are being enqueued, such that [`Netstack::pending_tcp_closes`] is not
/// regularly growing. If the queue length exceeds this value, we're not draining the queue
/// frequently enough, or we're not seeing sockets in the queue transitioning to the `CLOSED` state
/// rapidly enough. Either is a problem; this value is a crude way of warning about it.
pub(crate) const WARN_PENDING_CLOSES: usize = 10000;

/// The memory that the buffers of a netstack's TCP connections have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpMemory {
    /// How many bytes they have now.
    pub used: usize,
    /// How many they may have ([`TcpOptions::buffer_memory`]).
    pub limit: usize,
    /// How many segments were dropped because no memory was left for their data. Their senders send them again.
    pub dropped: usize,
}

/// Internally i/o free userspace network stack built around `smoltcp`.
pub struct Netstack {
    config: Config,

    iface: smoltcp::iface::Interface,
    socket_set: smoltcp::iface::SocketSet<'static>,

    commands: CommandQueue,
    channel: Channel,
    // Need to hold the sender to avoid closing the channel.
    _command_tx: flume::Sender<Request>,

    /// Where the answers go that nobody took, and where they arrive.
    returns: Returns,
    returned: flume::Receiver<Answer>,

    /// Received data that came back, by where it was, for the next ones who want to receive.
    unread: BTreeMap<smoltcp::iface::SocketHandle, BTreeMap<Position, Response>>,
    /// How many commands were tried so far, those tried again included.
    dispatched: u64,

    /// Commands pending in a wouldblock state: to be processed again in the future for
    /// completion.
    ///
    /// Only those that wait for more than a change of their socket: accepting and connecting.
    blocked_commands: VecDeque<Request>,

    /// Those that wait for a change of their socket.
    blocked_on_sockets: blocked::BlockedOnSockets,

    /// TCP sockets without an owner that are in the process of being closed/aborted.
    ///
    /// Sockets need to be stepped through the closing states of the TCP state machine even if no
    /// user code references the socket anymore (for example, the owning `TcpStream` is dropped or
    /// the owning future is canceled). A gracefully closed socket still has work to do (send/recv
    /// a `FIN`, complete `TIME-WAIT`, etc.); an aborted socket still has to send a `RST`. This vec
    /// owns sockets (via [`SocketHandle`]s) that are being stepped through the closing states until
    /// they reach the `CLOSED` state, when they're removed and the underlying [`Socket`][1] can be
    /// dropped.
    ///
    /// See also: [`Netstack::drain_tcp_closes`].
    ///
    /// [1]: smoltcp::socket::tcp::Socket
    ///
    /// A socket that makes no progress for a while is aborted (see [`socket_impl::tcp::ClosingSocket`]).
    pending_tcp_closes: Vec<socket_impl::tcp::ClosingSocket>,

    /// What the buffers of TCP connections take their memory from.
    tcp_memory: smoltcp::socket::tcp::BufferMemory,

    /// Sockets that are connecting for a caller, and until when they may.
    connecting: BTreeMap<smoltcp::iface::SocketHandle, socket_impl::tcp::Deadline>,

    /// If `true`, we've logged a warning that the length of `pending_tcp_closes` exceeds
    /// [`WARN_PENDING_CLOSES`]. This flag prevents us from spamming the logs on every netstack poll
    /// that we exceed the threshold.
    ///
    /// Must be reset to `false` every time `pending_tcp_closes.len()` drops below the threshold.
    excessive_pending_warned: bool,

    /// Active TCP listeners.
    ///
    /// These are registered here so that they can be polled to accept incoming connections
    /// without an explicit accept command: internally accepted connections are stored in
    /// a queue in the state, and the accept command just dequeues and returns the first
    /// ready one.
    tcp_listeners: BTreeMap<socket_impl::tcp::ListenerHandle, socket_impl::tcp::TcpListenerState>,
    next_tcp_listener_id: usize,
}

impl Netstack {
    /// Construct a netstack with the given config and starting instant.
    ///
    /// # Panics
    ///
    /// If `ns_config.loopback` is set and smoltcp's `iface-max-addr-count` (feature flag)
    /// is less than 2.
    pub fn new(ns_config: Config, now: smoltcp::time::Instant) -> Netstack {
        let config = smoltcp::iface::Config::new(HardwareAddress::Ip);

        let mut iface = smoltcp::iface::Interface::new(
            config,
            &mut NoopCapDev::with_caps(|caps| {
                caps.max_transmission_unit = ns_config.mtu;
            }),
            now,
        );

        if ns_config.loopback {
            iface.update_ip_addrs(|addrs| {
                if !set_loopback(addrs) {
                    panic!();
                }
            });
        }

        let (commands, channel, command_tx) = CommandQueue::new(ns_config.command_channel_capacity);
        let (returns, returned) = Returns::new(command_tx.downgrade());

        Netstack {
            iface,
            socket_set: smoltcp::iface::SocketSet::new(vec![]),
            commands,
            channel,
            _command_tx: command_tx,
            returns,
            returned,
            unread: Default::default(),
            dispatched: 0,
            tcp_memory: smoltcp::socket::tcp::BufferMemory::new(ns_config.tcp.buffer_memory),
            config: ns_config,
            blocked_commands: Default::default(),
            blocked_on_sockets: Default::default(),
            pending_tcp_closes: Default::default(),
            connecting: Default::default(),
            excessive_pending_warned: false,
            tcp_listeners: Default::default(),
            next_tcp_listener_id: 0,
        }
    }

    /// Report how many sockets there are, of any kind.
    ///
    /// A listener has one that waits for the next connection. Connections count from when they begin until they have
    /// ended, which can take a while after they were closed, even if nobody holds them anymore.
    pub fn socket_count(&self) -> usize {
        self.socket_set.iter().count()
    }

    /// Report how much memory the buffers of TCP connections have.
    pub fn tcp_memory(&self) -> TcpMemory {
        TcpMemory {
            used: self.tcp_memory.used(),
            limit: self.tcp_memory.limit(),
            dropped: self.tcp_memory.dropped(),
        }
    }

    /// Report the next time the netstack should be polled.
    pub fn poll_at(&mut self, now: smoltcp::time::Instant) -> Option<smoltcp::time::Instant> {
        let sockets = self.iface.poll_at(now, &self.socket_set);

        sockets.into_iter().chain(self.own_poll_at()).min()
    }

    /// When the netstack's own timers are due, which need no room in the device.
    fn own_poll_at(&self) -> Option<smoltcp::time::Instant> {
        // Memory may have come back after the commands were last tried.
        let memory = self
            .may_have_memory()
            .then_some(smoltcp::time::Instant::ZERO);
        let own = [self.next_tcp_abort(), self.next_connect_timeout(), memory];
        own.into_iter().flatten().min()
    }

    /// Report the amount of time until the netstack should next be polled.
    pub fn poll_delay(&mut self, now: smoltcp::time::Instant) -> Option<core::time::Duration> {
        Some(until(now, self.poll_at(now)?))
    }

    /// Report the amount of time until the netstack should next be polled with `dev`.
    ///
    /// That is [`Self::poll_delay`], except while `dev` has no room for a packet: what is due to be sent then waits for
    /// room and not for a time, so that the netstack isn't polled again and again meanwhile.
    pub fn poll_delay_on(
        &mut self,
        now: smoltcp::time::Instant,
        dev: &mut impl smoltcp::phy::Device,
    ) -> Option<core::time::Duration> {
        let sockets = self.iface.poll_at(now, &self.socket_set);
        let sockets = sockets.filter(|at| *at > now || dev.transmit(now).is_some());
        let at = sockets.into_iter().chain(self.own_poll_at()).min()?;
        Some(until(now, at))
    }

    /// Process all commands available in the command queue.
    #[tracing::instrument(skip_all)]
    pub fn process_cmds(&mut self) {
        while let Some(cmd) = self.commands.try_recv() {
            self.process_one_cmd(cmd);
        }
    }

    /// Synchronously block for a single command over the channel.
    #[tracing::instrument(skip_all, fields(?timeout))]
    pub fn wait_for_cmd_blocking(
        &mut self,
        timeout: Option<core::time::Duration>,
    ) -> Result<Request, flume::RecvTimeoutError> {
        if let Some(timeout) = timeout {
            self.commands.recv_timeout(timeout)
        } else {
            self.commands
                .recv()
                .map_err(|flume::RecvError::Disconnected| flume::RecvTimeoutError::Disconnected)
        }
    }

    /// Asynchronously wait for a single command over the channel.
    #[tracing::instrument(skip_all)]
    pub fn wait_for_cmd(&self) -> impl Future<Output = Option<Request>> + use<> {
        let commands = self.commands.clone();

        async move { commands.recv_async().await }
    }

    /// Set the IP addresses for this interface.
    ///
    /// Loopback addresses are automatically appended if indicated by [`Config::loopback`].
    ///
    /// The return value reports whether the operation was successful: if not, it was
    /// because there wasn't enough storage configured in smoltcp's feature flags for the
    /// number of submitted interface IPs.
    pub fn direct_set_ips(&mut self, ips: impl IntoIterator<Item = IpAddr>) -> bool {
        const fn full_prefix_len(is_ipv4: bool) -> u8 {
            if is_ipv4 { 32 } else { 128 }
        }

        let mut ok = true;

        self.iface.update_ip_addrs(|stored_ips| {
            stored_ips.clear();

            for ip in ips.into_iter() {
                let cidr = smoltcp::wire::IpCidr::new(ip.into(), full_prefix_len(ip.is_ipv4()));

                if stored_ips.push(cidr).is_err() {
                    ok = false;
                    break;
                }
            }

            if ok && self.config.loopback {
                ok = ok && set_loopback(stored_ips);
            }
        });

        ok
    }

    /// Process a single command.
    #[tracing::instrument(skip_all, fields(?command, ?handle))]
    pub fn process_one_cmd(
        &mut self,
        Request {
            command,
            handle,
            resp,
            complete_if_channel_dropped,
            permit: _,
        }: Request,
    ) {
        self.take_returned();

        if resp.is_disconnected() && !complete_if_channel_dropped {
            tracing::trace!("caller channel dropped, bail");

            // No one else knows the socket of a connection whose caller gave up on it.
            if let (Command::TcpStream(tcp::stream::Command::Connect { .. }), Some(handle)) =
                (&command, handle)
            {
                self.abort_tcp(handle);
            }

            return;
        }

        let listener = match &command {
            Command::TcpListen(tcp::listen::Command::Accept { handle }) => Some(*handle),
            _ => None,
        };
        let unread = handle.and_then(|handle| self.read_again(handle, &command));
        let (position, cmd_resp) = unread.unwrap_or_else(|| {
            self.dispatched += 1;
            ((self.dispatched, 0), self.dispatch(command, handle))
        });
        tracing::trace!(?cmd_resp, "command processed");

        match cmd_resp {
            Response::WouldBlock { command, handle } => {
                // A write that has sent its data only waits for its caller.
                let has_sent = matches!(
                    &command,
                    Command::TcpStream(tcp::stream::Command::Write { buf }) if buf.is_empty()
                );
                self.block(Request {
                    command,
                    handle,
                    resp,
                    complete_if_channel_dropped: complete_if_channel_dropped && !has_sent,
                    permit: None,
                });
            }
            response => {
                if let Response::Error(e) = &response {
                    tracing::debug!(error = %e, "command error");
                }

                let answer = Answer {
                    response,
                    handle,
                    listener,
                    position,
                };
                if resp.send(Reply::new(answer, self.returns.clone())).is_err() {
                    tracing::debug!("response channel closed");
                }
            }
        }
    }

    fn dispatch(
        &mut self,
        command: Command,
        handle: Option<smoltcp::iface::SocketHandle>,
    ) -> Response {
        match command {
            Command::StackControl(cmd) => self.process_stack_control(cmd),
            Command::Udp(udp) => self.process_udp(udp, handle),
            Command::TcpStream(tcp) => self.process_tcp_stream(tcp, handle),
            Command::TcpListen(listen) => self.process_tcp_listen(listen, handle),
            Command::Raw(raw) => self.process_raw(raw, handle),
            Command::Wake => Response::Ok,
        }
    }

    /// Poll the lower device to send and receive packets, and attempt to complete any
    /// blocked socket commands.
    ///
    /// Returns whether there were any updates to socket state.
    #[tracing::instrument(skip_all, fields(%now))]
    pub fn poll_device_io(
        &mut self,
        now: smoltcp::time::Instant,
        dev: &mut impl smoltcp::phy::Device,
    ) -> bool {
        use smoltcp::iface::{PollIngressSingleResult, PollResult};

        // Goal of this function: complete all _synchronously_ available work given what is queued
        // in the underlying device and the netstack state. It may be a long time until this
        // function is called again, so leaving any available work for the next iteration could
        // potentially stall out sockets with I/O in flight until the next poll.
        //
        // It requires a bit of care to determine when it's possible that the netstack made
        // progress and should try to communicate with the lower dev. Specifically, while (as of
        // smoltcp 0.12) packet egress does not itself perform loopback (outgoing packets are always
        // emitted to the underlying device, even if the address belongs to this node or a route
        // points back at us), it's possible that `dev` could synchronously perform loopback after
        // egressing packets, i.e. they would immediately (synchronously) become available for
        // ingress again. This means that after we perform egress and any sockets make progress, we
        // need to try ingress. And after any ingress, TCP state machines may have (synchronously)
        // made progress and want to emit packets -- hence, we need to poll egress again.
        //
        // This is why this function is structured as a loop: we need to keep polling until both
        // ingress and egress report that they are done and no sockets have changed state.
        // Only sockets that may have something to do are looked at for that.

        let mut changed = false;

        self.end_late_connects(now);
        self.drain_tcp_closes(now);
        self.pump_waiters();

        'outer: loop {
            let mut changed_this_iter = false;

            let span_ingress = tracing::trace_span!("ingress");

            span_ingress.in_scope(|| {
                loop {
                    match self
                        .iface
                        .poll_ingress_single(now, dev, &mut self.socket_set)
                    {
                        PollIngressSingleResult::None => {
                            break;
                        }
                        PollIngressSingleResult::PacketProcessed => {}
                        PollIngressSingleResult::SocketStateChanged => {
                            changed = true;
                            changed_this_iter = true;
                            self.pump_tcp_accept();

                            tracing::trace!("socket state changed");
                        }
                    }
                }
            });

            if changed_this_iter {
                // TODO(npry): need to validate through more thorough inspection of smoltcp
                //  source, but I don't _think_ the below comment is true: since receive()
                //  provides a TxToken, TCP devices should actually not need to be pumped. We
                //  may still want to call pump_blocked_commands to ready receives. Leaving
                //  this in for now as a conservative measure to ensure correctness, even if
                //  it costs a bit of performance.

                // Ingress can cause egress: TCP state machines may have advanced and want to send
                // packets now.
                //
                // Also unblocks any sockets that were waiting for a recv.
                self.pump_waiters();
            }

            let _span = tracing::trace_span!("egress").entered();

            self.socket_set.on_memory_use(&self.tcp_memory);
            match self.iface.poll_egress(now, dev, &mut self.socket_set) {
                PollResult::SocketStateChanged => {
                    changed = true;
                    tracing::trace!("socket state changed");

                    // Egress may have opened capacity in packet buffers for
                    // e.g. pending TCP or UDP sends, which we may be able to complete + send now.
                    //
                    // Need to fall through to the top of the loop in this case to ensure that
                    // if the underlying device synchronously looped back any packets, they're
                    // ingressed and processed by any waiting sockets.
                    self.pump_waiters();
                }
                PollResult::None => break 'outer,
            }
        }

        // NOTE (dylan): changed is only set if one or more sockets sent or received packets. This
        //      means state transitions that don't involve packets, such as TIME_WAIT->CLOSED,
        //      won't cause drain_tcp_closes() to be called. This could lead to the
        //      pending_tcp_closes buffer filling up with CLOSED sockets that never get removed:
        //      for example, if a bunch of sockets communicate, enter TIME_WAIT, and no other
        //      packets are sent/received to trigger a drain. The alternatives are to
        //      unconditionally call drain_tcp_closes(), which would force a walk of
        //      pending_tcp_closes on every poll, or a background garbage collection task that
        //      calls drain_tcp_closes() on a timer. I'm not convinced this is a real-world problem,
        //      so I'm punting for now but calling it out.
        if changed {
            self.drain_tcp_closes(now);
        }

        changed
    }

    /// Poll the device for all synchronously-available packets and process them.
    ///
    /// The return value indicates whether packets were consumed and if sockets made
    /// progress:
    ///
    /// - `Poll::Pending`: no packets were processed because we were waiting for them to
    ///   arrive from `dev.
    /// - `Poll::Ready(false)`: we received packets but socket state did not make progress
    /// - `Poll::Ready(true)`: we received packets and socket state _did_ make progress
    ///
    /// When this function returns, it is guaranteed that all packets currently available to
    /// receive from `dev` have been processed.
    #[tracing::instrument(skip_all, fields(%now), ret, level = "trace")]
    pub fn poll_device_ingress_async(
        &mut self,
        cx: &mut core::task::Context<'_>,
        now: smoltcp::time::Instant,
        mut dev: Pin<&mut (impl AsyncWakeDevice + smoltcp::phy::Device + Unpin)>,
    ) -> Poll<bool> {
        let mut changed = false;
        let mut polled_successfully = false;

        loop {
            match dev.as_mut().poll_rx(cx) {
                Poll::Ready(()) => {
                    polled_successfully = true;
                }
                Poll::Pending => {
                    // If we get a pending now but we have already polled successfully, don't return
                    // pending (we need to report that we made progress).
                    return if polled_successfully {
                        Poll::Ready(changed)
                    } else {
                        Poll::Pending
                    };
                }
            }

            let _span = tracing::trace_span!("poll_ingress_single").entered();
            match self
                .iface
                .poll_ingress_single(now, dev.as_mut().get_mut(), &mut self.socket_set)
            {
                PollIngressSingleResult::None => {
                    break;
                }
                PollIngressSingleResult::PacketProcessed => {}
                PollIngressSingleResult::SocketStateChanged => {
                    changed = true;
                    self.pump_tcp_accept();
                    tracing::trace!("socket state changed");
                }
            }
        }

        if changed {
            // TODO(npry): need to validate through more thorough inspection of smoltcp
            //  source, but I don't _think_ the below comment is true: since receive()
            //  provides a TxToken, TCP devices should actually not need to be pumped. We may
            //  still want to call pump_blocked_commands to ready receives. Leaving this in
            //  for now as a conservative measure to ensure correctness, even if it costs a
            //  bit of performance.

            // Ingress can cause egress: TCP state machines may have advanced and want to send
            // packets now.
            //
            // Also unblocks any sockets that were waiting for a recv.
            self.pump_waiters();
        }

        Poll::Ready(changed)
    }

    /// Send all packets the netstack wants to transmit on the network.
    ///
    /// Returns:
    ///
    /// - `Poll::Pending` if _no_ packets could be sent because `dev` wasn't ready (if
    ///   [`AsyncWakeDevice::poll_tx`] returns `Poll::Pending`)
    /// - `Poll::Ready(false)` if `dev` was ready but no packets needed to be sent
    /// - `Poll::Ready(true)` if `dev` was ready and packets were sent
    #[tracing::instrument(skip_all, fields(%now), ret, level = "trace")]
    pub fn poll_device_egress_async(
        &mut self,
        cx: &mut core::task::Context<'_>,
        now: smoltcp::time::Instant,
        mut dev: Pin<&mut (impl AsyncWakeDevice + smoltcp::phy::Device + Unpin)>,
    ) -> Poll<bool> {
        core::task::ready!(dev.as_mut().poll_tx(cx));
        self.socket_set.on_memory_use(&self.tcp_memory);

        match self
            .iface
            .poll_egress(now, dev.as_mut().get_mut(), &mut self.socket_set)
        {
            PollResult::SocketStateChanged => {
                tracing::trace!("socket state changed");

                // Egress may have opened capacity in packet buffers for
                // e.g. pending TCP or UDP sends, which we may be able to complete + send now.
                self.pump_waiters();

                Poll::Ready(true)
            }
            // A socket may have given back memory without a packet, and whoever waits for this one has set its timer
            // before that.
            PollResult::None if self.may_have_memory() => {
                self.pump_waiters();
                Poll::Ready(true)
            }
            PollResult::None => Poll::Ready(false),
        }
    }

    /// Attempt to make progress on internal state that is blocking on I/O.
    ///
    /// Calls [`Netstack::pump_blocked_commands`] and [`Netstack::pump_tcp_accept`].
    #[tracing::instrument(skip_all, level = "trace")]
    fn pump_waiters(&mut self) {
        self.take_returned();

        // Pump accept first, then commands: blocked commands will have tried to run once, so they
        // will have created any listeners already (i.e. they can't affect the TCP accept loop).
        // Accepts however can unblock waiting commands.
        self.pump_tcp_accept();
        self.pump_blocked_commands();
    }

    /// Attempt to send and receive packets on `dev`.
    ///
    /// The future becomes ready when `dev` sends or receives packets on the network. All
    /// synchronously-available network I/O is always performed.
    ///
    /// Assumes that alarms are handled separately. `clock` is asked for the time whenever the future
    /// is polled, as a packet can come long after it was made.
    pub fn wait_io_async<'stack, 'dev, D, C>(
        &'stack mut self,
        clock: C,
        dev: &'dev mut D,
    ) -> IoPoller<'stack, 'dev, D, C>
    where
        D: AsyncWakeDevice + smoltcp::phy::Device + Unpin,
        C: FnMut() -> smoltcp::time::Instant + Unpin,
    {
        IoPoller {
            stack: self,
            clock,
            egress_done: false,
            dev: Pin::new(dev),
        }
    }
}

/// A future that becomes ready when the contained `smoltcp::phy::Device` sends or receives
/// packets on the network.
///
/// The future always completes _all_ synchronously-available network I/O, i.e. it polls
/// until `dev.poll_rx` and `dev.poll_tx` return `Poll::Pending`, and/or until the netstack
/// reports that there are no more packets to be sent.
///
/// # Cancel safety
///
/// This future is completely cancel-safe.
pub struct IoPoller<'stack, 'dev, D, C> {
    stack: &'stack mut Netstack,
    /// Whether egress has returned `Poll::Ready(false)`, indicating that it is not waiting
    /// for transmit capacity in `dev` but just has no more work to do with
    /// currently-available data.
    ///
    /// This state should not change with repeated calls to `poll` because socket commands
    /// are the only reason `smoltcp` calls `dev.transmit()`, and we don't expect any new
    /// commands to be processed while this future is being `poll`ed.
    ///
    /// We don't store a similar flag for ingress because ingress readiness is controlled
    /// by the network: if new packets arrive between calls to `poll`, `poll_ingress` may
    /// return `Poll::Ready(true)` where it had previously returned `Poll::Ready(false)`.
    ///
    /// By contrast, while send capacity may become available in the future
    /// (`Poll::Pending` -> `Poll::Ready(_)`), having _things to send_ (`Poll::Ready(true)`)
    /// will not arise from a `Poll::Ready(false)` state without commands being processed.
    egress_done: bool,

    /// Tells the time each time this future is polled.
    ///
    /// Alarms (e.g. for TCP retransmit) must be set externally.
    clock: C,

    dev: Pin<&'dev mut D>,
}

impl<D, C> Future for IoPoller<'_, '_, D, C>
where
    D: AsyncWakeDevice + smoltcp::phy::Device + Unpin,
    C: FnMut() -> smoltcp::time::Instant + Unpin,
{
    type Output = ();

    #[tracing::instrument(skip_all, ret, level = "trace")]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // Logic here: future resolves when _either_ egress or ingress has made progress.
        // If neither makes forward progress (either because pending or nothing to do), return
        // pending.

        let Self {
            clock,
            stack,
            dev,
            egress_done,
            ..
        } = self.get_mut();

        // With the time at which the wait began, a new connection would seem to have been silent
        // ever since, and be reset for it.
        let now = clock();

        stack.end_late_connects(now);
        stack.drain_tcp_closes(now);
        stack.pump_waiters();

        let mut ingress_pending = false;
        let mut egress_pending = false;
        let mut progress_made = false;

        while !(ingress_pending && (*egress_done || egress_pending)) {
            tracing::trace_span!("poll_loop", ingress_pending, egress_done, egress_pending);

            if !ingress_pending {
                match stack.poll_device_ingress_async(cx, now, dev.as_mut()) {
                    // `dev` doesn't have any packets to receive
                    Poll::Pending => ingress_pending = true,
                    // `dev` received packets but no sockets made progress. This means that
                    // `dev` is completely drained, so polling ingress again should return
                    // `Poll::Pending`.
                    Poll::Ready(false) => {
                        ingress_pending = true;
                        egress_pending = false;
                    }
                    // We received packets and socket state was updated as a result. Reset
                    // egress_pending as well to cover the possibility that successful receives
                    // made transmit capacity available (loopback case).
                    Poll::Ready(true) => {
                        ingress_pending = false;
                        egress_pending = false;
                        progress_made = true;
                    }
                }
            }

            if !(*egress_done || egress_pending) {
                match stack.poll_device_egress_async(cx, now, dev.as_mut()) {
                    // `dev` isn't ready to accept transmits, don't bother trying egress again this
                    // poll.
                    Poll::Pending => egress_pending = true,
                    // Not blocked, we just have no packets to send. Don't bother polling egress
                    // again, we should not be able to make progress.
                    Poll::Ready(false) => {
                        *egress_done = true;
                        egress_pending = false;
                    }
                    // We successfully sent packet(s). Reset ingress_pending as well to cover
                    // possibility of synchronous loopback.
                    Poll::Ready(true) => {
                        egress_pending = false;
                        ingress_pending = false;
                        progress_made = true;
                    }
                }
            }
        }

        if progress_made {
            // See note in poll_device_io() about calling drain_tcp_closes() only when packets are
            // sent/received.
            stack.drain_tcp_closes(now);
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

/// How long it is from `now` until `at`, or zero if that has passed.
fn until(now: smoltcp::time::Instant, at: smoltcp::time::Instant) -> core::time::Duration {
    if at > now {
        (at - now).into()
    } else {
        core::time::Duration::ZERO
    }
}

fn set_loopback<const N: usize>(ips: &mut heapless::Vec<smoltcp::wire::IpCidr, N>) -> bool {
    if ips.capacity() < 2 {
        return false;
    }

    if ips
        .push(smoltcp::wire::IpCidr::new(IpAddress::v4(127, 0, 0, 1), 8))
        .is_err()
    {
        return false;
    }

    if ips
        .push(smoltcp::wire::IpCidr::new(
            IpAddress::v6(0, 0, 0, 0, 0, 0, 0, 1),
            128,
        ))
        .is_err()
    {
        return false;
    }

    true
}

#[cfg(test)]
mod tests {
    use std::{boxed::Box, vec::Vec};

    use futures_util::FutureExt;

    use super::*;
    use crate::netsock::CreateSocket;

    /// A packet for one socket costs nothing for the others, however many wait for theirs.
    #[test]
    fn only_a_socket_that_changed_is_looked_at() {
        let config = Config {
            loopback: true,
            command_channel_capacity: None,
            ..Default::default()
        };
        let mut stack = Netstack::new(config, smoltcp::time::Instant::ZERO);
        let channel = stack.command_channel();
        let sockets: Vec<_> = (1..=1000)
            .map(|port| {
                let mut bind = Box::pin(channel.udp_bind(([127, 0, 0, 1], port).into()));
                assert!((&mut bind).now_or_never().is_none());
                stack.process_cmds();
                bind.now_or_never().expect("it answers").unwrap()
            })
            .collect();
        let mut reads: Vec<_> = sockets
            .iter()
            .map(|socket| Box::pin(socket.recv_from_bytes()))
            .collect();
        for read in &mut reads {
            assert!(read.now_or_never().is_none());
        }
        let mut dev = smoltcp::phy::Loopback::new(smoltcp::phy::Medium::Ip);
        stack.process_cmds();
        stack.poll_device_io(smoltcp::time::Instant::ZERO, &mut dev);

        let before = stack.dispatched;
        for (index, read) in reads.iter_mut().enumerate().step_by(100) {
            let mut send = Box::pin(sockets[0].send_to(sockets[index].local_addr(), b"hello"));
            assert!((&mut send).now_or_never().is_none());
            stack.process_cmds();
            stack.poll_device_io(smoltcp::time::Instant::ZERO, &mut dev);
            send.now_or_never().expect("it is sent").unwrap();
            assert_eq!(
                read.now_or_never().expect("it is there").unwrap().1,
                "hello"
            );
        }
        let commands = stack.dispatched - before;
        assert!(commands <= 3 * 10, "{commands} commands for 10 datagrams");
    }
}
