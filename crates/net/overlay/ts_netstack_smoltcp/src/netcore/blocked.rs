use alloc::{
    collections::{BTreeMap, VecDeque},
    sync::Arc,
    task::Wake,
    vec::Vec,
};
use core::task::Waker;

use smoltcp::{
    iface::SocketHandle,
    socket::{raw as raw_socket, tcp as tcp_socket, udp as udp_socket},
};

use super::{Command, Netstack, Request, raw, tcp, udp};

/// The commands that wait until their socket has data, or room for some.
///
/// Each is tried again only once its socket has changed, so those of idle sockets cost nothing.
pub(super) struct BlockedOnSockets {
    sockets: BTreeMap<SocketHandle, Blocked>,
    /// Where the sockets that changed are told, and where they arrive.
    changed_tx: flume::Sender<SocketHandle>,
    changed: flume::Receiver<SocketHandle>,
    /// Those whose writes found no memory, the longest waiting first.
    without_memory: Vec<SocketHandle>,
    /// [`BufferMemory::returns`](tcp_socket::BufferMemory::returns) when the first of them was tried.
    returns: usize,
}

struct Blocked {
    /// Tells that the socket has changed.
    waker: Waker,
    commands: VecDeque<Request>,
    /// Whether it is among those without memory.
    without_memory: bool,
}

struct SocketWaker {
    handle: SocketHandle,
    changed: flume::Sender<SocketHandle>,
}

impl Wake for SocketWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        // Without a netstack, nothing waits.
        self.changed.send(self.handle).ok();
    }
}

impl Default for BlockedOnSockets {
    fn default() -> Self {
        let (changed_tx, changed) = flume::unbounded();
        Self {
            sockets: BTreeMap::new(),
            changed_tx,
            changed,
            without_memory: Vec::new(),
            returns: 0,
        }
    }
}

impl BlockedOnSockets {
    /// Has the socket's commands tried again.
    pub fn changed(&self, handle: SocketHandle) {
        self.changed_tx.send(handle).ok();
    }

    /// Forgets the commands of a socket that is gone.
    pub fn remove(&mut self, handle: SocketHandle) {
        self.sockets.remove(&handle);
    }

    /// Adds a command, and returns what wakes it.
    fn push(&mut self, handle: SocketHandle, request: Request) -> &Waker {
        let blocked = self.sockets.entry(handle).or_insert_with(|| Blocked {
            waker: Waker::from(Arc::new(SocketWaker {
                handle,
                changed: self.changed_tx.clone(),
            })),
            commands: VecDeque::new(),
            without_memory: false,
        });
        // An idle socket may have many callers that gave up, one after another.
        blocked
            .commands
            .retain(|it| it.complete_if_channel_dropped || !it.resp.is_disconnected());
        blocked.commands.push_back(request);
        &blocked.waker
    }

    /// Has the socket's commands tried again once others give memory back, which its waker doesn't tell. They have done
    /// so `returns` times.
    fn wait_for_memory(&mut self, handle: SocketHandle, returns: usize) {
        let Some(blocked) = self.sockets.get_mut(&handle) else {
            return;
        };
        if self.without_memory.is_empty() {
            self.returns = returns;
        }
        if !core::mem::replace(&mut blocked.without_memory, true) {
            self.without_memory.push(handle);
        }
    }

    /// Whether memory came back that a command waits for.
    pub fn may_have_memory(&self, returns: usize) -> bool {
        !self.without_memory.is_empty() && self.returns != returns
    }

    /// Has the commands tried again that wait for memory.
    fn memory_came_back(&mut self) {
        for handle in core::mem::take(&mut self.without_memory) {
            if let Some(blocked) = self.sockets.get_mut(&handle) {
                blocked.without_memory = false;
                self.changed_tx.send(handle).ok();
            }
        }
    }

    /// How many commands wait for the socket.
    fn waiting(&self, handle: SocketHandle) -> usize {
        let blocked = self.sockets.get(&handle);
        blocked.map_or(0, |blocked| blocked.commands.len())
    }

    fn pop(&mut self, handle: SocketHandle) -> Option<Request> {
        self.sockets.get_mut(&handle)?.commands.pop_front()
    }
}

impl Netstack {
    /// Keeps a command that can't be completed yet, to try it again later.
    pub(super) fn block(&mut self, request: Request) {
        let handle = match (request.handle, &request.command) {
            // There are few of these, and what they wait for isn't their socket alone.
            (_, Command::TcpStream(tcp::stream::Command::Connect { .. })) | (None, _) => {
                self.blocked_commands.push_back(request);
                return;
            }
            (Some(handle), _) => handle,
        };

        macro_rules! wake_with {
            ($socket:ty, $receives:expr) => {{
                let receives = $receives;
                let waker = self.blocked_on_sockets.push(handle, request);
                let socket = self.socket_set.get_mut::<$socket>(handle);
                if receives {
                    socket.register_recv_waker(waker);
                } else {
                    socket.register_send_waker(waker);
                }
            }};
        }
        match &request.command {
            Command::TcpStream(command) => {
                let receives = matches!(command, tcp::stream::Command::Recv { .. });
                wake_with!(tcp_socket::Socket, receives);
                let socket = self.socket_set.get::<tcp_socket::Socket>(handle);
                if !receives && socket.waits_for_memory() {
                    let returns = self.tcp_memory.returns();
                    self.blocked_on_sockets.wait_for_memory(handle, returns);
                }
            }
            Command::Udp(command) => {
                wake_with!(
                    udp_socket::Socket,
                    matches!(
                        command,
                        udp::Command::Recv { .. } | udp::Command::RecvMany { .. }
                    )
                )
            }
            Command::Raw(command) => {
                wake_with!(
                    raw_socket::Socket,
                    matches!(command, raw::Command::Recv { .. })
                )
            }
            Command::TcpListen(_) | Command::StackControl(_) | Command::Wake => {
                self.blocked_commands.push_back(request);
            }
        }
    }

    /// Tries the commands again that wait for a socket that has changed, and all that wait for something else.
    /// Those that still have to wait are kept in their order.
    #[tracing::instrument(skip_all, level = "trace")]
    pub(super) fn pump_blocked_commands(&mut self) {
        // Each that still has to wait goes to the back, so this sees each of them once.
        for _ in 0..self.blocked_commands.len() {
            let Some(request) = self.blocked_commands.pop_front() else {
                break;
            };
            self.process_one_cmd(request);
        }

        if self.may_have_memory() {
            self.blocked_on_sockets.memory_came_back();
        }
        while let Ok(handle) = self.blocked_on_sockets.changed.try_recv() {
            self.pump_socket(handle);
        }
    }

    /// Whether a command waits for memory and some came back.
    pub(super) fn may_have_memory(&self) -> bool {
        self.blocked_on_sockets
            .may_have_memory(self.tcp_memory.returns())
    }

    fn pump_socket(&mut self, handle: SocketHandle) {
        // Datagrams of a batch that found room go behind all others, which would otherwise get none until all of the
        // batch has been sent.
        let mut progressed = VecDeque::new();
        for _ in 0..self.blocked_on_sockets.waiting(handle) {
            // A socket that came back may have taken its commands along.
            let Some(request) = self.blocked_on_sockets.pop(handle) else {
                break;
            };
            let before = batch_left(&request);
            let waiting = self.blocked_on_sockets.waiting(handle);
            self.process_one_cmd(request);

            let Some(blocked) = self.blocked_on_sockets.sockets.get_mut(&handle) else {
                break;
            };
            if blocked.commands.len() > waiting
                && blocked.commands.back().and_then(batch_left) < before
            {
                progressed.extend(blocked.commands.pop_back());
            }
        }
        if let Some(blocked) = self.blocked_on_sockets.sockets.get_mut(&handle) {
            blocked.commands.append(&mut progressed);
        }
    }
}

/// How much of a batch of datagrams still waits for room, if the request is to send one.
fn batch_left(request: &Request) -> Option<usize> {
    match &request.command {
        Command::Udp(udp::Command::SendMany { buf, .. }) => Some(buf.len()),
        _ => None,
    }
}
