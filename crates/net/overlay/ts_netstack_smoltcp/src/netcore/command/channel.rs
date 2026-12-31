use core::borrow::Borrow;

use smoltcp::iface::SocketHandle;

use super::{
    permits::{Permit, Permits},
    reply::Reply,
};
use crate::{
    netcore,
    netcore::{ChannelClosedError, Command, Error, Netstack, Response, command::Request},
};

/// Channel type through which commands to the netstack flow.
// NOTE(npry): command channels are weak because the netstack holds a strong sender handle
// internally, as flume doesn't support cloning out senders from just a receiver. If this
// ever fails to upgrade, it means that the netstack we're talking to has been dropped, which is
// pretty error-shaped (the commands you submit over the channel will never complete). Maintaining
// this as a weak channel forces callers to handle the upgrade-failure case.
#[derive(Clone)]
pub struct Channel {
    /// Unbounded, so that a socket can always be closed.
    commands: flume::WeakSender<Request>,
    /// Bounds the number of all other commands in the queue: each has a permit until the netstack takes it out. If the
    /// netstack is gone, so are the commands in the queue, and those who wait get their permits one after the other.
    pub(super) permits: Option<Permits>,
}

impl Channel {
    /// Whether the netstack is gone, so that every request fails.
    pub fn is_closed(&self) -> bool {
        self.commands.upgrade().is_none()
    }

    /// Puts a request in the queue. The response arrives at the returned end.
    pub(super) fn submit(
        &self,
        handle: Option<SocketHandle>,
        command: Command,
        complete_if_channel_dropped: bool,
        permit: Option<Permit>,
    ) -> Result<flume::Receiver<Reply>, ChannelClosedError> {
        let (resp, answer) = flume::bounded(1);
        let commands = self.commands.upgrade().ok_or(ChannelClosedError)?;
        let request = Request {
            handle,
            command,
            resp,
            complete_if_channel_dropped,
            permit,
        };
        commands.send(request).map_err(|_| ChannelClosedError)?;
        Ok(answer)
    }
}

/// The netstack's end of a [`Channel`].
#[derive(Clone)]
pub(crate) struct CommandQueue {
    commands: flume::Receiver<Request>,
}

impl CommandQueue {
    /// Creates a queue for up to `capacity` commands, and its other end. The channel is closed once the returned
    /// sender is dropped.
    pub fn new(capacity: Option<usize>) -> (Self, Channel, flume::Sender<Request>) {
        let (tx, commands) = flume::unbounded();
        let channel = Channel {
            commands: tx.downgrade(),
            permits: capacity.map(|limit| Permits::new(limit.max(1))),
        };
        (Self { commands }, channel, tx)
    }

    /// Gives the permit of a command that was taken out to another one.
    fn release(mut request: Request) -> Request {
        request.permit = None;
        request
    }

    pub fn len(&self) -> usize {
        self.commands.len()
    }

    pub fn try_recv(&self) -> Option<Request> {
        Some(Self::release(self.commands.try_recv().ok()?))
    }

    pub async fn recv_async(&self) -> Option<Request> {
        Some(Self::release(self.commands.recv_async().await.ok()?))
    }

    pub fn recv(&self) -> Result<Request, flume::RecvError> {
        Ok(Self::release(self.commands.recv()?))
    }

    pub fn recv_timeout(
        &self,
        timeout: core::time::Duration,
    ) -> Result<Request, flume::RecvTimeoutError> {
        Ok(Self::release(self.commands.recv_timeout(timeout)?))
    }
}

/// Helper methods for types that can provide a [`Channel`].
pub trait HasChannel {
    /// Retrieve a [`Channel`] borrow.
    ///
    /// This is the only required method for this trait.
    fn borrow_channel(&self) -> impl Borrow<Channel> + Send;

    /// Clone a new command channel.
    fn command_channel(&self) -> Channel {
        self.borrow_channel().borrow().clone()
    }

    /// Send a request through the channel.
    ///
    /// Convenience wrapper around [`request_blocking`][netcore::request_blocking].
    fn request_blocking(
        &self,
        handle: Option<SocketHandle>,
        command: impl Into<Command>,
    ) -> Result<Response, ChannelClosedError> {
        netcore::request_blocking(self.borrow_channel().borrow(), handle, command)
    }

    /// Asynchronously send a request through the channel.
    ///
    /// Convenience wrapper around [`request`][netcore::request].
    fn request(
        &self,
        handle: Option<SocketHandle>,
        command: impl Into<Command>,
    ) -> impl Future<Output = Result<Response, Error>> + Send {
        netcore::request(self.borrow_channel().borrow(), handle, command)
    }

    /// Send a nonblocking request, discarding any response.
    ///
    /// Unlike [`HasChannel::request`] and [`HasChannel::request_blocking`], this will
    /// always be driven to completion by the netstack polling logic even though the sender
    /// end of the request channel is dropped.
    ///
    /// This is mainly intended for use in [`Drop`] implementations, as they can't be `async`
    /// and it would be frequently be surprising if they blocked the calling thread.
    ///
    /// Convenience wrapper around [`request_nonblocking`][netcore::request_nonblocking].
    fn request_nonblocking(
        &self,
        handle: Option<SocketHandle>,
        command: impl Into<Command>,
    ) -> Result<(), ChannelClosedError> {
        netcore::request_nonblocking(self.borrow_channel().borrow(), handle, command)
    }
}

impl HasChannel for Netstack {
    fn borrow_channel(&self) -> impl Borrow<Channel> + Send {
        &self.channel
    }
}

impl HasChannel for Channel {
    fn borrow_channel(&self) -> impl Borrow<Channel> + Send {
        self
    }
}

impl<T> HasChannel for &T
where
    T: HasChannel,
{
    fn borrow_channel(&self) -> impl Borrow<Channel> + Send {
        (**self).borrow_channel()
    }
}

impl<T> HasChannel for &mut T
where
    T: HasChannel,
{
    fn borrow_channel(&self) -> impl Borrow<Channel> + Send {
        (**self).borrow_channel()
    }
}
