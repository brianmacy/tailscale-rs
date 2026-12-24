//! Helpers to simplify sending requests.

use smoltcp::iface::SocketHandle;

use crate::{
    netcore,
    netcore::{
        Error,
        command::{Channel, Command, Response},
    },
};

/// An error signifying that the remote end of the channel has closed.
#[derive(Debug, thiserror::Error, Clone, Copy, Eq, PartialEq)]
#[error("the remote end of the channel has closed")]
pub struct ChannelClosedError;

impl From<ChannelClosedError> for Error {
    fn from(_: ChannelClosedError) -> Self {
        Error::Internal(netcore::InternalErrorKind::InternalChannelClosed)
    }
}

#[cfg(feature = "std")]
impl From<ChannelClosedError> for std::io::Error {
    fn from(_: ChannelClosedError) -> Self {
        std::io::ErrorKind::BrokenPipe.into()
    }
}

/// Synchronously make a request over the given command channel.
///
/// Blocks on command submission and on receipt of a [`Response`].
pub fn request_blocking(
    channel: &Channel,
    handle: Option<SocketHandle>,
    command: impl Into<Command>,
) -> Result<Response, ChannelClosedError> {
    // wrapper to minimize monomorphization impact
    fn _request_blocking(
        channel: &Channel,
        handle: Option<SocketHandle>,
        command: Command,
    ) -> Result<Response, ChannelClosedError> {
        let has_permit = match &channel.permits {
            Some(permits) => permits.send(()).is_ok(),
            None => false,
        };
        let answer = channel.submit(handle, command, false, has_permit)?;
        let reply = answer.recv().map_err(|_| ChannelClosedError)?;
        Ok(reply.take())
    }

    _request_blocking(channel, handle, command.into())
}

/// Make a request over the given command channel.
///
/// Waits for command submission and the receipt of a [`Response`]. If the future is dropped before it is ready, the
/// response isn't lost: received data stays for the next request, and a socket that was opened is closed.
pub fn request<C: Into<Command>>(
    channel: &Channel,
    handle: Option<SocketHandle>,
    command: C,
) -> impl Future<Output = Result<Response, Error>> + Send + use<C> {
    // wrapper to minimize monomorphization impact
    async fn _request(
        channel: Channel,
        handle: Option<SocketHandle>,
        command: Command,
    ) -> Result<Response, Error> {
        let has_permit = match &channel.permits {
            Some(permits) => permits.send_async(()).await.is_ok(),
            None => false,
        };
        let answer = channel.submit(handle, command, false, has_permit)?;
        Ok(answer.recv_async().await?.take())
    }

    _request(channel.clone(), handle, command.into())
}

/// Send a request without blocking on the response.
///
/// Unlike [`request`] and [`request_blocking`], this will always be driven to completion
/// by the netstack polling logic even though the sender end of the request channel is
/// dropped. It also doesn't wait for a place in the command queue, however many commands are in it.
///
/// Returns an error only if the request can't be sent.
///
/// Mainly intended for use in [`Drop`] implementations, as they can't be `async`
/// and it would be frequently be surprising if they blocked the calling thread.
pub fn request_nonblocking(
    channel: &Channel,
    handle: Option<SocketHandle>,
    command: impl Into<Command>,
) -> Result<(), ChannelClosedError> {
    channel.submit(handle, command.into(), true, false)?;
    Ok(())
}

/// Send a request as [`request_nonblocking`] does, and return a future of the response.
///
/// The caller has to limit how many of these are on their way.
#[cfg(any(feature = "tokio", feature = "futures-io"))]
pub(crate) fn request_now<C: Into<Command>>(
    channel: &Channel,
    handle: Option<SocketHandle>,
    command: C,
) -> impl Future<Output = Result<Response, Error>> + Send + use<C> {
    let answer = channel.submit(handle, command.into(), true, false);
    async move { Ok(answer?.recv_async().await?.take()) }
}
