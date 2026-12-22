use std::{
    collections::HashMap,
    marker::PhantomData,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use russh::{
    Channel, ChannelId, ChannelOpenFailure, Pty, Sig,
    server::{Auth, ChannelOpenHandle, Handle, Msg, Session},
};
use tokio::{
    sync::{mpsc, mpsc::UnboundedSender},
    task::JoinSet,
};

use crate::{Device, ssh::TailnetServer};

type Request = (ChannelId, ChannelEvent);

/// How many channels one connection may have open at once. Each has a task and a queue.
const MAX_CHANNELS: usize = 16;

/// How much a channel's events may take up while its handler hasn't handled them yet: data counts
/// with its length, every event with [`EVENT_OVERHEAD`]. A peer that sends more, such as a flood of
/// window changes, has the channel closed, so that it can't make the process run out of memory (as
/// Go's Tailscale SSH could, TS-2026-015).
const MAX_QUEUED: usize = 1 << 20;

/// What an event costs in [`MAX_QUEUED`], besides its data.
const EVENT_OVERHEAD: usize = 64;

/// Handler for a channel session.
pub trait ChannelHandler: Sized {
    /// Error this handler produces.
    type Error: Into<std::io::Error> + std::error::Error;

    /// Construct a new per-channel handler.
    fn new(
        handle: tokio::runtime::Handle,
        channel_id: ChannelId,
        session: Handle,
        dev: Device,
    ) -> Result<Self, Self::Error>;

    /// Handle an event from the channel.
    fn handle_event(
        &mut self,
        event: &ChannelEvent,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
}

/// Implementation of [`russh::server::Handler`] which provides per-channel session
/// handlers using a parametric [`ChannelHandler`].
///
/// Primary motivation is to support custom console or TUI sessions over tailnet SSH
/// connections.
///
/// # Authentication and authorization
///
/// **WARNING**: [`ChannelServer`] currently does _no_ authentication or authorization checks
/// internally. It is still protected by the policy file's network-layer rules, but it does
/// not currently support the `ssh` policy block or application capabilities.
pub struct ChannelServer<H> {
    channel_state: HashMap<ChannelId, ChannelState>,
    remote: SocketAddr,
    dev: Device,
    _handler: PhantomSend<H>,
}

struct PhantomSend<H>(PhantomData<H>);

// SAFETY: H is a phantom type, it's never actually sent
unsafe impl<H> Send for PhantomSend<H> {}

#[derive(thiserror::Error, Debug, Copy, Clone, PartialEq, Eq)]
#[error("no such channel")]
struct NoChannel;

#[derive(thiserror::Error, Debug, Copy, Clone, PartialEq, Eq)]
#[error("too many events queued for the channel")]
struct QueueFull;

/// What a channel's queued events cost, against [`MAX_QUEUED`]. Shared by the server, which adds
/// what it queues, and the channel's handler, which takes off what it has handled.
#[derive(Clone, Default)]
struct Budget(Arc<AtomicUsize>);

impl Budget {
    /// Count `event` as queued, if it fits.
    fn take(&self, event: &ChannelEvent) -> Result<(), QueueFull> {
        let cost = event.cost();
        let mut queued = self.0.load(Ordering::Acquire);
        loop {
            let total = queued
                .checked_add(cost)
                .filter(|total| *total <= MAX_QUEUED)
                .ok_or(QueueFull)?;
            match self
                .0
                .compare_exchange_weak(queued, total, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(()),
                Err(now) => queued = now,
            }
        }
    }

    /// Count `event` as handled.
    fn give(&self, event: &ChannelEvent) {
        self.0.fetch_sub(event.cost(), Ordering::AcqRel);
    }
}

/// State of a channel in [`ChannelServer`].
struct ChannelState {
    channel: ChannelId,
    tx: UnboundedSender<Request>,
    queued: Budget,
    _joinset: JoinSet<()>,
}

impl ChannelEvent {
    /// What this event costs while it is queued.
    fn cost(&self) -> usize {
        EVENT_OVERHEAD
            + match self {
                ChannelEvent::Data(data) => data.len(),
                _ => 0,
            }
    }
}

impl ChannelState {
    fn send(&self, event: ChannelEvent) -> Result<(), QueueFull> {
        self.queued.take(&event)?;
        if self.tx.send((self.channel, event)).is_err() {
            tracing::error!(channel = %self.channel, "failed to send event");
        }
        Ok(())
    }
}

impl<H> ChannelServer<H> {
    /// Queue an event for a channel's handler. A peer that sends a channel more than its handler
    /// keeps up with, past [`MAX_QUEUED`], has the channel closed and the connection ended: the
    /// error ends russh's session.
    fn send(
        &mut self,
        channel: ChannelId,
        event: ChannelEvent,
        session: &mut Session,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync + 'static>> {
        if self.get_channel(channel)?.send(event).is_err() {
            tracing::warn!(%channel, remote = ?self.remote, "the peer sends more than the channel handles, closing it");
            // Dropping the state ends the handler once it has handled what is queued.
            self.channel_state.remove(&channel);
            session.close(channel)?;
            return Err(Box::new(QueueFull));
        }
        Ok(())
    }

    fn get_channel(
        &mut self,
        id: ChannelId,
    ) -> Result<&mut ChannelState, Box<dyn std::error::Error + Send + Sync + 'static>> {
        self.channel_state.get_mut(&id).ok_or(Box::new(NoChannel))
    }
}

impl<H> TailnetServer for ChannelServer<H> {
    fn new_client(dev: Device, addr: SocketAddr) -> Self {
        Self {
            channel_state: Default::default(),
            dev,
            remote: addr,
            _handler: PhantomSend(PhantomData),
        }
    }
}

/// An event that may be generated by a channel connected to a [`ChannelServer`].
#[derive(Debug, Clone)]
pub enum ChannelEvent {
    /// Data was received over the channel.
    Data(Vec<u8>),
    /// A resize event occurred.
    Resize {
        /// The new width of the tty.
        width: u16,
        /// The new height of the tty.
        height: u16,
    },
    /// A signal was sent over the channel.
    Signal(Sig),
    /// The channel was closed.
    Close,
    /// The channel received EOF.
    Eof,
}

impl<H> russh::server::Handler for ChannelServer<H>
where
    H: ChannelHandler + Send,
    H::Error: Send,
{
    type Error = Box<dyn std::error::Error + Send + Sync + 'static>;

    #[tracing::instrument(skip_all, fields(user = %_user, remote = ?self.remote))]
    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        let Some(peer) = self.dev.peer_by_tailnet_ip(self.remote.ip()).await? else {
            tracing::error!("remote ip does not match a known peer");
            return Ok(Auth::reject());
        };

        tracing::debug!(?peer, "accept ssh connection");

        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        tracing::debug!(channel = ?channel.id(), "new session");

        if self.channel_state.len() >= MAX_CHANNELS {
            tracing::warn!(remote = ?self.remote, "too many channels, refusing another");
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
            return Ok(());
        }

        let (tx, mut rx) = mpsc::unbounded_channel::<Request>();
        let queued = Budget::default();
        let mut joinset = JoinSet::new();

        let (channel_id, session_handle) = (channel.id(), session.handle());
        let dev = self.dev.clone();
        let handled = queued.clone();

        joinset.spawn(async move {
            let rt = tokio::runtime::Handle::current();

            let mut handler = match H::new(rt, channel_id, session_handle.clone(), dev) {
                Ok(handler) => handler,
                Err(e) => {
                    let e = e.into();
                    tracing::error!(error = %e, %channel_id, "spawning channel handler");

                    if session_handle.close(channel_id).await.is_err() {
                        tracing::error!("failed closing channel after handler init error");
                    };

                    return;
                }
            };

            while let Some((_channel, evt)) = rx.recv().await {
                let result = handler.handle_event(&evt).await;
                handled.give(&evt);

                if let Err(e) = result {
                    let e = e.into();
                    tracing::error!(error = %e, %channel_id, ?evt, "handling event");

                    if session_handle.close(channel_id).await.is_err() {
                        tracing::error!("failed closing channel after event handler error");
                    };

                    break;
                }
            }

            tracing::debug!(?channel_id, "closed");
        });

        self.channel_state.insert(
            channel.id(),
            ChannelState {
                channel: channel.id(),
                tx,
                queued,
                _joinset: joinset,
            },
        );

        session.channel_success(channel.id())?;

        reply.accept().await;
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        tracing::trace!(?channel, "session closed");

        self.send(channel, ChannelEvent::Close, session)?;
        self.channel_state.remove(&channel);

        session.channel_success(channel)?;

        Ok(())
    }

    async fn signal(
        &mut self,
        channel: ChannelId,
        signal: Sig,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.send(channel, ChannelEvent::Signal(signal), session)?;
        session.channel_success(channel)?;

        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.send(channel, ChannelEvent::Data(data.into()), session)?;

        session.channel_success(channel)?;

        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.send(channel, ChannelEvent::Eof, session)?;
        session.channel_success(channel)?;

        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _: u32,
        _: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.send(
            channel,
            ChannelEvent::Resize {
                width: col_width as _,
                height: row_height as _,
            },
            session,
        )?;

        session.channel_success(channel)?;

        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _: &str,
        col_width: u32,
        row_height: u32,
        _: u32,
        _: u32,
        _: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.send(
            channel,
            ChannelEvent::Resize {
                width: col_width as _,
                height: row_height as _,
            },
            session,
        )?;

        session.channel_success(channel)?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A peer can't queue more than [`MAX_QUEUED`] for a handler that doesn't keep up, whether
    /// with data or with a flood of small events such as window changes.
    #[test]
    fn a_channel_queues_at_most_its_budget() {
        let chunk = ChannelEvent::Data(vec![0; 32 * 1024]);
        let budget = Budget::default();
        let sent = std::iter::from_fn(|| budget.take(&chunk).ok()).count();
        assert_eq!(sent, MAX_QUEUED / (32 * 1024 + EVENT_OVERHEAD));

        let resize = ChannelEvent::Resize {
            width: 80,
            height: 24,
        };
        let budget = Budget::default();
        let sent = std::iter::from_fn(|| budget.take(&resize).ok()).count();
        assert_eq!(sent, MAX_QUEUED / EVENT_OVERHEAD);
    }

    /// What the handler has handled no longer counts.
    #[test]
    fn handled_events_free_their_budget() {
        let big = ChannelEvent::Data(vec![0; MAX_QUEUED - EVENT_OVERHEAD]);
        let budget = Budget::default();
        budget.take(&big).unwrap();
        assert_eq!(budget.take(&ChannelEvent::Eof), Err(QueueFull));

        budget.give(&big);
        budget.take(&big).unwrap();
    }
}
