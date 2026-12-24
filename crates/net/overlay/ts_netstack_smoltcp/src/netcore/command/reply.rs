//! Answers that go back to the netstack if nobody takes them.

use smoltcp::iface::SocketHandle;

use super::{Command, Request, Response, raw, tcp, udp};
use crate::netcore::TcpListenerHandle;

/// Where data was in what a socket received: the number of the read that took it out of the socket, and how much of
/// that comes before it.
pub(crate) type Position = (u64, usize);

/// The answer to a request, on its way to the caller.
///
/// If the caller is gone before it takes the answer, as when `select!` drops its future, the answer goes back to the
/// netstack. Otherwise, data that a socket received would be lost, and a new connection would stay open for good.
pub struct Reply {
    answer: Option<Answer>,
    returns: Returns,
}

/// A response, and what the netstack needs to take it back.
pub(crate) struct Answer {
    pub response: Response,
    /// The socket that the request was for.
    pub handle: Option<SocketHandle>,
    /// The listener that a new connection came from.
    pub listener: Option<TcpListenerHandle>,
    /// Where received data was.
    pub position: Position,
}

impl Answer {
    /// Whether something would be lost along with this.
    fn matters(&self) -> bool {
        matches!(
            self.response,
            Response::TcpStream(
                tcp::stream::Response::Recv { .. } | tcp::stream::Response::Connected { .. }
            ) | Response::TcpListen(_)
                | Response::Udp(udp::Response::Bound { .. } | udp::Response::RecvFrom { .. })
                | Response::Raw(raw::Response::Opened { .. } | raw::Response::Recv { .. })
        )
    }
}

impl Reply {
    pub(crate) fn new(answer: Answer, returns: Returns) -> Self {
        Self {
            answer: Some(answer),
            returns,
        }
    }

    /// Takes the answer, which the netstack then no longer has.
    pub(super) fn take(mut self) -> Response {
        self.answer.take().expect("it is taken once").response
    }
}

impl Drop for Reply {
    fn drop(&mut self) {
        if let Some(answer) = self.answer.take()
            && answer.matters()
        {
            self.returns.give_back(answer);
        }
    }
}

/// The way back to the netstack.
///
/// Answers don't return as commands do: one has to be back before the next command is processed, even if that has been
/// sent already.
#[derive(Clone)]
pub(crate) struct Returns {
    answers: flume::Sender<Answer>,
    commands: flume::WeakSender<Request>,
}

impl Returns {
    /// Creates one, with the end where the netstack finds what came back.
    pub fn new(commands: flume::WeakSender<Request>) -> (Self, flume::Receiver<Answer>) {
        let (answers, rx) = flume::unbounded();
        (Self { answers, commands }, rx)
    }

    fn give_back(&self, answer: Answer) {
        // If the netstack is gone, so are its sockets.
        if self.answers.send(answer).is_ok()
            && let Some(commands) = self.commands.upgrade()
        {
            let wake = Request {
                handle: None,
                command: Command::Wake,
                resp: flume::bounded(1).0,
                complete_if_channel_dropped: true,
                has_permit: false,
            };
            commands.send(wake).ok();
        }
    }
}
