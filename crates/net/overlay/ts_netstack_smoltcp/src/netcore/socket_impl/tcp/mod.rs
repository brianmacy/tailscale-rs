use alloc::vec;

use smoltcp::socket::tcp;

use crate::netcore::{self, TcpOptions};

mod listener;
mod stream;

pub use listener::{ListenerHandle, TcpListenerState};
pub(crate) use stream::{ClosingSocket, Deadline};

/// Makes a TCP socket as the config says.
fn tcp_socket(config: &netcore::Config) -> tcp::Socket<'static> {
    let buffer = || tcp::SocketBuffer::new(vec![0; config.tcp_buffer_size]);
    let mut sock = tcp::Socket::new(buffer(), buffer());
    sock.set_nagle_enabled(config.tcp.nagle);
    sock
}

/// Has a connection that is established end some time after its peer has gone.
fn watch_peer(sock: &mut tcp::Socket<'_>, options: &TcpOptions) {
    let keep_alive = options.keep_alive.map(Into::into);
    sock.set_keep_alive(keep_alive);
    // Without keep-alives, this would end any connection that is idle for that long.
    sock.set_timeout(keep_alive.map(|_| options.silence_timeout.into()));
}
