use alloc::vec;

use smoltcp::socket::tcp;

use crate::netcore;

mod listener;
mod stream;

pub use listener::{ListenerHandle, TcpListenerState};
pub(crate) use stream::ClosingSocket;

/// Makes a TCP socket as the config says.
fn tcp_socket(config: &netcore::Config) -> tcp::Socket<'static> {
    let buffer = || tcp::SocketBuffer::new(vec![0; config.tcp_buffer_size]);
    let mut sock = tcp::Socket::new(buffer(), buffer());
    sock.set_nagle_enabled(config.tcp.nagle);
    sock
}
