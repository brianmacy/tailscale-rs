use alloc::vec;

use smoltcp::socket::tcp;

use crate::netcore::{self, TcpOptions};

mod listener;
mod stream;

pub use listener::{ListenerHandle, TcpListenerState};
pub(crate) use stream::{ClosingSocket, Deadline};

/// Makes a TCP socket as the config says, whose buffers take their memory from `memory`.
fn tcp_socket(config: &netcore::Config, memory: &tcp::BufferMemory) -> tcp::Socket<'static> {
    let buffer = || tcp::SocketBuffer::new(vec![]);
    let mut sock = tcp::Socket::new(buffer(), buffer());
    let options = &config.tcp;
    sock.set_nagle_enabled(options.nagle);
    sock.set_buffer_growth(
        config.tcp_buffer_size,
        options.receive_buffer_max,
        options.send_buffer_max,
        memory.clone(),
    );
    sock
}

/// Has a connection that is established end some time after its peer has gone.
fn watch_peer(sock: &mut tcp::Socket<'_>, options: &TcpOptions) {
    let keep_alive = options.keep_alive.map(Into::into);
    sock.set_keep_alive(keep_alive);
    // Without keep-alives, this would end any connection that is idle for that long.
    sock.set_timeout(keep_alive.map(|_| options.silence_timeout.into()));
}
