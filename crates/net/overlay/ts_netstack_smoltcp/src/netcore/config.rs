use core::time::Duration;

/// The default of [`Config::udp_buffer_size`]: 200 full datagrams, or 2 ms at 1 Gbit/s. A buffer takes memory
/// only once datagrams wait in it, up to twice as much as they need, and keeps that until its socket is closed.
pub const UDP_BUFFER_SIZE: usize = 256 * 1024;

/// The default of [`Config::udp_message_count`], enough to fill the buffer with datagrams of half the full size.
pub const UDP_MESSAGE_COUNT: usize = 512;

/// How TCP connections behave.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TcpOptions {
    /// Whether a small packet waits until the one before is acknowledged, so that more data can join it (Nagle's
    /// algorithm). That saves packets when an application writes little at a time, but keystrokes in an SSH
    /// session then take an extra round trip. Off by default, as in Go's netstack.
    pub nagle: bool,

    /// How long connecting may take before it fails with [`Error::TimedOut`](super::Error::TimedOut). `None` leaves
    /// that to the caller.
    pub connect_timeout: Option<Duration>,

    /// After how long without a packet from the peer it is asked whether it still has the connection, and how often
    /// from then on. `None` means never: a connection on which nothing is sent then stays for good when the peer
    /// goes away without a word.
    pub keep_alive: Option<Duration>,

    /// After how long without a packet from a peer that should have answered the connection is reset, whether data or
    /// a [`keep_alive`](Self::keep_alive) got no answer. It has no effect while `keep_alive` is `None`.
    pub silence_timeout: Duration,

    /// How large the buffer for received data can get. It begins with [`Config::tcp_buffer_size`] and grows with what
    /// the application reads in a round trip. If the round trip is below 1 ms, it doesn't grow: more would only wait in
    /// queues.
    pub receive_buffer_max: usize,

    /// How large the buffer for data to send can get. It begins likewise and grows with the congestion window.
    pub send_buffer_max: usize,

    /// How much memory the buffers of all connections may take together. One grows only while as much as it has then
    /// stays free, so there is some left for new connections. All connections with one remote address together get at
    /// most as much as they leave free, so half of it. What finds none waits: data to send with the
    /// application, received data with the remote, which sends it again
    /// ([`TcpMemory::dropped`](super::TcpMemory::dropped)).
    pub buffer_memory: usize,
}

impl Default for TcpOptions {
    /// Connecting takes up to 30 s, which leaves time to find a path to the peer. An idle peer is asked every 2
    /// minutes, and given up after 15 minutes of silence. That is about as long as Linux sends data again, so
    /// connections outlive the same outages. Go's netstack only asks after 2 hours.
    ///
    /// Each buffer grows up to 4 MiB, which carries 670 Mbit/s at a round trip of 50 ms, and all of them to 32 MiB
    /// together. Go lets one grow to 8 MiB for receiving and 6 MiB for sending, without a limit for all.
    fn default() -> Self {
        Self {
            nagle: false,
            connect_timeout: Some(Duration::from_secs(30)),
            keep_alive: Some(Duration::from_secs(2 * 60)),
            silence_timeout: Duration::from_secs(15 * 60),
            receive_buffer_max: 4 * 1024 * 1024,
            send_buffer_max: 4 * 1024 * 1024,
            buffer_memory: 32 * 1024 * 1024,
        }
    }
}

/// Netstack configuration.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Config {
    /// Capacity of the command channel.
    ///
    /// If `None`, the channel is unbounded.
    pub command_channel_capacity: Option<usize>,

    /// Maximum transmission unit of the underlying net device.
    pub mtu: usize,

    /// Assign the IPv4 and IPv6 loopback addresses to the interface.
    pub loopback: bool,

    /// How many bytes each buffer of a UDP socket can hold. It takes memory only for what has waited in it.
    pub udp_buffer_size: usize,
    /// How many datagrams each buffer of a UDP socket can hold.
    pub udp_message_count: usize,

    /// How much each buffer of a new TCP connection may hold, before it grows (see [`TcpOptions`]). It takes memory only
    /// for what is in it.
    pub tcp_buffer_size: usize,
    /// How TCP connections behave.
    pub tcp: TcpOptions,

    /// The default size of buffer allocated for each raw socket.
    pub raw_buffer_size: usize,
    /// The default number of pending messages supported for each raw socket.
    pub raw_message_count: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            command_channel_capacity: Some(32),

            mtu: 1280,

            loopback: false,

            udp_buffer_size: UDP_BUFFER_SIZE,
            udp_message_count: UDP_MESSAGE_COUNT,

            // On Linux, 64 KiB cost 24 % of the speed with one connection each way; on macOS, more only made the ping
            // longer. See docs/adr/0007-tcp-buffers.md.
            tcp_buffer_size: 1024 * if cfg!(target_os = "linux") { 80 } else { 64 },
            tcp: TcpOptions::default(),

            raw_buffer_size: 1024 * 4,
            raw_message_count: 32,
        }
    }
}
