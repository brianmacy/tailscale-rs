//! Commands that mutate network stack configuration.

use alloc::vec::Vec;
use core::net::IpAddr;

use crate::netcore::{TcpMemory, command};

/// Mutate the network stack's configuration.
#[derive(Debug)]
pub enum Command {
    /// Set the network interface's IPs.
    SetIps {
        /// IPs to assign to the netstack's interface.
        ///
        /// If the netstack was configured with
        /// [`Config::loopback`](crate::netcore::Config::loopback) enabled, the loopback
        /// addresses should not be included here.
        ///
        /// May fail if `smoltcp` was not configured with a sufficient
        /// `iface-max-addr-count-*` (feature flag).
        new_ips: Vec<IpAddr>,
    },

    /// Count the sockets.
    CountSockets,

    /// Read how much memory the buffers of the TCP sockets have.
    ReadTcpMemory,

    /// Count the datagrams that were dropped.
    CountDropped,
}

/// Responses to stack control [`Command`]s.
#[derive(Debug)]
pub enum Response {
    /// How many sockets there are. See [`Netstack::socket_count`](crate::netcore::Netstack::socket_count).
    Sockets(usize),

    /// How much memory the buffers have. See [`Netstack::tcp_memory`](crate::netcore::Netstack::tcp_memory).
    TcpMemory(TcpMemory),

    /// How many datagrams were dropped. See
    /// [`Netstack::dropped_datagrams`](crate::netcore::Netstack::dropped_datagrams).
    Dropped(u64),
}

impl From<Response> for command::Response {
    fn from(response: Response) -> Self {
        Self::StackControl(response)
    }
}

impl From<Command> for command::Command {
    fn from(command: Command) -> Self {
        command::Command::StackControl(command)
    }
}
