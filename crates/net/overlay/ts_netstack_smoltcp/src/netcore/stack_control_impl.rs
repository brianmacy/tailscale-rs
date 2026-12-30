use core::net::IpAddr;

use crate::{
    netcore,
    netcore::{Error, HasChannel, Netstack, Response, TcpMemory, command::stack_control},
};

/// Extension methods for control channels ([`HasChannel`]) supporting ergonomic operations
/// around [`stack_control::Command`]s.
pub trait NetstackControl: HasChannel {
    /// Set the IPs for the netstack interface.
    ///
    /// The netstack must have space to store all the provided IPs -- this is controlled
    /// by `smoltcp`'s `iface-max-addr-count-*` features. You must configure this as the end
    /// user because it is global to all usages of this version of `smoltcp`.
    fn set_ips_blocking(&self, ips: impl IntoIterator<Item = IpAddr>) -> Result<(), Error> {
        self.request_blocking(
            None,
            stack_control::Command::SetIps {
                new_ips: ips.into_iter().collect(),
            },
        )?
        .to_ok()
    }

    /// Set the IPs for the netstack interface.
    ///
    /// The netstack must have space to store all the provided IPs -- this is controlled
    /// by `smoltcp`'s `iface-max-addr-count-*` features. You must configure this as the end
    /// user because it is global to all usages of this version of `smoltcp`.
    fn set_ips(
        &self,
        ips: impl IntoIterator<Item = IpAddr>,
    ) -> impl Future<Output = Result<(), Error>> + Send {
        let channel = self.command_channel();
        let new_ips = ips.into_iter().collect();

        async move {
            netcore::request(&channel, None, stack_control::Command::SetIps { new_ips })
                .await?
                .to_ok()
        }
    }

    /// Count the netstack's sockets. See [`Netstack::socket_count`].
    fn socket_count_blocking(&self) -> Result<usize, Error> {
        socket_count(self.request_blocking(None, stack_control::Command::CountSockets)?)
    }

    /// Count the netstack's sockets. See [`Netstack::socket_count`].
    fn socket_count(&self) -> impl Future<Output = Result<usize, Error>> + Send {
        let response = self.request(None, stack_control::Command::CountSockets);
        async move { socket_count(response.await?) }
    }

    /// Read how much memory the TCP sockets' buffers have. See [`Netstack::tcp_memory`].
    fn tcp_memory_blocking(&self) -> Result<TcpMemory, Error> {
        tcp_memory(self.request_blocking(None, stack_control::Command::ReadTcpMemory)?)
    }

    /// Read how much memory the TCP sockets' buffers have. See [`Netstack::tcp_memory`].
    fn tcp_memory(&self) -> impl Future<Output = Result<TcpMemory, Error>> + Send {
        let response = self.request(None, stack_control::Command::ReadTcpMemory);
        async move { tcp_memory(response.await?) }
    }

    /// Count the datagrams that were dropped. See [`Netstack::dropped_datagrams`].
    fn dropped_datagrams_blocking(&self) -> Result<u64, Error> {
        dropped_datagrams(self.request_blocking(None, stack_control::Command::CountDropped)?)
    }

    /// Count the datagrams that were dropped. See [`Netstack::dropped_datagrams`].
    fn dropped_datagrams(&self) -> impl Future<Output = Result<u64, Error>> + Send {
        let response = self.request(None, stack_control::Command::CountDropped);
        async move { dropped_datagrams(response.await?) }
    }
}

impl<T> NetstackControl for T where T: HasChannel {}

fn socket_count(response: Response) -> Result<usize, Error> {
    match response.try_into()? {
        stack_control::Response::Sockets(count) => Ok(count),
        _ => Err(Error::wrong_type()),
    }
}

fn tcp_memory(response: Response) -> Result<TcpMemory, Error> {
    match response.try_into()? {
        stack_control::Response::TcpMemory(memory) => Ok(memory),
        _ => Err(Error::wrong_type()),
    }
}

fn dropped_datagrams(response: Response) -> Result<u64, Error> {
    match response.try_into()? {
        stack_control::Response::Dropped(count) => Ok(count),
        _ => Err(Error::wrong_type()),
    }
}

impl Netstack {
    #[tracing::instrument(skip(self), level = "debug")]
    pub(crate) fn process_stack_control(&mut self, command: stack_control::Command) -> Response {
        match command {
            stack_control::Command::SetIps { new_ips } => {
                if !self.direct_set_ips(new_ips.iter().copied()) {
                    tracing::error!(
                        ?new_ips,
                        "not enough address storage space configured in smoltcp"
                    );

                    return Error::buffer_full().into();
                }

                Response::Ok
            }
            stack_control::Command::CountSockets => {
                stack_control::Response::Sockets(Netstack::socket_count(self)).into()
            }
            stack_control::Command::ReadTcpMemory => {
                stack_control::Response::TcpMemory(Netstack::tcp_memory(self)).into()
            }
            stack_control::Command::CountDropped => {
                stack_control::Response::Dropped(Netstack::dropped_datagrams(self)).into()
            }
        }
    }
}
