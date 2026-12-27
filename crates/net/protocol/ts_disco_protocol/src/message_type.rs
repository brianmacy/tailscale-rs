use num_traits::FromPrimitive;

/// Disco message types.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, num_derive::FromPrimitive)]
#[repr(u8)]
pub enum MessageType {
    /// [`Ping`][crate::Ping] message: request that the recipient send a
    /// [`Pong`][crate::Pong] back to us.
    Ping = 0x1,
    /// [`Pong`][crate::Pong] message: response to a [`Ping`][crate::Ping].
    Pong = 0x2,
    /// [`CallMeMaybe`][crate::CallMeMaybe] message: request that the recipient open a
    /// magicsock path to us.
    CallMeMaybe = 0x3,
    /// [`BindUdpRelayEndpoint`][crate::BindUdpRelayEndpoint]: first message in a bind UDP relay handshake.
    BindUdpRelayEndpoint = 0x4,
    /// [`BindUdpRelayEndpointChallenge`][crate::BindUdpRelayEndpointChallenge]: UDP relay endpoint challenge.
    BindUdpRelayEndpointChallenge = 0x5,
    /// [`BindUdpRelayEndpointAnswer`][crate::BindUdpRelayEndpointAnswer]: UDP relay challenge answer.
    BindUdpRelayEndpointAnswer = 0x6,
    /// [`CallMeMaybeVia`][crate::CallMeMaybeVia]: like [`MessageType::CallMeMaybe`], but highlights that the
    /// response path travels through a relay.
    CallMeMaybeVia = 0x7,
    /// [`AllocateUdpRelayEndpointRequest`][crate::AllocateUdpRelayEndpointRequest]: request allocation of a relay
    /// endpoint on a UDP relay server.
    AllocateUdpRelayEndpointRequest = 0x8,
    /// [`AllocateUdpRelayEndpointResponse`][crate::AllocateUdpRelayEndpointResponse]: response to a request for
    /// allocation of a relay endpoint.
    AllocateUdpRelayEndpointResponse = 0x9,
}

impl TryFrom<u8> for MessageType {
    type Error = ();

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::from_u8(value).ok_or(())
    }
}
