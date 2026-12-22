use ts_keys::DerpServerPublicKey;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    frame,
    frame::{Body, FrameType},
};

/// Sent from the server to the client as part of the initial handshake to provide the derp
/// server's public key.
#[derive(
    Debug, Copy, Clone, PartialEq, KnownLayout, Immutable, IntoBytes, FromBytes, Unaligned,
)]
#[repr(C, packed)]
pub struct ServerKey {
    /// Magic byte sequence to validate that this is a DERP server behaving as expected.
    ///
    /// Users should call [`ServerKey::validate`] to check that these magic bytes are valid.
    pub magic: frame::Magic,

    /// The server's public key.
    pub key: DerpServerPublicKey,
}

impl ServerKey {
    /// Ensure the magic number for this serverkey is valid, and that the key is not a low-order
    /// point, with which the client's handshake would be sealed to an all-zero secret.
    pub fn validate(&self) -> Result<(), frame::Error> {
        if !self.magic.is_valid() {
            return Err(frame::Error::InvalidMagic);
        }
        if self.key.is_low_order() {
            return Err(frame::Error::LowOrderServerKey);
        }

        Ok(())
    }
}

impl Body for ServerKey {
    const FRAME_TYPE: FrameType = FrameType::ServerKey;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server_key(key: DerpServerPublicKey) -> ServerKey {
        ServerKey {
            magic: frame::Magic::MAGIC,
            key,
        }
    }

    /// As Go's derp client since tailscale/tailscale c896e0c27, a server key that is zero or of low
    /// order is refused.
    #[test]
    fn a_low_order_server_key_is_refused() {
        let mut low_order = [0; 32];
        low_order[0] = 1;
        for key in [[0; 32], low_order] {
            assert!(matches!(
                server_key(DerpServerPublicKey::from_bytes(key)).validate(),
                Err(frame::Error::LowOrderServerKey)
            ));
        }
        server_key(DerpServerPublicKey::random())
            .validate()
            .unwrap();
    }
}
