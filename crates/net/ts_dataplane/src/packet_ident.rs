use bytes::Buf;

/// Heuristic identification of a packet.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct PacketIdent {
    /// The type of the packet.
    pub ty: PacketType,
    /// Whether the packet is encapsulated.
    pub encapsulation: Encapsulation,
}

/// Heuristically-determined packet type.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub enum PacketType {
    /// This is a Tailscale disco packet.
    Disco,
    /// This is a WireGuard packet.
    Wireguard,
    /// This is a STUN binding packet.
    StunBinding,
    /// The type of this packet is unknown.
    ///
    /// It should be dropped.
    #[default]
    Unknown,
}

/// The encapsulation format of a packet.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub enum Encapsulation {
    /// Packet is not encapsulated.
    #[default]
    None,
    /// Packet is encapsulated in a valid Geneve header.
    Geneve(GeneveHeader),
}

impl Encapsulation {
    /// Return the offset to the payload data contents.
    ///
    /// This skips any encapsulating header (currently Geneve) if present.
    pub const fn payload_offset(&self) -> usize {
        match self {
            Encapsulation::None => 0,
            Encapsulation::Geneve(geneve) => {
                size_of::<GeneveHeader>() + (geneve.opt_len() * 4) as usize
            }
        }
    }
}

impl PacketIdent {
    /// Determine the type and encapsulation of `pkt`.
    ///
    /// This differs from the Go (`magicsock.go:packetLooksLike`) in that
    /// `PacketType::Unknown` is separated from WireGuard traffic and means that the packet
    /// is positively not interpretable as a known packet type. WireGuard is still the catchall, we
    /// just verify the first few bytes of the message here using
    /// [`PacketIdent::could_be_wireguard`].
    pub fn identify(pkt: &[u8]) -> PacketIdent {
        let geneve = Self::parse_geneve(pkt);
        let geneve_ty = geneve.map(|x| x.packet_ty()).unwrap_or_default();

        let encapsulation = geneve.map(Encapsulation::Geneve).unwrap_or_default();
        let payload = &pkt[encapsulation.payload_offset()..];

        let ty = if disco::is_disco_message(payload) {
            PacketType::Disco
        } else if Self::looks_like_stun(payload) {
            PacketType::StunBinding
        } else if Self::could_be_wireguard(payload) {
            // Assume that all remaining traffic that could be a Wireguard packet is one.
            PacketType::Wireguard
        } else {
            PacketType::Unknown
        };

        let ty = match (ty, geneve_ty) {
            (x, y) if x == y => x,

            // A single Unknown verdict resolves to the known packet type.
            (PacketType::Unknown, x) | (x, PacketType::Unknown) => x,

            // Packet inspection and Geneve disagreed.
            _ => PacketType::Unknown,
        };

        Self { encapsulation, ty }
    }

    /// Attempt to parse `pkt` as a Geneve-encapsulated packet.
    pub fn parse_geneve(mut pkt: &[u8]) -> Option<GeneveHeader> {
        let b = pkt.try_get_u64().ok()?;

        let header = GeneveHeader(b);
        if !header.is_acceptable_data_packet() {
            return None;
        }

        Some(header)
    }

    /// Report whether the packet could be a Wireguard packet.
    ///
    /// Checks certain invariants that must be true if this is Wireguard; does not establish
    /// conclusive proof.
    pub fn could_be_wireguard(pkt: &[u8]) -> bool {
        // The smallest valid WireGuard packet is a `packet_data` message with a zero-byte payload.
        if pkt.len() < 16 {
            return false;
        }

        let msgty = pkt[0];
        if !(1u8..=4).contains(&msgty) {
            return false;
        }

        [0u8; 3] == pkt[1..=3]
    }

    /// Report whether the packet looks like a STUN packet as defined in [RFC 8489].
    ///
    /// Checks certain invariants that must be true if this is RFC 8489 STUN; does not
    /// establish conclusive proof.
    ///
    /// [RFC 8489]: https://www.rfc-editor.org/info/rfc8489/#section-5
    pub fn looks_like_stun(pkt: &[u8]) -> bool {
        const MAGIC: &[u8] = &[0x21, 0x12, 0xa4, 0x42];

        if pkt.len() < 20 {
            return false;
        }

        if &pkt[4..8] != MAGIC {
            return false;
        }

        // High two bits are always zero.
        if pkt[0] >> 6 != 0 {
            return false;
        }

        true
    }
}

bitrs::layout!({
    /// Geneve encapsulation protocol header as described in [RFC8926].
    ///
    /// [RFC8926]: https://www.rfc-editor.org/info/rfc8926/#name-tunnel-header-fields.
    pub struct GeneveHeader(pub u64);
    {
        /// The version of the Geneve packet.
        ///
        /// See [`GeneveHeader::VERSION`] for the current version.
        let version @ 63..62;
        /// The length of the variable-length options in multiples of 4 bytes. Excludes the length
        /// of the header.
        let opt_len @ 61..56;
        /// This is a control packet.
        let control @ 55;
        /// This packet carries critical option fields that must be interpreted or else the packet
        /// dropped.
        let critical @ 54;
        let __ @ 53..48 = 0;
        /// The type of data encapsulated by the header.
        let ethertype @ 47..32;
        /// The virtual network identifier.
        let vni @ 31..8;
        /// Reserved field specified by the RFC to be zero on transmit, ignore on receive.
        ///
        /// Tailscale checks whether it is zeroed because we always zero it.
        let trailer @ 7..0 = 0;
    }
});

impl GeneveHeader {
    /// Current version of the Geneve header.
    pub const VERSION: u8 = 0;

    /// Ethertype indicating this is a Tailscale disco message.
    pub const PROTO_DISCO: u16 = 0x7a11;
    /// Ethertype field indicating this is a WireGuard message.
    pub const PROTO_WIREGUARD: u16 = 0x7a12;

    /// Report whether this is a valid Geneve header.
    ///
    /// This checks both the version (against [`GeneveHeader::VERSION`]) and that the final reserved
    /// field is zero. The RFC specifies that this field should be ignored on receipt, but we always
    /// zero it, so sanity-check that it came from Tailscale.
    pub const fn is_valid(&self) -> bool {
        self.version() == Self::VERSION && self.trailer() == 0
    }

    /// Report whether this is an acceptable Tailscale data packet.
    ///
    /// Ensures that the packet [`is_valid`][GeneveHeader::is_valid], there are no options, this
    /// isn't a control packet, and it doesn't have the critical options bit set.
    pub const fn is_acceptable_data_packet(&self) -> bool {
        // NOTE(npry): the Go doesn't filter on the control bit, but according to the RFC,
        // "Control messages are sent between tunnel endpoints. Tunnel endpoints MUST NOT forward
        // the payload." I take this to mean that control messages are treated as their own logical
        // stream for configuring the tunnel itself, and I don't believe we use them. If this
        // interpretation turns out to be incorrect, we'll just need to remove the control bit check
        // in the future.

        self.is_valid() && !self.control() && !self.critical() && self.opt_len() == 0
    }

    /// The length of the header without options, as it is sent.
    pub const LEN: usize = 8;

    /// The header of a packet to a peer relay's endpoint `vni`: a disco message or WireGuard. Only the messages of
    /// the bind handshake with the relay server are control packets, as in Go.
    pub const fn encode(protocol: u16, vni: u32, control: bool) -> [u8; Self::LEN] {
        let header = ((control as u64) << 55)
            | ((protocol as u64) << 32)
            | (((vni & 0xff_ffff) as u64) << 8);
        header.to_be_bytes()
    }

    /// The header in front of `pkt` if it came through a peer relay: valid, without options, and carrying a disco
    /// message or WireGuard. Only a disco message may be a control packet: the relay server's answers in the bind
    /// handshake are.
    pub fn relayed(mut pkt: &[u8]) -> Option<Self> {
        let header = Self(pkt.try_get_u64().ok()?);
        let usable = header.is_valid()
            && header.opt_len() == 0
            && !header.critical()
            && match header.ethertype() {
                Self::PROTO_DISCO => true,
                Self::PROTO_WIREGUARD => !header.control(),
                _ => false,
            };
        usable.then_some(header)
    }

    /// Report the [`PacketType`] encapsulated by this header.
    ///
    /// If the [`GeneveHeader::ethertype`] isn't recognized, [`PacketType::Unknown`] is returned.
    pub const fn packet_ty(&self) -> PacketType {
        match self.ethertype() {
            Self::PROTO_DISCO => PacketType::Disco,
            Self::PROTO_WIREGUARD => PacketType::Wireguard,
            _ => PacketType::Unknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// Laid out as Go's `GeneveHeader.Encode` writes it.
    #[test]
    fn a_relay_header_is_laid_out_as_in_go() {
        assert_eq!(
            GeneveHeader::encode(GeneveHeader::PROTO_WIREGUARD, 0xabcdef, false),
            [0, 0, 0x7a, 0x12, 0xab, 0xcd, 0xef, 0]
        );
        assert_eq!(
            GeneveHeader::encode(GeneveHeader::PROTO_DISCO, 7, true),
            [0, 0x80, 0x7a, 0x11, 0, 0, 7, 0]
        );
        let header = GeneveHeader::relayed(&[0, 0, 0x7a, 0x12, 0xab, 0xcd, 0xef, 0, 1]).unwrap();
        assert_eq!(
            (header.vni(), header.packet_ty()),
            (0xabcdef, PacketType::Wireguard)
        );
        let control = GeneveHeader::relayed(&[0, 0x80, 0x7a, 0x11, 0, 0, 7, 0]).unwrap();
        assert!(control.control());
        assert_eq!(control.packet_ty(), PacketType::Disco);
        // WireGuard is never a control packet, and nothing else comes through a relay.
        assert!(GeneveHeader::relayed(&[0, 0x80, 0x7a, 0x12, 0, 0, 7, 0]).is_none());
        assert!(GeneveHeader::relayed(&[0, 0, 0x65, 0x58, 0, 0, 7, 0]).is_none());
        // Options, another version, or the reserved byte set.
        assert!(GeneveHeader::relayed(&[1, 0, 0x7a, 0x12, 0, 0, 7, 0]).is_none());
        assert!(GeneveHeader::relayed(&[0x40, 0, 0x7a, 0x12, 0, 0, 7, 0]).is_none());
        assert!(GeneveHeader::relayed(&[0, 0, 0x7a, 0x12, 0, 0, 7, 1]).is_none());
        assert!(GeneveHeader::relayed(&[0, 0, 0x7a, 0x12, 0, 0, 7]).is_none());
    }

    proptest! {
        /// Anybody can send us anything. The headers are there so that the rest is looked at, too.
        #[test]
        fn anything_is_identified(
            geneve: Option<(bool, u32, u64)>,
            start in prop::sample::select(vec![
                vec![],
                "TS💬".as_bytes().to_vec(),
                vec![0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42],
                vec![1, 0, 0, 0],
                vec![4, 0, 0, 0],
            ]),
            rest: Vec<u8>,
        ) {
            let mut packet = vec![];
            if let Some((valid, vni, other)) = geneve {
                let header = if valid {
                    (u64::from(GeneveHeader::PROTO_DISCO) << 32) | (u64::from(vni >> 8) << 8)
                } else {
                    other
                };
                packet.extend(header.to_be_bytes());
            }
            packet.extend(start);
            packet.extend(rest);
            let ident = PacketIdent::identify(&packet);
            prop_assert!(ident.encapsulation.payload_offset() <= packet.len());
        }
    }
}
