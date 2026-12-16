//! STUN functionality, as in Go's `net/stun`.
//!
//! Responses come from the network and are not trusted. Whoever uses them has to check that the
//! transaction is one of its own.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bytes::{BufMut, BytesMut};

const SOFTWARE: &str = "tailnode";

const MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
const BINDING_REQUEST: [u8; 2] = [0, 1];
const BINDING_SUCCESS: [u8; 2] = [1, 1];
const HEADER_LEN: usize = 20;

const MAPPED_ADDRESS: u16 = 0x0001;
const XOR_MAPPED_ADDRESS: u16 = 0x0020;
/// Some servers use this instead of [`XOR_MAPPED_ADDRESS`].
const XOR_MAPPED_ADDRESS_ALT: u16 = 0x8020;
const SOFTWARE_ATTRIBUTE: u16 = 0x8022;
const FINGERPRINT: u16 = 0x8028;

/// The id of a STUN transaction. The response has the one of its request.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct TransactionId([u8; 12]);

impl TransactionId {
    /// The bytes as they are in a packet.
    pub const fn as_bytes(&self) -> &[u8; 12] {
        &self.0
    }
}

/// Create a new STUN binding transaction with a random id.
pub fn new_txn() -> (TransactionId, BytesMut) {
    const FINGERPRINT_LEN: usize = 8;

    let txn = TransactionId(rand::random());
    let mut buf = header(BINDING_REQUEST, 4 + SOFTWARE.len() + FINGERPRINT_LEN, txn);
    buf.put_u16(SOFTWARE_ATTRIBUTE);
    buf.put_u16(SOFTWARE.len() as u16);
    buf.put(SOFTWARE.as_bytes());

    let fingerprint = fingerprint(&buf);
    buf.put_u16(FINGERPRINT);
    buf.put_u16(4);
    buf.put_u32(fingerprint);

    (txn, buf)
}

/// Create the answer to a request, which tells its sender its own address.
pub fn response(txn: TransactionId, addr: SocketAddr) -> BytesMut {
    let (family, ip) = match addr.ip() {
        IpAddr::V4(ip) => (1, ip.octets().to_vec()),
        IpAddr::V6(ip) => (2, ip.octets().to_vec()),
    };

    let len = 4 + ip.len();
    let mut buf = header(BINDING_SUCCESS, 4 + len, txn);
    buf.put_u16(XOR_MAPPED_ADDRESS);
    buf.put_u16(len as u16);
    buf.put_u8(0);
    buf.put_u8(family);
    buf.put_u16(addr.port() ^ XOR_PORT);
    buf.extend(ip.iter().zip(xor_mask(txn)).map(|(a, b)| a ^ b));
    buf
}

/// Try to decode `packet` as a STUN binding response, returning its transaction ID and the
/// mapped address it contains.
pub fn try_decode(packet: &[u8]) -> Option<(TransactionId, SocketAddr)> {
    let (kind, txn, attributes) = split(packet)?;
    if kind != BINDING_SUCCESS {
        return None;
    }

    let (mut xored, mut plain) = (None, None);
    for attribute in attributes {
        match attribute? {
            (XOR_MAPPED_ADDRESS | XOR_MAPPED_ADDRESS_ALT, value) => {
                xored = Some(address(value, XOR_PORT, xor_mask(txn))?);
            }
            (MAPPED_ADDRESS, value) => plain = Some(address(value, 0, [0; 16])?),
            _ => {}
        }
    }

    Some((txn, xored.or(plain)?))
}

/// Try to decode `packet` as a STUN binding request of a Tailscale client.
pub fn try_decode_request(packet: &[u8]) -> Option<TransactionId> {
    let (kind, txn, attributes) = split(packet)?;
    if kind != BINDING_REQUEST {
        return None;
    }

    let attributes: Vec<_> = attributes.collect::<Option<_>>()?;
    let &(FINGERPRINT, value) = attributes.last()? else {
        return None;
    };
    let signed = &packet[..HEADER_LEN + len(packet) - 8];
    let is_ours = attributes.contains(&(SOFTWARE_ATTRIBUTE, SOFTWARE.as_bytes()));
    (is_ours && value == fingerprint(signed).to_be_bytes()).then_some(txn)
}

/// The length of the attributes according to the header, which has to be there.
fn len(packet: &[u8]) -> usize {
    u16::from_be_bytes([packet[2], packet[3]]).into()
}

fn header(kind: [u8; 2], len: usize, txn: TransactionId) -> BytesMut {
    let mut buf = BytesMut::with_capacity(HEADER_LEN + len);
    buf.put(&kind[..]);
    buf.put_u16(len as u16);
    buf.put(&MAGIC_COOKIE[..]);
    buf.put(&txn.0[..]);
    buf
}

type Attribute<'a> = (u16, &'a [u8]);

/// Splits a STUN packet into its kind, transaction and attributes. An attribute is `None` if it is
/// malformed, and then it is the last one.
fn split(
    packet: &[u8],
) -> Option<(
    [u8; 2],
    TransactionId,
    impl Iterator<Item = Option<Attribute<'_>>>,
)> {
    let (header, rest) = packet.split_first_chunk::<HEADER_LEN>()?;
    if header[4..8] != MAGIC_COOKIE {
        return None;
    }

    let kind = [header[0], header[1]];
    let txn = TransactionId(header[8..].try_into().ok()?);
    let mut rest = rest.get(..len(packet))?;
    let attributes = core::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let attribute = split_attribute(rest);
        rest = attribute.map_or(&[], |(_, rest)| rest);
        Some(attribute.map(|(attribute, _)| attribute))
    });
    Some((kind, txn, attributes))
}

fn split_attribute(buf: &[u8]) -> Option<(Attribute<'_>, &[u8])> {
    let (&[kind0, kind1, len0, len1], buf) = buf.split_first_chunk::<4>()?;
    let len = usize::from(u16::from_be_bytes([len0, len1]));
    let (value, rest) = buf.split_at_checked(len.next_multiple_of(4))?;
    Some(((u16::from_be_bytes([kind0, kind1]), &value[..len]), rest))
}

const XOR_PORT: u16 = u16::from_be_bytes([MAGIC_COOKIE[0], MAGIC_COOKIE[1]]);

/// What addresses are combined with, so that no router takes them for ones that it has to translate.
fn xor_mask(txn: TransactionId) -> [u8; 16] {
    let mut mask = [0; 16];
    mask[..4].copy_from_slice(&MAGIC_COOKIE);
    mask[4..].copy_from_slice(&txn.0);
    mask
}

fn address(value: &[u8], xor_port: u16, xor_ip: [u8; 16]) -> Option<SocketAddr> {
    let (&[_, family, port0, port1], ip) = value.split_first_chunk::<4>()?;
    let ip: IpAddr = match family {
        1 => {
            let ip: [u8; 4] = *ip.first_chunk()?;
            Ipv4Addr::from(core::array::from_fn(|i| ip[i] ^ xor_ip[i])).into()
        }
        2 => {
            let ip: [u8; 16] = *ip.first_chunk()?;
            Ipv6Addr::from(core::array::from_fn(|i| ip[i] ^ xor_ip[i])).into()
        }
        _ => return None,
    };
    let port = u16::from_be_bytes([port0, port1]) ^ xor_port;
    Some(SocketAddr::new(ip.to_canonical(), port))
}

/// CRC-32 (IEEE), combined with the value that STUN asks for.
fn fingerprint(buf: &[u8]) -> u32 {
    let crc = buf.iter().fold(u32::MAX, |crc, &byte| {
        (0..8).fold(crc ^ u32::from(byte), |crc, _| {
            (crc >> 1) ^ (0xedb8_8320 * (crc & 1))
        })
    });
    !crc ^ 0x5354_554e
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// Answers of real servers and our address in them, from Go (`responseTests`).
    const RESPONSES: &[(&str, &str, &str)] = &[
        (
            "google-1",
            "0101000c2112a4422360b11e3ec68ffa93e08007002000080001c7866957856f",
            "72.69.33.45:59028",
        ),
        (
            "google-2",
            "0101000c2112a442f9f121cbde7d7c75923ce271002000080001c7876957856f",
            "72.69.33.45:59029",
        ),
        (
            "stun-sipgate-net-10000",
            "010100442112a442482eb64715e8b28eaead6444000100080001e4ab4845212d0004000800012710d90a44980005000800012711d9747a8a802000080001c5b96957856f80220010566f766964612e6f726720302e393600",
            "72.69.33.45:58539",
        ),
        (
            "stun-powervoip-com-3478",
            "010100242112a4427e57966829f444609d1deaa6000100080001e9d34845212d0004000800010d964d48a9d40005000800010d974d48a9d5",
            "72.69.33.45:59859",
        ),
        (
            "in-process-pion-server",
            "010100242112a442ebc2d36ef471217c4f3e308e8022000a656e64706f696e7465720000002000080001ce665e12a44380280004b699bb02010100242112a442",
            "127.0.0.1:61300",
        ),
        (
            "stuntman-server-ipv6",
            "010100482112a44206f56685d28af3e69ce341e200010014000290ce260200d1b4cfc10038b231fffeef96f6802b001400020d962604a880000200d10000000000c57001002000140002b1dc0710a493b23aa785ea38c219620cd714",
            "[2602:d1:b4cf:c100:38b2:31ff:feef:96f6]:37070",
        ),
        (
            "software-a",
            "010100142112a442ebc2d36ef471217c4f3e308e8022000161000000002000080001ce665e12a443",
            "127.0.0.1:61300",
        ),
        (
            "software-abc",
            "010100142112a442ebc2d36ef471217c4f3e308e8022000361626300002000080001ce665e12a443",
            "127.0.0.1:61300",
        ),
        (
            "no-4in6",
            "010100182112a4424fd5d202dcb37d31fc773306002000140002cd3d2112a4424fd5d202dcb382ce2dc3fcc7",
            "209.180.207.193:60463",
        ),
    ];

    fn unhex(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn responses() {
        for (name, packet, addr) in RESPONSES {
            let packet = unhex(packet);
            let (txn, got) = try_decode(&packet).expect(name);
            assert_eq!(txn.as_bytes(), &packet[8..20], "{name}");
            assert_eq!(got, addr.parse().unwrap(), "{name}");
        }
    }

    #[test]
    fn fingerprints() {
        // The checksum that is in every list of CRCs.
        assert_eq!(fingerprint(b"123456789") ^ 0x5354_554e, 0xcbf4_3926);
    }

    #[test]
    fn our_own_messages() {
        let (txn, request) = new_txn();
        assert_eq!(try_decode_request(&request), Some(txn));
        assert_eq!(try_decode(&request), None);
        // DERP servers that answer in the kernel need it in this place.
        assert_eq!(request[20..22], [0x80, 0x22]);
        assert_eq!(&request[24..32], SOFTWARE.as_bytes());

        for addr in ["1.2.3.4:254", "1.2.3.4:257", "[1::4]:254", "[1::4]:257"] {
            let addr = addr.parse().unwrap();
            let response = response(txn, addr);
            assert_eq!(try_decode(&response), Some((txn, addr)));
            assert_eq!(try_decode_request(&response), None);
        }
    }

    proptest! {
        #[test]
        fn any_packet(packet: Vec<u8>) {
            let _result = (try_decode(&packet), try_decode_request(&packet));
        }

        #[test]
        fn any_attributes(attributes: Vec<u8>, txn: [u8; 12], request: bool) {
            let mut packet = if request { vec![0, 1] } else { vec![1, 1] };
            packet.extend((attributes.len() as u16).to_be_bytes());
            packet.extend([0x21, 0x12, 0xa4, 0x42]);
            packet.extend(txn);
            packet.extend(attributes);
            let _result = (try_decode(&packet), try_decode_request(&packet));
        }

        #[test]
        fn damaged_responses(
            which in 0..RESPONSES.len(),
            len: prop::sample::Index,
            changes: Vec<(prop::sample::Index, u8)>,
        ) {
            let mut packet = unhex(RESPONSES[which].1);
            for (at, byte) in changes {
                let at = at.index(packet.len());
                packet[at] = byte;
            }
            packet.truncate(len.index(packet.len() + 1));
            let _result = (try_decode(&packet), try_decode_request(&packet));
        }
    }
}
