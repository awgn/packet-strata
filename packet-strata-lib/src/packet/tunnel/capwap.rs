//! CAPWAP Data (Control And Provisioning of Wireless Access Points) parser (RFC 5415 / RFC 5416)
//!
//! Implements zero-copy parsing for CAPWAP Data (`UDP 5247`) packets, supporting both
//! IEEE 802.3 Ethernet payloads (`T = 0`) and native IEEE 802.11 Data + LLC/SNAP payloads
//! (`T = 1, WBID = 1`, in both RFC 5416 standard byte order and Cisco WLC byte-swapped Frame Control).
//!
//! # CAPWAP Data Header Format (RFC 5415 Section 4.3)
//!
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |CAPWAP Preamble|  HLEN   |   RID   | WBID    |T|F|L|W|M|K|Flags|
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |          Fragment ID          |     Frag Offset         |Rsvd |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                 (optional) Radio MAC Address                  |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |            (optional) Wireless Specific Information           |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```

use std::fmt::{self, Formatter};

use zerocopy::byteorder::{BigEndian, U32};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::packet::protocol::EtherProto;
use crate::packet::{HeaderParser, PacketHeader};

/// CAPWAP Control UDP port (RFC 5415)
pub const CAPWAP_CONTROL_PORT: u16 = 5246;

/// CAPWAP Data UDP port (RFC 5415)
pub const CAPWAP_DATA_PORT: u16 = 5247;

/// Wireless Binding Identifier (`WBID`) for IEEE 802.11 (RFC 5416)
pub const CAPWAP_WBID_IEEE80211: u8 = 1;

/// Fixed 8-byte CAPWAP Preamble + Base Header.
#[repr(C, packed)]
#[derive(
    FromBytes, IntoBytes, Unaligned, Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable,
)]
pub struct CapwapHeader {
    word0: U32<BigEndian>,
    word1: U32<BigEndian>,
}

impl CapwapHeader {
    /// Returns the 8-bit CAPWAP Preamble (`version << 4 | type`).
    #[inline]
    pub fn preamble(&self) -> u8 {
        (self.word0.get() >> 24) as u8
    }

    /// Returns the 4-bit CAPWAP version (must be `0`).
    #[inline]
    pub fn version(&self) -> u8 {
        self.preamble() >> 4
    }

    /// Returns the 4-bit CAPWAP preamble type (`0` = Plaintext CAPWAP Header, `1` = DTLS Encrypted).
    #[inline]
    pub fn preamble_type(&self) -> u8 {
        self.preamble() & 0x0F
    }

    /// Returns the 5-bit Header Length (`HLEN`) in 4-byte words (including preamble; minimum `2` = 8 bytes).
    #[inline]
    pub fn hlen_words(&self) -> u8 {
        ((self.word0.get() >> 19) & 0x1F) as u8
    }

    /// Returns the total CAPWAP header length in bytes (`HLEN * 4`).
    #[inline]
    pub fn header_len(&self) -> usize {
        (self.hlen_words() as usize) * 4
    }

    /// Returns the 5-bit Radio ID (`RID`).
    #[inline]
    pub fn rid(&self) -> u8 {
        ((self.word0.get() >> 14) & 0x1F) as u8
    }

    /// Returns the 5-bit Wireless Binding ID (`WBID`; `1` = IEEE 802.11).
    #[inline]
    pub fn wbid(&self) -> u8 {
        ((self.word0.get() >> 9) & 0x1F) as u8
    }

    /// Returns true if `T = 1` (native wireless frame specified by `WBID`),
    /// or false if `T = 0` (IEEE 802.3 Ethernet frame).
    #[inline]
    pub fn is_native_wireless(&self) -> bool {
        (self.word0.get() & 0x0100) != 0
    }

    /// Returns true if the `F` (Fragment) bit is set.
    #[inline]
    pub fn is_fragment(&self) -> bool {
        (self.word0.get() & 0x0080) != 0
    }

    /// Returns true if the `L` (Last Fragment) bit is set.
    #[inline]
    pub fn is_last_fragment(&self) -> bool {
        (self.word0.get() & 0x0040) != 0
    }

    /// Returns true if the `W` (Wireless Specific Information) bit is set.
    #[inline]
    pub fn has_wireless_info(&self) -> bool {
        (self.word0.get() & 0x0020) != 0
    }

    /// Returns true if the `M` (Radio MAC Address) bit is set.
    #[inline]
    pub fn has_radio_mac(&self) -> bool {
        (self.word0.get() & 0x0010) != 0
    }

    /// Returns true if the `K` (Data Channel Keep-Alive) bit is set.
    #[inline]
    pub fn is_keepalive(&self) -> bool {
        (self.word0.get() & 0x0008) != 0
    }

    /// Returns the 16-bit CAPWAP Fragment ID.
    #[inline]
    pub fn fragment_id(&self) -> u16 {
        (self.word1.get() >> 16) as u16
    }

    /// Returns the 13-bit CAPWAP Fragment Offset.
    #[inline]
    pub fn fragment_offset(&self) -> u16 {
        ((self.word1.get() >> 3) & 0x1FFF) as u16
    }
}

/// Zero-copy CAPWAP Data header view with optional Radio MAC and Wireless Specific Info bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapwapHeaderOpt<'a> {
    pub header: &'a CapwapHeader,
    pub raw_options: &'a [u8],
}

impl<'a> CapwapHeaderOpt<'a> {
    /// Extracts the Radio MAC Address slice (typically 6 bytes for EUI-48) if `M = 1`.
    #[inline]
    pub fn radio_mac(&self) -> Option<&'a [u8]> {
        if !self.header.has_radio_mac() || self.raw_options.is_empty() {
            return None;
        }
        let mac_len = self.raw_options[0] as usize;
        self.raw_options.get(1..1 + mac_len)
    }
}

impl std::ops::Deref for CapwapHeaderOpt<'_> {
    type Target = CapwapHeader;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.header
    }
}

impl PacketHeader for CapwapHeader {
    const NAME: &'static str = "CapwapHeader";
    type InnerType = u8;

    #[inline]
    fn inner_type(&self) -> Self::InnerType {
        self.wbid()
    }

    #[inline]
    fn total_len(&self, _buf: &[u8]) -> usize {
        self.header_len()
    }

    #[inline]
    fn is_valid(&self) -> bool {
        // Plaintext CAPWAP Data header requires Preamble == 0x00 and HLEN >= 2 (8 bytes)
        self.preamble() == 0x00 && self.hlen_words() >= 2
    }
}

impl HeaderParser for CapwapHeader {
    type Output<'a> = CapwapHeaderOpt<'a>;

    #[inline]
    fn into_view<'a>(header: &'a Self, raw_options: &'a [u8]) -> Self::Output<'a> {
        CapwapHeaderOpt {
            header,
            raw_options,
        }
    }
}

impl fmt::Display for CapwapHeaderOpt<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CAPWAP-Data rid={} wbid={} type={}{}",
            self.rid(),
            self.wbid(),
            if self.is_native_wireless() {
                "802.11"
            } else {
                "802.3"
            },
            if self.is_keepalive() {
                " [keepalive]"
            } else {
                ""
            }
        )
    }
}

/// Quick check whether a UDP payload on port `5247` begins with a plaintext CAPWAP v0 header.
#[inline]
pub fn is_capwap_plaintext(buf: &[u8]) -> bool {
    if buf.len() < 8 || buf[0] != 0x00 {
        return false;
    }
    let hlen_words = (buf[1] >> 3) & 0x1F;
    hlen_words >= 2 && (hlen_words as usize) * 4 <= buf.len()
}

#[inline]
fn try_parse_dot11_with_fc(
    buf: &[u8],
    fc0: u8,
    fc1: u8,
    swapped_16bit: bool,
) -> Option<(EtherProto, &[u8])> {
    if buf.len() < 32 {
        return None;
    }
    // IEEE 802.11 Version == 0, Type == 2 (Data)
    let version = fc0 & 0x03;
    let frame_type = (fc0 >> 2) & 0x03;
    let subtype = (fc0 >> 4) & 0x0F;
    if version != 0 || frame_type != 2 {
        return None;
    }
    // Null Data subtypes (bit 2 of subtype set: Null=0x4, QoS Null=0xC) carry no payload
    if (subtype & 0x04) != 0 {
        return None;
    }
    // Protected bit (bit 6 of fc1): WEP/TKIP/CCMP encrypted payload cannot be detunneled
    if (fc1 & 0x40) != 0 {
        return None;
    }
    // Non-zero 802.11 fragment number (low 4 bits of Sequence Control: byte 22 in LE, byte 23 when Cisco byte-swapped)
    let frag_num = if swapped_16bit {
        buf[23] & 0x0F
    } else {
        buf[22] & 0x0F
    };
    if frag_num != 0 {
        return None;
    }

    let mut offset = 24usize;
    // WDS 4-address format when ToDS=1 and FromDS=1
    if (fc1 & 0x03) == 0x03 {
        offset += 6;
    }

    let is_qos = (subtype & 0x08) != 0;
    let mut is_amsdu = false;
    if is_qos {
        if buf.len() < offset + 2 {
            return None;
        }
        let qos0 = if swapped_16bit {
            buf[offset + 1]
        } else {
            buf[offset]
        };
        is_amsdu = (qos0 & 0x80) != 0;
        offset += 2;
        // +HTC / Order bit adds 4-byte HT Control field on QoS Data frames
        if (fc1 & 0x80) != 0 {
            offset += 4;
        }
    }

    // A-MSDU first subframe starts with 14-byte [DA(6), SA(6), Length(2)] before LLC/SNAP
    if is_amsdu {
        offset += 14;
    }

    // Check 8-byte LLC/SNAP header: DSAP=0xAA, SSAP=0xAA, Ctrl=0x03, OUI=00:00:00 or 00:00:F8
    let snap = buf.get(offset..offset + 8)?;
    if snap[0] == 0xAA
        && snap[1] == 0xAA
        && snap[2] == 0x03
        && snap[3] == 0x00
        && snap[4] == 0x00
        && (snap[5] == 0x00 || snap[5] == 0xF8)
    {
        let ether_proto = EtherProto::from(u16::from_be_bytes([snap[6], snap[7]]));
        Some((ether_proto, &buf[offset + 8..]))
    } else {
        None
    }
}

/// Parses an unencrypted IEEE 802.11 Data / QoS Data MAC header + 8-byte LLC/SNAP header,
/// returning the inner [`EtherProto`] and L3 payload slice.
///
/// When `allow_swapped_fc` is `true` (used for CAPWAP), also supports Cisco WLC's byte-swapped
/// 2-byte 802.11 Frame Control and QoS Control fields.
#[inline]
pub fn parse_ieee80211_llc_snap(
    buf: &[u8],
    allow_swapped_fc: bool,
) -> Option<(EtherProto, &[u8])> {
    if buf.len() < 32 {
        return None;
    }
    if let Some(res) = try_parse_dot11_with_fc(buf, buf[0], buf[1], false) {
        return Some(res);
    }
    if allow_swapped_fc {
        return try_parse_dot11_with_fc(buf, buf[1], buf[0], true);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_capwap_eth_and_80211_helpers() {
        assert_eq!(std::mem::size_of::<CapwapHeader>(), 8);
        let raw_eth = [0x00, 0x10, 0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff];
        let (cw, rest) = CapwapHeader::from_bytes(&raw_eth).unwrap();
        assert_eq!(cw.version(), 0);
        assert_eq!(cw.hlen_words(), 2);
        assert_eq!(cw.rid(), 1);
        assert_eq!(cw.wbid(), 1);
        assert!(!cw.is_native_wireless());
        assert_eq!(rest, &[0xff]);
    }
}
