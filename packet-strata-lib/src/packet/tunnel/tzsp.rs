//! TZSP (TaZmen Sniffer Protocol) parser (`UDP 37008`)
//!
//! Implements zero-copy parsing for TZSP remote packet mirroring, widely used by
//! MikroTik RouterOS Packet Sniffer, Aruba/Tazmen wireless sensors, and network probes.
//!
//! # TZSP Header Format
//!
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |    Version    |     Type      |     Encapsulated Protocol     |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                  Tagged Fields (variable) ...                 |
//! |  0x00 = PADDING (1B), 0x01 = END (1B), other = Tag|Len|Val    |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```

use std::fmt::{self, Formatter};

use zerocopy::byteorder::{BigEndian, U16};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::packet::{HeaderParser, PacketHeader, PacketHeaderError};

/// TZSP default UDP destination port (`0x9090` = `37008`)
pub const TZSP_PORT: u16 = 37008;

/// TZSP packet types
pub mod tzsp_type {
    /// Packet received by the sensor (followed by tagged list + inner frame)
    pub const RECEIVED_TAG_LIST: u8 = 0;
    /// Packet for transmit (followed by tagged list + inner frame)
    pub const PACKET_FOR_TRANSMIT: u8 = 1;
    /// Reserved
    pub const RESERVED: u8 = 2;
    /// Configuration frame (no inner packet)
    pub const CONFIGURATION: u8 = 3;
    /// Keepalive frame (no inner packet; tagged fields optional)
    pub const KEEPALIVE: u8 = 4;
    /// Port opener frame (no inner packet)
    pub const PORT_OPENER: u8 = 5;
}

/// TZSP encapsulated link-layer protocol codes
pub mod tzsp_encap {
    pub const ETHERNET: u16 = 1;
    pub const TOKEN_RING: u16 = 2;
    pub const SLIP: u16 = 3;
    pub const PPP: u16 = 4;
    pub const FDDI: u16 = 5;
    pub const RAW_UO: u16 = 7;
    pub const RAW_IP: u16 = 12;
    pub const IEEE_802_11: u16 = 18;
    pub const PRISM_HEADER: u16 = 119;
    pub const WLAN_AVS: u16 = 127;
}

/// TZSP tag codes
pub mod tzsp_tag {
    pub const PADDING: u8 = 0x00;
    pub const END: u8 = 0x01;
    pub const RAW_RSSI: u8 = 0x0A;
    pub const SNR: u8 = 0x0B;
    pub const DATA_RATE: u8 = 0x0C;
    pub const TIMESTAMP: u8 = 0x0D;
    pub const CONTENTION_FREE: u8 = 0x0F;
    pub const DECRYPTED: u8 = 0x10;
    pub const FCS_ERROR: u8 = 0x11;
    pub const RX_CHANNEL: u8 = 0x12;
    pub const PACKET_COUNT: u8 = 0x28;
    pub const RX_FRAME_LENGTH: u8 = 0x29;
    pub const WLAN_RADIO_HDR_SERIAL: u8 = 0x3C;
}

/// Fixed 4-byte TZSP header preceding the variable-length TLV tag list.
#[repr(C, packed)]
#[derive(
    FromBytes, IntoBytes, Unaligned, Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable,
)]
pub struct TzspHeader {
    version: u8,
    packet_type: u8,
    encap_protocol: U16<BigEndian>,
}

impl TzspHeader {
    /// Returns the TZSP version (must be `1`).
    #[inline]
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Returns the TZSP packet type (`0` = Received, `1` = Transmit, `4` = Keepalive, etc.).
    #[inline]
    pub fn packet_type(&self) -> u8 {
        self.packet_type
    }

    /// Returns the 16-bit TZSP encapsulated protocol (`1` = Ethernet, `18` = IEEE 802.11, `4` = PPP, `7`/`12` = Raw IP).
    #[inline]
    pub fn encap_protocol(&self) -> u16 {
        self.encap_protocol.get()
    }

    /// Returns true if this TZSP message carries an encapsulated packet (`Type 0` or `Type 1`).
    #[inline]
    pub fn has_payload(&self) -> bool {
        matches!(
            self.packet_type,
            tzsp_type::RECEIVED_TAG_LIST | tzsp_type::PACKET_FOR_TRANSMIT
        )
    }

    /// Scans the variable-length TZSP tagged fields starting at `buf[4..]` and returns
    /// the total TZSP header length (including `END` tag `0x01`) if valid.
    #[inline]
    pub fn compute_header_len(&self, buf: &[u8]) -> Option<usize> {
        if buf.len() < Self::FIXED_LEN {
            return None;
        }
        if self.packet_type == tzsp_type::KEEPALIVE && buf.len() == Self::FIXED_LEN {
            return Some(Self::FIXED_LEN);
        }

        let mut offset = Self::FIXED_LEN;
        while offset < buf.len() {
            let tag = buf[offset];
            offset += 1;
            match tag {
                tzsp_tag::PADDING => continue,
                tzsp_tag::END => return Some(offset),
                _ => {
                    if offset >= buf.len() {
                        return None;
                    }
                    let len = buf[offset] as usize;
                    offset += 1;
                    offset = offset.checked_add(len)?;
                    if offset > buf.len() {
                        return None;
                    }
                }
            }
        }
        None
    }
}

/// A single TZSP TLV option yielded by [`TzspTagIter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TzspTag<'a> {
    pub tag: u8,
    pub value: &'a [u8],
}

/// Iterator over non-padding TZSP TLV tags before `END` (`0x01`).
pub struct TzspTagIter<'a> {
    buf: &'a [u8],
}

impl<'a> Iterator for TzspTagIter<'a> {
    type Item = TzspTag<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        while !self.buf.is_empty() {
            let tag = self.buf[0];
            self.buf = &self.buf[1..];
            match tag {
                tzsp_tag::PADDING => continue,
                tzsp_tag::END => {
                    self.buf = &[];
                    return None;
                }
                _ => {
                    if self.buf.is_empty() {
                        self.buf = &[];
                        return None;
                    }
                    let len = self.buf[0] as usize;
                    self.buf = &self.buf[1..];
                    if self.buf.len() < len {
                        self.buf = &[];
                        return None;
                    }
                    let value = &self.buf[..len];
                    self.buf = &self.buf[len..];
                    return Some(TzspTag { tag, value });
                }
            }
        }
        None
    }
}

/// Parsed zero-copy TZSP header with access to its variable-length TLV tag slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TzspHeaderOpt<'a> {
    pub header: &'a TzspHeader,
    pub raw_tags: &'a [u8],
}

impl<'a> TzspHeaderOpt<'a> {
    /// Strict TZSP parser that validates `version == 1`, `packet_type <= 5`, and terminating `END` tag.
    #[inline]
    pub fn parse(buf: &'a [u8]) -> Result<(Self, &'a [u8]), PacketHeaderError> {
        TzspHeader::from_bytes(buf)
    }

    /// Iterates over the parsed TLV tags in this TZSP header.
    #[inline]
    pub fn tags(&self) -> TzspTagIter<'a> {
        TzspTagIter { buf: self.raw_tags }
    }
}

impl std::ops::Deref for TzspHeaderOpt<'_> {
    type Target = TzspHeader;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.header
    }
}

impl PacketHeader for TzspHeader {
    const NAME: &'static str = "TzspHeader";
    type InnerType = u16;

    #[inline]
    fn inner_type(&self) -> Self::InnerType {
        self.encap_protocol()
    }

    #[inline]
    fn total_len(&self, buf: &[u8]) -> usize {
        // Return `buf.len() + 1` on unterminated TLV list so `HeaderParser::from_bytes` rejects it cleanly
        self.compute_header_len(buf)
            .unwrap_or_else(|| buf.len().saturating_add(1))
    }

    #[inline]
    fn is_valid(&self) -> bool {
        self.version == 1 && self.packet_type <= tzsp_type::PORT_OPENER
    }
}

impl HeaderParser for TzspHeader {
    type Output<'a> = TzspHeaderOpt<'a>;

    #[inline]
    fn into_view<'a>(header: &'a Self, raw_options: &'a [u8]) -> Self::Output<'a> {
        TzspHeaderOpt {
            header,
            raw_tags: raw_options,
        }
    }
}

impl fmt::Display for TzspHeaderOpt<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "TZSP v{} type={} encap={}",
            self.version(),
            self.packet_type(),
            self.encap_protocol()
        )
    }
}

/// Quick check whether a UDP payload on port `37008` starts with a valid TZSP v1 header.
#[inline]
pub fn is_tzsp_payload(buf: &[u8]) -> bool {
    buf.len() >= 4 && buf[0] == 1 && buf[1] <= tzsp_type::PORT_OPENER
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tzsp_parse_with_tags() {
        let buf = [
            0x01, 0x00, 0x00, 0x01, // v1, type=0, encap=1 (Ethernet)
            0x0A, 0x01, 0xC9, // RSSI = -55
            0x12, 0x01, 0x06, // Channel = 6
            0x00, // PADDING
            0x01, // END
            0xde, 0xad, 0xbe, 0xef,
        ];
        let (tzsp, rest) = TzspHeader::from_bytes(&buf).unwrap();
        assert_eq!(tzsp.version(), 1);
        assert_eq!(tzsp.packet_type(), 0);
        assert_eq!(tzsp.encap_protocol(), tzsp_encap::ETHERNET);
        assert!(tzsp.has_payload());
        let tags: Vec<_> = tzsp.tags().collect();
        assert_eq!(tags.len(), 2);
        assert_eq!(tags[0].tag, tzsp_tag::RAW_RSSI);
        assert_eq!(tags[0].value, &[0xC9]);
        assert_eq!(tags[1].tag, tzsp_tag::RX_CHANNEL);
        assert_eq!(tags[1].value, &[0x06]);
        assert_eq!(rest, &[0xde, 0xad, 0xbe, 0xef]);
    }

    #[test]
    fn test_tzsp_missing_end_tag_rejected() {
        let bad = [0x01, 0x00, 0x00, 0x01, 0x0A, 0x01, 0xC9];
        assert!(TzspHeader::from_bytes(&bad).is_err());
    }
}
