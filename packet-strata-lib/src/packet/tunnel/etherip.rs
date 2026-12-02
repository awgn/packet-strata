//! EtherIP (Ethernet-within-IP) protocol parser
//!
//! This module implements parsing for EtherIP as defined in RFC 3378.
//! EtherIP carries a complete Ethernet frame directly in an IP datagram,
//! identified by IP protocol number 97 (IPv4 protocol or IPv6 next header).
//!
//! # EtherIP Header Format
//!
//! ```text
//!  0                   1
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |VERSION|       RESERVED        |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```
//!
//! # Key characteristics
//!
//! - IP protocol number: 97
//! - Header length: 2 bytes
//! - VERSION: MUST be 3; RESERVED: MUST be 0, so the conformant header is `0x3000`
//! - Encapsulates a complete Ethernet frame (without FCS)
//!
//! # Reversed version field
//!
//! Older BSD stacks put the version in the low nibble of the first byte and send
//! `0x0300` instead of `0x3000` (FreeBSD's gif(4) still has an option to accept and
//! send this form). Both values are accepted; [`EtherIpHeader::is_reversed`] tells
//! them apart. Any other value is rejected, since the header carries no other
//! information that could confirm the payload is Ethernet.
//!
//! # Examples
//!
//! ```
//! use packet_strata::packet::tunnel::etherip::EtherIpHeader;
//! use packet_strata::packet::protocol::EtherProto;
//! use packet_strata::packet::{HeaderParser, PacketHeader};
//!
//! let packet = vec![
//!     0x30, 0x00, // Version 3, reserved 0
//!     // ... Ethernet frame follows ...
//! ];
//!
//! let (header, payload) = EtherIpHeader::from_bytes(&packet).unwrap();
//! assert_eq!(header.version(), 3);
//! assert!(!header.is_reversed());
//! assert_eq!(header.inner_type(), EtherProto::TEB);
//! assert!(payload.is_empty());
//! ```

use std::fmt::{self, Formatter};

use zerocopy::byteorder::{BigEndian, U16};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::packet::protocol::EtherProto;
use crate::packet::{HeaderParser, PacketHeader};

/// EtherIP version number (RFC 3378)
pub const ETHERIP_VERSION: u8 = 3;

/// Header value sent by RFC 3378 conformant implementations (version 3, reserved 0)
pub const ETHERIP_HEADER: u16 = 0x3000;

/// Header value sent by older BSD implementations (version in the wrong nibble)
pub const ETHERIP_HEADER_REVERSED: u16 = 0x0300;

/// EtherIP header as defined in RFC 3378 (2 bytes)
#[repr(C, packed)]
#[derive(
    FromBytes, IntoBytes, Unaligned, Debug, Clone, Copy, KnownLayout, Immutable, PartialEq, Eq, Hash,
)]
pub struct EtherIpHeader {
    version_reserved: U16<BigEndian>,
}

impl EtherIpHeader {
    /// Returns the raw 16-bit header value
    #[inline]
    pub fn raw(&self) -> u16 {
        self.version_reserved.get()
    }

    /// Returns true if the header uses the reversed, pre-RFC encoding (`0x0300`)
    #[inline]
    pub fn is_reversed(&self) -> bool {
        self.raw() == ETHERIP_HEADER_REVERSED
    }

    /// Returns the EtherIP version
    ///
    /// For the reversed encoding the version is read from the nibble where it was
    /// actually sent, so both accepted forms report 3.
    #[inline]
    pub fn version(&self) -> u8 {
        if self.is_reversed() {
            ETHERIP_VERSION
        } else {
            (self.raw() >> 12) as u8
        }
    }

    /// Returns the 12-bit RESERVED field
    ///
    /// For the RFC 3378 layout (`[VERSION:4 | RESERVED:12]`) these are bits 4..15
    /// (`raw & 0x0FFF`). For the reversed pre-RFC layout (`[RES:4 | VERSION:4 | PAD:8]`)
    /// the version occupies bits 4..7, so the 12 reserved/padding bits are bits 0..3
    /// and 8..15 (`((raw >> 4) & 0x0F00) | (raw & 0x00FF)`), reporting `0` for `0x0300`.
    #[inline]
    pub fn reserved(&self) -> u16 {
        let raw = self.raw();
        if self.is_reversed() {
            ((raw >> 4) & 0x0F00) | (raw & 0x00FF)
        } else {
            raw & 0x0FFF
        }
    }

    /// Returns true if the header is the conformant (`0x3000`) or the reversed (`0x0300`) form
    #[inline]
    fn is_valid(&self) -> bool {
        matches!(self.raw(), ETHERIP_HEADER | ETHERIP_HEADER_REVERSED)
    }
}

/// Returns true if `buf` starts with an accepted EtherIP header (`0x3000` or `0x0300`)
///
/// Used to decide whether an IP protocol 97 payload is entered as a tunnel: any
/// other value leaves the packet at its outer IP layer instead of failing it.
#[inline]
pub fn is_etherip_header(buf: &[u8]) -> bool {
    matches!(
        buf.first_chunk::<2>().map(|b| u16::from_be_bytes(*b)),
        Some(ETHERIP_HEADER | ETHERIP_HEADER_REVERSED)
    )
}

impl PacketHeader for EtherIpHeader {
    const NAME: &'static str = "EtherIpHeader";
    type InnerType = EtherProto;

    #[inline]
    fn inner_type(&self) -> Self::InnerType {
        // EtherIP always encapsulates Ethernet frames
        EtherProto::TEB
    }

    #[inline]
    fn total_len(&self, _buf: &[u8]) -> usize {
        Self::FIXED_LEN
    }

    #[inline]
    fn is_valid(&self) -> bool {
        self.is_valid()
    }
}

impl HeaderParser for EtherIpHeader {
    type Output<'a> = &'a EtherIpHeader;

    #[inline]
    fn into_view<'a>(header: &'a Self, _raw_options: &'a [u8]) -> Self::Output<'a> {
        header
    }
}

impl fmt::Display for EtherIpHeader {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "EtherIP v{}", self.version())?;
        if self.is_reversed() {
            write!(f, " [reversed]")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::PacketHeaderError;

    #[test]
    fn test_etherip_header_size() {
        assert_eq!(std::mem::size_of::<EtherIpHeader>(), 2);
        assert_eq!(EtherIpHeader::FIXED_LEN, 2);
    }

    #[test]
    fn test_etherip_conformant_header() {
        let packet = [0x30, 0x00, 0xAA, 0xBB];
        let (header, payload) = EtherIpHeader::from_bytes(&packet).unwrap();
        assert_eq!(header.raw(), 0x3000);
        assert_eq!(header.version(), 3);
        assert_eq!(header.reserved(), 0);
        assert!(!header.is_reversed());
        assert_eq!(header.inner_type(), EtherProto::TEB);
        assert_eq!(payload, &[0xAA, 0xBB]);
    }

    #[test]
    fn test_etherip_reversed_header() {
        let packet = [0x03, 0x00, 0xAA];
        let (header, payload) = EtherIpHeader::from_bytes(&packet).unwrap();
        assert_eq!(header.raw(), 0x0300);
        assert_eq!(header.version(), 3);
        assert_eq!(header.reserved(), 0);
        assert!(header.is_reversed());
        assert_eq!(payload, &[0xAA]);
    }

    #[test]
    fn test_etherip_reserved_bitmask_endianness() {
        let raw_bytes = [0x3A, 0xBC];
        let header = EtherIpHeader::ref_from_bytes(&raw_bytes).unwrap();
        assert_eq!(header.raw(), 0x3ABC);
        assert_eq!(header.version(), 3);
        assert_eq!(header.reserved(), 0x0ABC);
        assert!(!header.is_reversed());
    }

    #[test]
    fn test_etherip_rejects_other_values() {
        for raw in [
            0x0000u16, 0x2000, 0x4000, 0x3001, 0x3800, 0x0301, 0x0030, 0xFFFF,
        ] {
            let packet = raw.to_be_bytes();
            assert!(
                matches!(
                    EtherIpHeader::from_bytes(&packet),
                    Err(PacketHeaderError::Invalid(_))
                ),
                "0x{raw:04x} must be rejected"
            );
        }
    }

    #[test]
    fn test_etherip_too_short() {
        assert!(matches!(
            EtherIpHeader::from_bytes(&[]),
            Err(PacketHeaderError::TooShort(_))
        ));
        assert!(matches!(
            EtherIpHeader::from_bytes(&[0x30]),
            Err(PacketHeaderError::TooShort(_))
        ));
    }

    #[test]
    fn test_is_etherip_header() {
        assert!(is_etherip_header(&[0x30, 0x00]));
        assert!(is_etherip_header(&[0x03, 0x00, 0xFF]));
        assert!(!is_etherip_header(&[0x30]));
        assert!(!is_etherip_header(&[]));
        assert!(!is_etherip_header(&[0x30, 0x01]));
        assert!(!is_etherip_header(&[0x00, 0x00]));
    }

    #[test]
    fn test_etherip_display() {
        let (header, _) = EtherIpHeader::from_bytes(&[0x30, 0x00]).unwrap();
        assert_eq!(header.to_string(), "EtherIP v3");
        let (header, _) = EtherIpHeader::from_bytes(&[0x03, 0x00]).unwrap();
        assert_eq!(header.to_string(), "EtherIP v3 [reversed]");
    }
}
