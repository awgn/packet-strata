//! NSH (Network Service Header) parser (RFC 8300, `EtherType 0x894F`)
//!
//! Implements zero-copy parsing for Service Function Chaining (SFC) Network Service Headers
//! carried over Ethernet (`0x894F`), VXLAN-GPE (`Next Protocol 0x04`), or Geneve (`0x894F`).
//!
//! # NSH Header Format (RFC 8300)
//!
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |Ver|O|U|    TTL    |   Length  |U|U|U|U|MD Type| Next Protocol |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |          Service Path Identifier (SPI)        | Service Index |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                Context Headers ((Length - 2) * 4)             |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```

use std::fmt::{self, Formatter};

use zerocopy::byteorder::{BigEndian, U16, U32};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::packet::protocol::EtherProto;
use crate::packet::{HeaderParser, PacketHeader};

/// NSH Next Protocol values (RFC 8300 Section 9.4)
pub mod nsh_proto {
    pub const IPV4: u8 = 0x01;
    pub const IPV6: u8 = 0x02;
    pub const ETHERNET: u8 = 0x03;
    pub const NSH: u8 = 0x04;
    pub const MPLS: u8 = 0x05;
}

/// Fixed 8-byte NSH Base Header + Service Path Header.
#[repr(C, packed)]
#[derive(
    FromBytes, IntoBytes, Unaligned, Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable,
)]
pub struct NshHeader {
    ver_flags_ttl_len: U16<BigEndian>,
    md_type: u8,
    next_protocol: u8,
    spi_si: U32<BigEndian>,
}

impl NshHeader {
    /// Returns the 2-bit NSH version (must be `0` per RFC 8300).
    #[inline]
    pub fn version(&self) -> u8 {
        ((self.ver_flags_ttl_len.get() >> 14) & 0x03) as u8
    }

    /// Returns true if the `O` (Operations, Administration, and Maintenance) bit is set.
    #[inline]
    pub fn is_oam(&self) -> bool {
        (self.ver_flags_ttl_len.get() & 0x2000) != 0
    }

    /// Returns the 6-bit Service Plane TTL.
    #[inline]
    pub fn ttl(&self) -> u8 {
        ((self.ver_flags_ttl_len.get() >> 6) & 0x3F) as u8
    }

    /// Returns the total NSH length in 4-byte words (`>= 2`; `6` for MD Type 1).
    #[inline]
    pub fn length_words(&self) -> u8 {
        (self.ver_flags_ttl_len.get() & 0x3F) as u8
    }

    /// Returns the total NSH header length in bytes (`length_words * 4`).
    #[inline]
    pub fn header_len(&self) -> usize {
        (self.length_words() as usize) * 4
    }

    /// Returns the 4-bit Metadata Type (`MD Type`: `1` = Fixed 16B Context, `2` = Variable TLVs).
    #[inline]
    pub fn md_type(&self) -> u8 {
        self.md_type & 0x0F
    }

    /// Returns the 8-bit NSH Next Protocol code (`1` = IPv4, `2` = IPv6, `3` = Ethernet, `4` = NSH, `5` = MPLS).
    #[inline]
    pub fn next_protocol(&self) -> u8 {
        self.next_protocol
    }

    /// Maps `next_protocol` to an [`EtherProto`] if recognized.
    #[inline]
    pub fn inner_ether_proto(&self) -> Option<EtherProto> {
        match self.next_protocol {
            nsh_proto::IPV4 => Some(EtherProto::IPV4),
            nsh_proto::IPV6 => Some(EtherProto::IPV6),
            nsh_proto::ETHERNET => Some(EtherProto::TEB),
            nsh_proto::NSH => Some(EtherProto::NSH),
            nsh_proto::MPLS => Some(EtherProto::MPLS_UC),
            _ => None,
        }
    }

    /// Returns the 24-bit Service Path Identifier (`SPI`).
    #[inline]
    pub fn service_path_id(&self) -> u32 {
        (self.spi_si.get() >> 8) & 0x00FF_FFFF
    }

    /// Returns the 8-bit Service Index (`SI`).
    #[inline]
    pub fn service_index(&self) -> u8 {
        (self.spi_si.get() & 0xFF) as u8
    }
}

/// Zero-copy parsed NSH view with fixed Base+Service-Path header and variable Context Headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NshHeaderOpt<'a> {
    pub header: &'a NshHeader,
    pub raw_context: &'a [u8],
}

impl<'a> NshHeaderOpt<'a> {
    /// Returns the four 32-bit fixed Context Headers when `MD Type == 1` (`16` context bytes).
    #[inline]
    pub fn md1_context(&self) -> Option<[u32; 4]> {
        if self.header.md_type() == 1 && self.raw_context.len() == 16 {
            Some([
                u32::from_be_bytes([
                    self.raw_context[0],
                    self.raw_context[1],
                    self.raw_context[2],
                    self.raw_context[3],
                ]),
                u32::from_be_bytes([
                    self.raw_context[4],
                    self.raw_context[5],
                    self.raw_context[6],
                    self.raw_context[7],
                ]),
                u32::from_be_bytes([
                    self.raw_context[8],
                    self.raw_context[9],
                    self.raw_context[10],
                    self.raw_context[11],
                ]),
                u32::from_be_bytes([
                    self.raw_context[12],
                    self.raw_context[13],
                    self.raw_context[14],
                    self.raw_context[15],
                ]),
            ])
        } else {
            None
        }
    }
}

impl std::ops::Deref for NshHeaderOpt<'_> {
    type Target = NshHeader;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.header
    }
}

impl PacketHeader for NshHeader {
    const NAME: &'static str = "NshHeader";
    type InnerType = u8;

    #[inline]
    fn inner_type(&self) -> Self::InnerType {
        self.next_protocol()
    }

    #[inline]
    fn total_len(&self, _buf: &[u8]) -> usize {
        self.header_len()
    }

    #[inline]
    fn is_valid(&self) -> bool {
        let len = self.length_words();
        let md = self.md_type();
        if self.version() != 0 || len < 2 || md == 0 || md == 0x0F {
            return false;
        }
        if md == 1 && len != 6 {
            return false;
        }
        true
    }
}

impl HeaderParser for NshHeader {
    type Output<'a> = NshHeaderOpt<'a>;

    #[inline]
    fn into_view<'a>(header: &'a Self, raw_options: &'a [u8]) -> Self::Output<'a> {
        NshHeaderOpt {
            header,
            raw_context: raw_options,
        }
    }
}

impl fmt::Display for NshHeaderOpt<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "NSH spi={} si={} md={} ttl={} proto=0x{:02x}",
            self.service_path_id(),
            self.service_index(),
            self.md_type(),
            self.ttl(),
            self.next_protocol()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nsh_md1_parse() {
        assert_eq!(std::mem::size_of::<NshHeader>(), 8);
        let raw = [
            0x00, 0x06, 0x01, 0x01, // ver=0, len=6 (24B), md=1, proto=1 (IPv4)
            0x00, 0x00, 0x01, 0x02, // spi=1, si=2
            0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, // 4 context words
            0x45, 0x00,
        ];
        let (nsh, rest) = NshHeader::from_bytes(&raw).unwrap();
        assert_eq!(nsh.service_path_id(), 1);
        assert_eq!(nsh.service_index(), 2);
        assert_eq!(nsh.md1_context(), Some([1, 2, 3, 4]));
        assert_eq!(nsh.inner_ether_proto(), Some(EtherProto::IPV4));
        assert_eq!(rest, &[0x45, 0x00]);
    }
}
