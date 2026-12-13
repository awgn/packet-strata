//! GUE (Generic UDP Encapsulation) parser (`draft-ietf-intarea-gue`, `UDP 6080`)
//!
//! Implements zero-copy parsing for both GUE Variant 0 (extensible IP-protocol header with
//! optional flags/fields such as VNID) and GUE Variant 1 (direct 0-byte IPv4/IPv6 encapsulation).
//!
//! # GUE Variant 0 Format
//!
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! | 0 |C|   hlen  |  Proto/ctype  |             Flags             |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                   Fields (optional, hlen * 4)                 |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```
//!
//! # GUE Variant 1 Format (Direct IPv4 / IPv6)
//!
//! Top two bits of byte 0 are `0b01`:
//! - `0b0100_xxxx` (`0x4x`): Direct IPv4 packet (0-byte GUE header)
//! - `0b0110_xxxx` (`0x6x`): Direct IPv6 packet (0-byte GUE header)

use std::fmt::{self, Formatter};

use zerocopy::byteorder::{BigEndian, U16};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::packet::protocol::IpProto;
use crate::packet::{HeaderParser, PacketHeader, PacketHeaderError};

/// Default IANA-assigned UDP destination port for GUE (`6080`)
pub const GUE_PORT: u16 = 6080;

/// GUE Variant 0 option flag bit 0 (`0x8000`): 32-bit Virtual Network Identifier (VNID) present
pub const GUE_FLAG_VNID: u16 = 0x8000;

/// Fixed 4-byte GUE Variant 0 header.
#[repr(C, packed)]
#[derive(
    FromBytes, IntoBytes, Unaligned, Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable,
)]
pub struct GueVariant0Header {
    ver_c_hlen: u8,
    proto_ctype: u8,
    flags: U16<BigEndian>,
}

impl GueVariant0Header {
    /// Returns the 2-bit GUE variant (`0` for Variant 0).
    #[inline]
    pub fn variant(&self) -> u8 {
        self.ver_c_hlen >> 6
    }

    /// Returns true if the `C` (Control message) bit is set.
    #[inline]
    pub fn is_control(&self) -> bool {
        (self.ver_c_hlen & 0x20) != 0
    }

    /// Returns the 5-bit `hlen` field (length of optional fields in 4-byte words, excluding the base 4 bytes).
    #[inline]
    pub fn hlen_words(&self) -> u8 {
        self.ver_c_hlen & 0x1F
    }

    /// Returns the total GUE Variant 0 header length in bytes (`4 + hlen * 4`).
    #[inline]
    pub fn header_len(&self) -> usize {
        Self::FIXED_LEN + (self.hlen_words() as usize) * 4
    }

    /// Returns the 8-bit `Proto/ctype` field raw value.
    #[inline]
    pub fn proto_ctype_raw(&self) -> u8 {
        self.proto_ctype
    }

    /// Returns the encapsulated IANA [`IpProto`] (valid when `!self.is_control()`).
    #[inline]
    pub fn protocol(&self) -> IpProto {
        IpProto::from(self.proto_ctype)
    }

    /// Returns the 16-bit GUE option flags bitmap.
    #[inline]
    pub fn flags(&self) -> u16 {
        self.flags.get()
    }
}

/// Zero-copy view of a GUE Variant 0 header and its optional extension fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GueVariant0Opt<'a> {
    pub header: &'a GueVariant0Header,
    pub raw_options: &'a [u8],
}

impl<'a> GueVariant0Opt<'a> {
    /// Returns the 32-bit GUE Virtual Network Identifier (`VNID`) when flag `0x8000` is set.
    #[inline]
    pub fn vnid(&self) -> Option<u32> {
        if (self.header.flags() & GUE_FLAG_VNID) != 0 && self.raw_options.len() >= 4 {
            Some(u32::from_be_bytes([
                self.raw_options[0],
                self.raw_options[1],
                self.raw_options[2],
                self.raw_options[3],
            ]))
        } else {
            None
        }
    }
}

impl std::ops::Deref for GueVariant0Opt<'_> {
    type Target = GueVariant0Header;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.header
    }
}

impl PacketHeader for GueVariant0Header {
    const NAME: &'static str = "GueVariant0Header";
    type InnerType = IpProto;

    #[inline]
    fn inner_type(&self) -> Self::InnerType {
        self.protocol()
    }

    #[inline]
    fn total_len(&self, _buf: &[u8]) -> usize {
        self.header_len()
    }

    #[inline]
    fn is_valid(&self) -> bool {
        self.variant() == 0
    }
}

impl HeaderParser for GueVariant0Header {
    type Output<'a> = GueVariant0Opt<'a>;

    #[inline]
    fn into_view<'a>(header: &'a Self, raw_options: &'a [u8]) -> Self::Output<'a> {
        GueVariant0Opt {
            header,
            raw_options,
        }
    }
}

/// Unified GUE header supporting both Variant 0 (with optional fields) and Variant 1 (direct IPv4/IPv6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GueHeader<'a> {
    /// GUE Variant 0 (`4 + hlen * 4` bytes)
    Variant0(GueVariant0Opt<'a>),
    /// GUE Variant 1 (`0` bytes; direct IPv4 `ip_version = 4` or IPv6 `ip_version = 6`)
    Variant1 { ip_version: u8 },
}

impl<'a> GueHeader<'a> {
    /// Parses a GUE Variant 0 or Variant 1 header from `buf`.
    #[inline]
    pub fn parse(buf: &'a [u8]) -> Result<(Self, &'a [u8]), PacketHeaderError> {
        if buf.is_empty() {
            return Err(PacketHeaderError::TooShort("GueHeader"));
        }
        match buf[0] >> 6 {
            0 => {
                let (v0, rest) = GueVariant0Header::from_bytes(buf)?;
                Ok((Self::Variant0(v0), rest))
            }
            1 => {
                let ip_ver = buf[0] >> 4;
                if (ip_ver == 4 && buf.len() >= 20) || (ip_ver == 6 && buf.len() >= 40) {
                    Ok((Self::Variant1 { ip_version: ip_ver }, buf))
                } else {
                    Err(PacketHeaderError::Invalid("GueHeader: invalid Variant 1 IP header"))
                }
            }
            _ => Err(PacketHeaderError::Invalid("GueHeader: unsupported variant")),
        }
    }

    /// Returns the optional 32-bit GUE Virtual Network Identifier (`VNID`) if present.
    #[inline]
    pub fn vnid(&self) -> Option<u32> {
        match self {
            Self::Variant0(v0) => v0.vnid(),
            Self::Variant1 { .. } => None,
        }
    }
}

impl fmt::Display for GueHeader<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Variant0(v0) => {
                if v0.is_control() {
                    write!(f, "GUE v0 ctrl={}", v0.proto_ctype_raw())
                } else {
                    write!(f, "GUE v0 proto={}", v0.protocol())?;
                    if let Some(vnid) = v0.vnid() {
                        write!(f, " vnid=0x{:x}", vnid)?;
                    }
                    Ok(())
                }
            }
            Self::Variant1 { ip_version } => write!(f, "GUE v1 direct-ipv{}", ip_version),
        }
    }
}

/// Fast validation check for UDP payloads on port `6080`.
#[inline]
pub fn is_gue_payload(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return false;
    }
    match buf[0] >> 6 {
        0 => {
            let hlen = (buf[0] & 0x1F) as usize;
            buf.len() >= 4 + hlen * 4
        }
        1 => {
            let ver = buf[0] >> 4;
            (ver == 4 && buf.len() >= 20) || (ver == 6 && buf.len() >= 40)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gue_v0_and_v1_parse() {
        assert!(std::mem::size_of::<GueHeader<'_>>() <= 24);
        let raw_v0 = [0x01, 143, 0x80, 0x00, 0x00, 0x11, 0x22, 0x33, 0xaa];
        let (g0, r0) = GueHeader::parse(&raw_v0).unwrap();
        assert_eq!(g0.vnid(), Some(0x00112233));
        assert_eq!(r0, &[0xaa]);

        let mut raw_v1 = [0u8; 20];
        raw_v1[0] = 0x45;
        let (g1, r1) = GueHeader::parse(&raw_v1).unwrap();
        assert_eq!(g1, GueHeader::Variant1 { ip_version: 4 });
        assert_eq!(r1.len(), 20);
    }
}
