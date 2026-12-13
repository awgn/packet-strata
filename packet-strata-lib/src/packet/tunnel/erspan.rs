//! ERSPAN (Encapsulated Remote Switch Port Analyzer) Type I, II, and III parser
//!
//! Implements zero-copy parsing for Cisco ERSPAN traffic mirroring over GRE
//! (`draft-foschiano-erspan-03`):
//!
//! - **ERSPAN Type I**: GRE protocol `0x88BE` without Sequence Number (`S=0`).
//!   Has a 0-byte ERSPAN header; the mirrored Ethernet frame follows the GRE header directly.
//! - **ERSPAN Type II**: GRE protocol `0x88BE` with Sequence Number (`S=1`).
//!   Has an 8-byte ERSPAN header (`Version = 1`) carrying VLAN, COS, Encap Type,
//!   Truncation bit, 10-bit Span/Session ID, and 20-bit Port Index, followed by Ethernet.
//! - **ERSPAN Type III**: GRE protocol `0x22EB` (`Version = 2`).
//!   Has a 12-byte fixed header carrying VLAN, COS, BSO, Truncation bit, 10-bit Session ID,
//!   32-bit Timestamp, 16-bit SGT (Security Group Tag), Frame Type (`0` = Ethernet, `2` = IP),
//!   6-bit Hardware ID, Direction (`0` = Ingress, `1` = Egress), Timestamp Granularity,
//!   and an optional 8-byte Platform-Specific Subheader when `O = 1`.

use std::fmt::{self, Formatter};

use zerocopy::byteorder::{BigEndian, U16, U32};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Ref, Unaligned};

use crate::packet::protocol::EtherProto;
use crate::packet::{HeaderParser, PacketHeader, PacketHeaderError};

/// ERSPAN Type II Header (`Version = 1`, 8 bytes, GRE protocol `0x88BE` with `S=1`)
///
/// ```text
///  0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |  Ver  |          VLAN         | COS | En|T|    Session ID     |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |      Reserved         |                  Index                |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
#[repr(C, packed)]
#[derive(
    FromBytes, IntoBytes, Unaligned, Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable,
)]
pub struct ErspanType2Header {
    ver_vlan: U16<BigEndian>,
    cos_en_t_session: U16<BigEndian>,
    reserved_index: U32<BigEndian>,
}

impl ErspanType2Header {
    /// Returns the 4-bit ERSPAN version (`1` for Type II).
    #[inline]
    pub fn version(&self) -> u8 {
        ((self.ver_vlan.get() >> 12) & 0x0F) as u8
    }

    /// Returns the 12-bit original VLAN ID.
    #[inline]
    pub fn vlan(&self) -> u16 {
        self.ver_vlan.get() & 0x0FFF
    }

    /// Returns the 3-bit Class of Service (COS).
    #[inline]
    pub fn cos(&self) -> u8 {
        ((self.cos_en_t_session.get() >> 13) & 0x07) as u8
    }

    /// Returns the 2-bit original VLAN encapsulation type (`En`):
    /// `0` = without VLAN, `1` = ISL, `2` = 802.1Q, `3` = VLAN preserved in inner frame.
    #[inline]
    pub fn encap_type(&self) -> u8 {
        ((self.cos_en_t_session.get() >> 11) & 0x03) as u8
    }

    /// Returns true if the mirrored frame exceeded ERSPAN MTU and was truncated (`T` bit).
    #[inline]
    pub fn is_truncated(&self) -> bool {
        (self.cos_en_t_session.get() & 0x0400) != 0
    }

    /// Returns the 10-bit ERSPAN Session / Span ID (`0..=1023`).
    #[inline]
    pub fn session_id(&self) -> u16 {
        self.cos_en_t_session.get() & 0x03FF
    }

    /// Returns the 20-bit source/destination port index.
    #[inline]
    pub fn index(&self) -> u32 {
        self.reserved_index.get() & 0x000F_FFFF
    }
}

impl PacketHeader for ErspanType2Header {
    const NAME: &'static str = "ErspanType2Header";
    type InnerType = EtherProto;

    #[inline]
    fn inner_type(&self) -> Self::InnerType {
        EtherProto::TEB
    }

    #[inline]
    fn total_len(&self, _buf: &[u8]) -> usize {
        Self::FIXED_LEN
    }

    #[inline]
    fn is_valid(&self) -> bool {
        self.version() == 1
    }
}

impl HeaderParser for ErspanType2Header {
    type Output<'a> = &'a ErspanType2Header;

    #[inline]
    fn into_view<'a>(header: &'a Self, _raw_options: &'a [u8]) -> Self::Output<'a> {
        header
    }
}

impl fmt::Display for ErspanType2Header {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ERSPAN-II session={} vlan={} cos={} index={}{}",
            self.session_id(),
            self.vlan(),
            self.cos(),
            self.index(),
            if self.is_truncated() { " [T]" } else { "" }
        )
    }
}

/// ERSPAN Type III Optional Platform-Specific Subheader (8 bytes, present when `O = 1`)
#[repr(C, packed)]
#[derive(
    FromBytes, IntoBytes, Unaligned, Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable,
)]
pub struct ErspanPlatformSubheader {
    platf_id_info_hi: U32<BigEndian>,
    info_lo: U32<BigEndian>,
}

impl ErspanPlatformSubheader {
    /// Returns the 6-bit Platform ID (bits 0..5 of the 64-bit subheader).
    #[inline]
    pub fn platform_id(&self) -> u8 {
        ((self.platf_id_info_hi.get() >> 26) & 0x3F) as u8
    }

    /// Returns the remaining 58-bit platform-specific metadata field.
    #[inline]
    pub fn platform_info(&self) -> u64 {
        (((self.platf_id_info_hi.get() & 0x03FF_FFFF) as u64) << 32) | (self.info_lo.get() as u64)
    }

    /// Returns the second 32-bit word (commonly Port ID/Index or Upper Timestamp depending on `platform_id`).
    #[inline]
    pub fn word1(&self) -> u32 {
        self.info_lo.get()
    }
}

/// ERSPAN Type III Fixed Header (`Version = 2`, 12 bytes, GRE protocol `0x22EB`)
///
/// ```text
///  0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |  Ver  |          VLAN         | COS |BSO|T|     Session ID    |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                          Timestamp                            |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |             SGT               |P|    FT   |   Hw ID   |D|Gra|O|
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
#[repr(C, packed)]
#[derive(
    FromBytes, IntoBytes, Unaligned, Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable,
)]
pub struct ErspanType3Header {
    ver_vlan: U16<BigEndian>,
    cos_bso_t_session: U16<BigEndian>,
    timestamp: U32<BigEndian>,
    sgt: U16<BigEndian>,
    flags_tail: U16<BigEndian>,
}

impl ErspanType3Header {
    /// Frame Type `0`: Ethernet frame
    pub const FRAME_TYPE_ETHERNET: u8 = 0;
    /// Frame Type `2`: IP packet
    pub const FRAME_TYPE_IP: u8 = 2;

    /// Returns the 4-bit ERSPAN version (`2` for Type III).
    #[inline]
    pub fn version(&self) -> u8 {
        ((self.ver_vlan.get() >> 12) & 0x0F) as u8
    }

    /// Returns the 12-bit original VLAN ID.
    #[inline]
    pub fn vlan(&self) -> u16 {
        self.ver_vlan.get() & 0x0FFF
    }

    /// Returns the 3-bit Class of Service (COS).
    #[inline]
    pub fn cos(&self) -> u8 {
        ((self.cos_bso_t_session.get() >> 13) & 0x07) as u8
    }

    /// Returns the 2-bit Bad/Short/Oversized (`BSO`) integrity indicator.
    #[inline]
    pub fn bso(&self) -> u8 {
        ((self.cos_bso_t_session.get() >> 11) & 0x03) as u8
    }

    /// Returns true if the mirrored frame was truncated (`T` bit).
    #[inline]
    pub fn is_truncated(&self) -> bool {
        (self.cos_bso_t_session.get() & 0x0400) != 0
    }

    /// Returns the 10-bit ERSPAN Session / Span ID (`0..=1023`).
    #[inline]
    pub fn session_id(&self) -> u16 {
        self.cos_bso_t_session.get() & 0x03FF
    }

    /// Returns the 32-bit hardware timestamp.
    #[inline]
    pub fn timestamp(&self) -> u32 {
        self.timestamp.get()
    }

    /// Returns the 16-bit Cisco TrustSec Security Group Tag (SGT).
    #[inline]
    pub fn sgt(&self) -> u16 {
        self.sgt.get()
    }

    /// Returns true if the `P` (Has Ethernet PDU) bit is set.
    #[inline]
    pub fn has_ethernet_pdu(&self) -> bool {
        (self.flags_tail.get() & 0x8000) != 0
    }

    /// Returns the 5-bit Frame Type (`0` = Ethernet, `2` = IP).
    #[inline]
    pub fn frame_type(&self) -> u8 {
        ((self.flags_tail.get() >> 10) & 0x1F) as u8
    }

    /// Returns the 6-bit Hardware ID (`Hw ID`).
    #[inline]
    pub fn hw_id(&self) -> u8 {
        ((self.flags_tail.get() >> 4) & 0x3F) as u8
    }

    /// Returns true if traffic was mirrored on Egress (`D = 1`), false for Ingress (`D = 0`).
    #[inline]
    pub fn is_egress(&self) -> bool {
        (self.flags_tail.get() & 0x0008) != 0
    }

    /// Returns the 2-bit Timestamp Granularity (`Gra`).
    #[inline]
    pub fn granularity(&self) -> u8 {
        ((self.flags_tail.get() >> 1) & 0x03) as u8
    }

    /// Returns true if the 8-byte optional platform-specific subheader follows (`O = 1`).
    #[inline]
    pub fn has_optional_subheader(&self) -> bool {
        (self.flags_tail.get() & 0x0001) != 0
    }
}

/// Parsed ERSPAN Type III view combining the 12-byte fixed header and optional 8-byte subheader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErspanType3View<'a> {
    pub header: &'a ErspanType3Header,
    pub platform_subheader: Option<&'a ErspanPlatformSubheader>,
}

impl std::ops::Deref for ErspanType3View<'_> {
    type Target = ErspanType3Header;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.header
    }
}

impl PacketHeader for ErspanType3Header {
    const NAME: &'static str = "ErspanType3Header";
    type InnerType = u8;

    #[inline]
    fn inner_type(&self) -> Self::InnerType {
        self.frame_type()
    }

    #[inline]
    fn total_len(&self, _buf: &[u8]) -> usize {
        if self.has_optional_subheader() {
            Self::FIXED_LEN + 8
        } else {
            Self::FIXED_LEN
        }
    }

    #[inline]
    fn is_valid(&self) -> bool {
        self.version() == 2
    }
}

impl HeaderParser for ErspanType3Header {
    type Output<'a> = ErspanType3View<'a>;

    #[inline]
    fn into_view<'a>(header: &'a Self, raw_options: &'a [u8]) -> Self::Output<'a> {
        let platform_subheader = if header.has_optional_subheader() {
            Ref::<_, ErspanPlatformSubheader>::from_prefix(raw_options)
                .ok()
                .map(|(r, _)| Ref::into_ref(r))
        } else {
            None
        };
        ErspanType3View {
            header,
            platform_subheader,
        }
    }
}

impl fmt::Display for ErspanType3View<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ERSPAN-III session={} vlan={} sgt={} dir={} ft={}",
            self.session_id(),
            self.vlan(),
            self.sgt(),
            if self.is_egress() { "egress" } else { "ingress" },
            self.frame_type()
        )?;
        if let Some(sub) = self.platform_subheader {
            write!(f, " platf={}", sub.platform_id())?;
        }
        if self.is_truncated() {
            write!(f, " [T]")?;
        }
        Ok(())
    }
}

/// Unified zero-copy ERSPAN header covering Type I, Type II, and Type III.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErspanHeader<'a> {
    /// ERSPAN Type I (0-byte header after GRE `0x88BE` with `S=0`)
    TypeI,
    /// ERSPAN Type II (8-byte header after GRE `0x88BE` with `S=1`, `Version = 1`)
    TypeII(&'a ErspanType2Header),
    /// ERSPAN Type III (12/20-byte header after GRE `0x22EB`, `Version = 2`)
    TypeIII(ErspanType3View<'a>),
}

impl<'a> ErspanHeader<'a> {
    /// Parses an ERSPAN Type I header (0 bytes; returns `ErspanHeader::TypeI` and `buf` untouched).
    #[inline]
    pub fn parse_type1(buf: &'a [u8]) -> (Self, &'a [u8]) {
        (Self::TypeI, buf)
    }

    /// Parses an ERSPAN Type II header (8 bytes).
    #[inline]
    pub fn parse_type2(buf: &'a [u8]) -> Result<(Self, &'a [u8]), PacketHeaderError> {
        let (hdr, rest) = ErspanType2Header::from_bytes(buf)?;
        Ok((Self::TypeII(hdr), rest))
    }

    /// Parses an ERSPAN Type III header (12 bytes fixed + 8 bytes optional subheader when `O=1`).
    #[inline]
    pub fn parse_type3(buf: &'a [u8]) -> Result<(Self, &'a [u8]), PacketHeaderError> {
        let (hdr, rest) = ErspanType3Header::from_bytes(buf)?;
        Ok((Self::TypeIII(hdr), rest))
    }

    /// Returns the wire version (`0` for Type I, `1` for Type II, `2` for Type III).
    #[inline]
    pub fn version(&self) -> u8 {
        match self {
            Self::TypeI => 0,
            Self::TypeII(h) => h.version(),
            Self::TypeIII(h) => h.version(),
        }
    }

    /// Returns the 10-bit ERSPAN Session / Span ID (`0` for Type I).
    #[inline]
    pub fn session_id(&self) -> u16 {
        match self {
            Self::TypeI => 0,
            Self::TypeII(h) => h.session_id(),
            Self::TypeIII(h) => h.session_id(),
        }
    }

    /// Returns the original 12-bit VLAN ID if carried by the ERSPAN header (`None` for Type I).
    #[inline]
    pub fn vlan(&self) -> Option<u16> {
        match self {
            Self::TypeI => None,
            Self::TypeII(h) => Some(h.vlan()),
            Self::TypeIII(h) => Some(h.vlan()),
        }
    }

    /// Returns the Cisco TrustSec Security Group Tag (SGT) if Type III.
    #[inline]
    pub fn sgt(&self) -> Option<u16> {
        match self {
            Self::TypeIII(h) => Some(h.sgt()),
            _ => None,
        }
    }
}

impl fmt::Display for ErspanHeader<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::TypeI => write!(f, "ERSPAN-I"),
            Self::TypeII(h) => write!(f, "{}", h),
            Self::TypeIII(h) => write!(f, "{}", h),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_erspan_sizes() {
        assert_eq!(std::mem::size_of::<ErspanType2Header>(), 8);
        assert_eq!(std::mem::size_of::<ErspanType3Header>(), 12);
        assert_eq!(std::mem::size_of::<ErspanPlatformSubheader>(), 8);
        assert!(std::mem::size_of::<ErspanHeader<'_>>() <= 24);
    }

    #[test]
    fn test_erspan_type2_parse() {
        // Version=1, VLAN=23 (0x1017), COS=0, En=1, T=0, Session=100 (0x0864), Index=7
        let raw = [0x10, 0x17, 0x08, 0x64, 0x00, 0x00, 0x00, 0x07, 0xaa, 0xbb];
        let (erspan, rest) = ErspanHeader::parse_type2(&raw).unwrap();
        assert_eq!(erspan.version(), 1);
        assert_eq!(erspan.session_id(), 100);
        assert_eq!(erspan.vlan(), Some(23));
        assert_eq!(rest, &[0xaa, 0xbb]);
        if let ErspanHeader::TypeII(h) = erspan {
            assert_eq!(h.encap_type(), 1);
            assert_eq!(h.index(), 7);
            assert!(!h.is_truncated());
        } else {
            panic!("expected TypeII");
        }
    }

    #[test]
    fn test_erspan_type3_with_subheader() {
        let raw = [
            0x21, 0x90, // Ver=2, VLAN=400
            0xA0, 0x4D, // COS=5, BSO=0, T=0, Session=77
            0x00, 0xBC, 0x61, 0x4E, // Timestamp = 12345678
            0x01, 0x4D, // SGT = 333
            0x80, 0x7F, // P=1, FT=0, HwID=7, D=1, Gra=3, O=1
            0x04, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, // Platform ID = 1
            0xde, 0xad,
        ];
        let (erspan, rest) = ErspanHeader::parse_type3(&raw).unwrap();
        assert_eq!(erspan.version(), 2);
        assert_eq!(erspan.session_id(), 77);
        assert_eq!(erspan.vlan(), Some(400));
        assert_eq!(erspan.sgt(), Some(333));
        assert_eq!(rest, &[0xde, 0xad]);
        if let ErspanHeader::TypeIII(v) = erspan {
            assert_eq!(v.cos(), 5);
            assert_eq!(v.timestamp(), 12345678);
            assert!(v.is_egress());
            assert_eq!(v.hw_id(), 7);
            assert_eq!(v.granularity(), 3);
            assert_eq!(v.platform_subheader.unwrap().platform_id(), 1);
        } else {
            panic!("expected TypeIII");
        }
    }
}
