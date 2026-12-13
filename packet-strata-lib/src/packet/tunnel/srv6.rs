//! SRv6 (Segment Routing over IPv6) parser (RFC 8754 & RFC 8986)
//!
//! Implements zero-copy parsing for IPv6 Segment Routing Headers (`Routing Type = 4`, RFC 8754)
//! as well as Reduced SRv6 (`H.Encaps.Red`) L2 Ethernet encapsulation (`IpProto::ETHERNET = 143`,
//! RFC 8986).
//!
//! # Segment Routing Header (SRH) Format (RFC 8754 Section 2)
//!
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! | Next Header   |  Hdr Ext Len  | Routing Type=4| Segments Left |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |  Last Entry   |     Flags     |              Tag              |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |            Segment List[0] (128-bit IPv6 Address)             |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                              ...                              |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |            Segment List[n] (128-bit IPv6 Address)             |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |      Optional Type Length Value objects (variable)            |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```

use std::fmt::{self, Formatter};
use std::net::Ipv6Addr;

use zerocopy::byteorder::{BigEndian, U16};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::packet::ipv6::Ipv6HeaderExt;
use crate::packet::protocol::IpProto;
use crate::packet::{HeaderParser, PacketHeader};

/// IPv6 Routing Header `Routing Type` value for Segment Routing (SRH, RFC 8754)
pub const IPV6_ROUTING_TYPE_SRH: u8 = 4;

/// Fixed 8-byte RFC 8754 Segment Routing Header (SRH) prefix.
#[repr(C, packed)]
#[derive(
    FromBytes, IntoBytes, Unaligned, Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable,
)]
pub struct Srv6FixedHeader {
    next_header: IpProto,
    hdr_ext_len: u8,
    routing_type: u8,
    segments_left: u8,
    last_entry: u8,
    flags: u8,
    tag: U16<BigEndian>,
}

impl Srv6FixedHeader {
    /// Returns the IANA [`IpProto`] immediately following this SRH.
    #[inline]
    pub fn next_header(&self) -> IpProto {
        self.next_header
    }

    /// Returns `Hdr Ext Len` (SRH length in 8-byte units, excluding the first 8 bytes).
    #[inline]
    pub fn hdr_ext_len(&self) -> u8 {
        self.hdr_ext_len
    }

    /// Returns the total SRH length in bytes (`(hdr_ext_len + 1) * 8`).
    #[inline]
    pub fn header_len(&self) -> usize {
        (self.hdr_ext_len as usize + 1) * 8
    }

    /// Returns the IPv6 Routing Type (must be `4` for SRH).
    #[inline]
    pub fn routing_type(&self) -> u8 {
        self.routing_type
    }

    /// Returns `Segments Left` (index of current active segment before decrement).
    #[inline]
    pub fn segments_left(&self) -> u8 {
        self.segments_left
    }

    /// Returns `Last Entry` (index of the last element in the 0-indexed Segment List).
    #[inline]
    pub fn last_entry(&self) -> u8 {
        self.last_entry
    }

    /// Returns the number of 128-bit SIDs in the Segment List (`last_entry + 1`).
    #[inline]
    pub fn segment_count(&self) -> usize {
        self.last_entry as usize + 1
    }

    /// Returns the 8-bit SRH `Flags` field.
    #[inline]
    pub fn flags(&self) -> u8 {
        self.flags
    }

    /// Returns the 16-bit SRH packet group `Tag`.
    #[inline]
    pub fn tag(&self) -> u16 {
        self.tag.get()
    }
}

/// Zero-copy parsed SRv6 Segment Routing Header (`Srv6Header`) with Segment List and optional TLVs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Srv6Header<'a> {
    pub header: &'a Srv6FixedHeader,
    pub raw_body: &'a [u8],
}

impl<'a> Srv6Header<'a> {
    /// Locates and parses an RFC 8754 SRH (`Routing Type == 4`) inside an [`Ipv6HeaderExt`]'s
    /// extension header chain, if present.
    #[inline]
    pub fn from_ipv6_ext(ipv6: &Ipv6HeaderExt<'a>) -> Option<Self> {
        if ipv6.raw_extensions.is_empty() {
            return None;
        }
        let mut remaining = ipv6.raw_extensions;
        let mut current = ipv6.header.next_header();
        for _ in 0..32 {
            if remaining.len() < 2 {
                break;
            }
            let next = IpProto::from(remaining[0]);
            let ext_len = match current {
                IpProto::IPV6_FRAG => 8,
                IpProto::AH => (remaining[1] as usize + 2) * 4,
                _ => (remaining[1] as usize + 1) * 8,
            };
            if remaining.len() < ext_len {
                break;
            }
            if current == IpProto::IPV6_ROUTE
                && ext_len >= 8
                && remaining[2] == IPV6_ROUTING_TYPE_SRH
            {
                if let Ok((srh, _)) = Srv6FixedHeader::from_bytes(&remaining[..ext_len]) {
                    return Some(srh);
                }
            }
            current = next;
            remaining = &remaining[ext_len..];
        }
        None
    }

    /// Returns the `idx`-th 128-bit SID in the SRH Segment List (`0` = final destination SID).
    #[inline]
    pub fn segment(&self, idx: usize) -> Option<Ipv6Addr> {
        if idx >= self.header.segment_count() {
            return None;
        }
        let off = idx * 16;
        let bytes: [u8; 16] = self.raw_body.get(off..off + 16)?.try_into().ok()?;
        Some(Ipv6Addr::from(bytes))
    }

    /// Returns an iterator over all 128-bit SIDs in the SRH Segment List (`Segment[0]..=Segment[Last Entry]`).
    #[inline]
    pub fn segments(&self) -> impl Iterator<Item = Ipv6Addr> + 'a {
        let count = self.header.segment_count();
        let body = self.raw_body;
        (0..count).filter_map(move |idx| {
            let off = idx * 16;
            let bytes: [u8; 16] = body.get(off..off + 16)?.try_into().ok()?;
            Some(Ipv6Addr::from(bytes))
        })
    }

    /// Returns the ultimate destination SID (`Segment List[0]`).
    #[inline]
    pub fn final_segment(&self) -> Option<Ipv6Addr> {
        self.segment(0)
    }

    /// Returns the currently active SID (`Segment List[Segments Left]`).
    #[inline]
    pub fn active_segment(&self) -> Option<Ipv6Addr> {
        self.segment(self.header.segments_left() as usize)
    }

    /// Returns any optional SRH TLV bytes trailing the Segment List.
    #[inline]
    pub fn tlvs_bytes(&self) -> &'a [u8] {
        let sid_bytes = self.header.segment_count() * 16;
        self.raw_body.get(sid_bytes..).unwrap_or(&[])
    }
}

impl std::ops::Deref for Srv6Header<'_> {
    type Target = Srv6FixedHeader;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.header
    }
}

impl PacketHeader for Srv6FixedHeader {
    const NAME: &'static str = "Srv6Header";
    type InnerType = IpProto;

    #[inline]
    fn inner_type(&self) -> Self::InnerType {
        self.next_header()
    }

    #[inline]
    fn total_len(&self, _buf: &[u8]) -> usize {
        self.header_len()
    }

    #[inline]
    fn is_valid(&self) -> bool {
        self.routing_type == IPV6_ROUTING_TYPE_SRH
            && self.segments_left <= self.last_entry
            && self.header_len() >= Self::FIXED_LEN + self.segment_count() * 16
    }
}

impl HeaderParser for Srv6FixedHeader {
    type Output<'a> = Srv6Header<'a>;

    #[inline]
    fn into_view<'a>(header: &'a Self, raw_options: &'a [u8]) -> Self::Output<'a> {
        Srv6Header {
            header,
            raw_body: raw_options,
        }
    }
}

impl fmt::Display for Srv6Header<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SRv6 sids={} left={} next={}",
            self.segment_count(),
            self.segments_left(),
            self.next_header()
        )?;
        if let Some(final_sid) = self.final_segment() {
            write!(f, " final={}", final_sid)?;
        }
        Ok(())
    }
}

/// Locates an RFC 8754 SRH (`Routing Type == 4`) inside `full_ipv6_buf` (which starts at the
/// 40-byte IPv6 header) using `ipv6.raw_extensions`.
///
/// Returns `Some((slice_from_srh_to_end_of_buf, extra_ext_bytes_after_srh))` when an SRH is present.
#[inline]
pub fn locate_srh_in_packet<'a>(
    full_ipv6_buf: &'a [u8],
    ipv6: &Ipv6HeaderExt<'a>,
) -> Option<(&'a [u8], usize)> {
    if ipv6.raw_extensions.is_empty() {
        return None;
    }
    let total_ext_len = ipv6.raw_extensions.len();
    let mut offset = 0usize;
    let mut current = ipv6.header.next_header();
    for _ in 0..32 {
        let rem = ipv6.raw_extensions.get(offset..)?;
        if rem.len() < 2 {
            break;
        }
        let next = IpProto::from(rem[0]);
        let ext_len = match current {
            IpProto::IPV6_FRAG => 8,
            IpProto::AH => (rem[1] as usize + 2) * 4,
            _ => (rem[1] as usize + 1) * 8,
        };
        if rem.len() < ext_len {
            break;
        }
        if current == IpProto::IPV6_ROUTE
            && ext_len >= 8
            && rem[2] == IPV6_ROUTING_TYPE_SRH
            && Srv6FixedHeader::from_bytes(&rem[..ext_len]).is_ok()
        {
            let srh_start = 40 + offset;
            let skip_after_srh = total_ext_len.saturating_sub(offset + ext_len);
            return Some((full_ipv6_buf.get(srh_start..)?, skip_after_srh));
        }
        current = next;
        offset += ext_len;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_srv6_srh_parse() {
        assert_eq!(std::mem::size_of::<Srv6FixedHeader>(), 8);
        assert!(std::mem::size_of::<Option<Srv6Header<'_>>>() <= 24);
        let mut raw = vec![4, 4, 4, 1, 1, 0, 0, 0]; // next=IPv4, ext_len=4 (40B), type=4, left=1, last=1
        raw.extend_from_slice(&"2001:db8:cafe:3::1".parse::<Ipv6Addr>().unwrap().octets());
        raw.extend_from_slice(&"2001:db8:cafe:2::1".parse::<Ipv6Addr>().unwrap().octets());
        let (srh, rest) = Srv6FixedHeader::from_bytes(&raw).unwrap();
        assert!(rest.is_empty());
        assert_eq!(srh.segment_count(), 2);
        assert_eq!(
            srh.final_segment(),
            Some("2001:db8:cafe:3::1".parse().unwrap())
        );
        assert_eq!(
            srh.active_segment(),
            Some("2001:db8:cafe:2::1".parse().unwrap())
        );
    }
}
