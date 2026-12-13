//! Cisco VN-Tag / IEEE 802.1BR Bridge Port Extension parser (`EtherType 0x8926`)
//!
//! Implements zero-copy parsing for the 6-byte Cisco VN-Tag shim used between
//! Cisco Nexus switches, Fabric Extenders (FEX), and Cisco UCS Fabric Interconnects.
//!
//! # VN-Tag Header Format (6 bytes after outer `EtherType 0x8926`)
//!
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |d|p|          dvif (14)        |l|r|ver|       svif (12)       |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |        Inner EtherType        |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```

use std::fmt::{self, Formatter};

use zerocopy::byteorder::{BigEndian, U32};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::packet::protocol::EtherProto;
use crate::packet::{HeaderParser, PacketHeader};

/// Fixed 6-byte Cisco VN-Tag header (`4-byte tag` + `2-byte inner EtherType`).
#[repr(C, packed)]
#[derive(
    FromBytes, IntoBytes, Unaligned, Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable,
)]
pub struct VnTagHeader {
    tag: U32<BigEndian>,
    proto: EtherProto,
}

impl VnTagHeader {
    /// Returns true if the frame travels from the Bridge toward the Adapter (`d = 1`),
    /// or false if from the Adapter toward the Bridge (`d = 0`).
    #[inline]
    pub fn is_from_bridge(&self) -> bool {
        (self.tag.get() & 0x8000_0000) != 0
    }

    /// Returns true if `dvif` specifies a multicast `vif_list_id` (`p = 1`),
    /// or false if `dvif` specifies a unicast `vif_id` (`p = 0`).
    #[inline]
    pub fn is_vif_list(&self) -> bool {
        (self.tag.get() & 0x4000_0000) != 0
    }

    /// Returns the 14-bit Destination Virtual Interface ID (`dvif`).
    #[inline]
    pub fn dvif(&self) -> u16 {
        ((self.tag.get() >> 16) & 0x3FFF) as u16
    }

    /// Returns true if the `l` (Looped multicast frame) bit is set.
    #[inline]
    pub fn is_looped(&self) -> bool {
        (self.tag.get() & 0x0000_8000) != 0
    }

    /// Returns the 2-bit VN-Tag version field (must be `0`).
    #[inline]
    pub fn version(&self) -> u8 {
        ((self.tag.get() >> 12) & 0x03) as u8
    }

    /// Returns the 12-bit Source Virtual Interface ID (`svif`).
    #[inline]
    pub fn svif(&self) -> u16 {
        (self.tag.get() & 0x0FFF) as u16
    }

    /// Returns the encapsulated inner [`EtherProto`] following the VN-Tag header.
    #[inline]
    pub fn protocol(&self) -> EtherProto {
        self.proto
    }
}

impl PacketHeader for VnTagHeader {
    const NAME: &'static str = "VnTagHeader";
    type InnerType = EtherProto;

    #[inline]
    fn inner_type(&self) -> Self::InnerType {
        self.proto
    }

    #[inline]
    fn total_len(&self, _buf: &[u8]) -> usize {
        Self::FIXED_LEN
    }

    #[inline]
    fn is_valid(&self) -> bool {
        self.version() == 0
    }
}

impl HeaderParser for VnTagHeader {
    type Output<'a> = &'a VnTagHeader;

    #[inline]
    fn into_view<'a>(header: &'a Self, _raw_options: &'a [u8]) -> Self::Output<'a> {
        header
    }
}

impl fmt::Display for VnTagHeader {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "VN-Tag dvif={} svif={} dir={} ptr={} proto={}",
            self.dvif(),
            self.svif(),
            u8::from(self.is_from_bridge()),
            u8::from(self.is_vif_list()),
            self.protocol()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vntag_parse() {
        assert_eq!(std::mem::size_of::<VnTagHeader>(), 6);
        // d=1, p=0, dvif=0x0123 -> 0x8123; l=0, r=0, ver=0, svif=0x456 -> 0x0456; proto=0x8100
        let buf = [0x81, 0x23, 0x04, 0x56, 0x81, 0x00, 0x00, 0x0b];
        let (vntag, rest) = VnTagHeader::from_bytes(&buf).unwrap();
        assert!(vntag.is_from_bridge());
        assert!(!vntag.is_vif_list());
        assert_eq!(vntag.dvif(), 0x0123);
        assert_eq!(vntag.svif(), 0x0456);
        assert_eq!(vntag.protocol(), EtherProto::VLAN_8021Q);
        assert_eq!(rest, &[0x00, 0x0b]);
    }
}
