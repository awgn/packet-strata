//! HP ERM (HP ProCurve / ArubaOS-Switch Encapsulated Remote Mirroring) parser (`UDP 7932`)
//!
//! Implements zero-copy parsing for the 12-byte HP Encapsulated Remote Mirroring shim
//! preceding mirrored Ethernet II frames on UDP port `7932`.
//!
//! # HP ERM Header Format (12 bytes)
//!
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                        Unknown1 (64 bits)                     |
//! +                                                               +
//! |                                                               |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |   Unknown2    |PCP|C|         VLAN ID         |T|  Unknown3   |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```

use std::fmt::{self, Formatter};

use zerocopy::byteorder::{BigEndian, U32, U64};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::packet::protocol::EtherProto;
use crate::packet::{HeaderParser, PacketHeader};

/// Default UDP destination port used by HP ProCurve / ArubaOS-Switch Remote Mirroring (`7932`)
pub const HP_ERM_PORT: u16 = 7932;

/// Fixed 12-byte HP Encapsulated Remote Mirroring header.
#[repr(C, packed)]
#[derive(
    FromBytes, IntoBytes, Unaligned, Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable,
)]
pub struct HpErmHeader {
    unknown1: U64<BigEndian>,
    flags_vlan: U32<BigEndian>,
}

impl HpErmHeader {
    /// Returns the leading 64-bit reserved/switch field (`Unknown1`).
    #[inline]
    pub fn unknown1(&self) -> u64 {
        self.unknown1.get()
    }

    /// Returns the 8-bit `Unknown2` field (bits 31..24 of word 2).
    #[inline]
    pub fn unknown2(&self) -> u8 {
        (self.flags_vlan.get() >> 24) as u8
    }

    /// Returns the 3-bit IEEE 802.1p Priority Code Point (`PCP`, bits 23..21).
    #[inline]
    pub fn priority(&self) -> u8 {
        ((self.flags_vlan.get() >> 21) & 0x07) as u8
    }

    /// Returns the Canonical Format Indicator / Drop Eligible bit (`CFI`, bit 20).
    #[inline]
    pub fn cfi(&self) -> bool {
        (self.flags_vlan.get() & 0x0010_0000) != 0
    }

    /// Returns the 12-bit mirrored VLAN ID (bits 19..8).
    #[inline]
    pub fn vlan(&self) -> u16 {
        ((self.flags_vlan.get() >> 8) & 0x0FFF) as u16
    }

    /// Returns true if the mirrored frame was VLAN-tagged on the switch port (`Is_Tagged`, bit 7).
    #[inline]
    pub fn is_tagged(&self) -> bool {
        (self.flags_vlan.get() & 0x0000_0080) != 0
    }

    /// Returns the trailing 7-bit `Unknown3` field (bits 6..0).
    #[inline]
    pub fn unknown3(&self) -> u8 {
        (self.flags_vlan.get() & 0x7F) as u8
    }
}

impl PacketHeader for HpErmHeader {
    const NAME: &'static str = "HpErmHeader";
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
        true
    }
}

impl HeaderParser for HpErmHeader {
    type Output<'a> = &'a HpErmHeader;

    #[inline]
    fn into_view<'a>(header: &'a Self, _raw_options: &'a [u8]) -> Self::Output<'a> {
        header
    }
}

impl fmt::Display for HpErmHeader {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "HP-ERM vlan={} pcp={} tagged={}",
            self.vlan(),
            self.priority(),
            self.is_tagged()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hp_erm_parse() {
        assert_eq!(std::mem::size_of::<HpErmHeader>(), 12);
        // From real capture hp-erm-2.pcap frame 3: PCP=2, CFI=0, VLAN=10, Tagged=true -> 0x00400a80
        let buf = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x0a, 0x80, 0xaa, 0xbb,
        ];
        let (hdr, rest) = HpErmHeader::from_bytes(&buf).unwrap();
        assert_eq!(hdr.priority(), 2);
        assert!(!hdr.cfi());
        assert_eq!(hdr.vlan(), 10);
        assert!(hdr.is_tagged());
        assert_eq!(rest, &[0xaa, 0xbb]);
    }
}
