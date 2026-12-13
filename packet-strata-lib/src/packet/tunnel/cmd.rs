//! Cisco TrustSec CMD (Cisco MetaData / Security Group Tag) parser (`EtherType 0x8909`)
//!
//! Implements zero-copy parsing for inline Cisco TrustSec MetaData headers carrying
//! 16-bit Security Group Tags (SGT) on Campus, Catalyst, Nexus, and SD-Access links.
//!
//! # Cisco CMD Wire Format (after outer `EtherType 0x8909`)
//!
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |  Version (1)  |    Length     |      Option Length/Type       |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |     Security Group Tag (SGT)  |        Inner EtherType        |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```

use std::fmt::{self, Formatter};

use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::packet::protocol::EtherProto;
use crate::packet::{HeaderParser, PacketHeader};

/// Option Length/Type value identifying a 16-bit Security Group Tag (`0x0001`)
pub const CMD_OPT_SGT: u16 = 0x0001;

/// Leading 2-byte fixed portion of a Cisco TrustSec CMD header (`Version` + `Length`).
#[repr(C, packed)]
#[derive(
    FromBytes, IntoBytes, Unaligned, Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable,
)]
pub struct CiscoCmdHeader {
    version: u8,
    length: u8,
}

impl CiscoCmdHeader {
    /// Returns the Cisco MetaData header version (must be `1`).
    #[inline]
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Returns the options payload length in 4-byte words (typically `1` for SGT).
    #[inline]
    pub fn length_words(&self) -> u8 {
        self.length
    }

    /// Returns the total byte length of the CMD header including options and trailing 2-byte `Inner EtherType`.
    #[inline]
    pub fn header_len(&self) -> usize {
        2 + (self.length as usize) * 4 + 2
    }
}

/// Zero-copy parsed Cisco TrustSec CMD header view with options and inner EtherType.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CiscoCmdHeaderOpt<'a> {
    pub header: &'a CiscoCmdHeader,
    pub raw_tail: &'a [u8],
}

impl<'a> CiscoCmdHeaderOpt<'a> {
    /// Returns the raw options slice (`length_words * 4` bytes, excluding trailing `Inner EtherType`).
    #[inline]
    pub fn options_bytes(&self) -> &'a [u8] {
        if self.raw_tail.len() >= 2 {
            &self.raw_tail[..self.raw_tail.len() - 2]
        } else {
            &[]
        }
    }

    /// Returns the 16-bit Security Group Tag (`SGT`) if present (`Option == 0x0001`).
    #[inline]
    pub fn sgt(&self) -> Option<u16> {
        let opts = self.options_bytes();
        if opts.len() >= 4 && u16::from_be_bytes([opts[0], opts[1]]) == CMD_OPT_SGT {
            Some(u16::from_be_bytes([opts[2], opts[3]]))
        } else {
            None
        }
    }

    /// Returns the encapsulated inner [`EtherProto`] following the CMD shim.
    #[inline]
    pub fn protocol(&self) -> EtherProto {
        let n = self.raw_tail.len();
        if n >= 2 {
            EtherProto::from(u16::from_be_bytes([self.raw_tail[n - 2], self.raw_tail[n - 1]]))
        } else {
            EtherProto::default()
        }
    }
}

impl std::ops::Deref for CiscoCmdHeaderOpt<'_> {
    type Target = CiscoCmdHeader;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.header
    }
}

impl PacketHeader for CiscoCmdHeader {
    const NAME: &'static str = "CiscoCmdHeader";
    type InnerType = u8;

    #[inline]
    fn inner_type(&self) -> Self::InnerType {
        self.length
    }

    #[inline]
    fn total_len(&self, _buf: &[u8]) -> usize {
        self.header_len()
    }

    #[inline]
    fn is_valid(&self) -> bool {
        self.version == 1
    }
}

impl HeaderParser for CiscoCmdHeader {
    type Output<'a> = CiscoCmdHeaderOpt<'a>;

    #[inline]
    fn into_view<'a>(header: &'a Self, raw_options: &'a [u8]) -> Self::Output<'a> {
        CiscoCmdHeaderOpt {
            header,
            raw_tail: raw_options,
        }
    }
}

impl fmt::Display for CiscoCmdHeaderOpt<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "Cisco-CMD v{}", self.version())?;
        if let Some(sgt) = self.sgt() {
            write!(f, " sgt={}", sgt)?;
        }
        write!(f, " proto={}", self.protocol())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cisco_cmd_parse() {
        let raw = [0x01, 0x01, 0x00, 0x01, 0x00, 0x64, 0x08, 0x00, 0x45, 0x00];
        let (cmd, rest) = CiscoCmdHeader::from_bytes(&raw).unwrap();
        assert_eq!(cmd.version(), 1);
        assert_eq!(cmd.length_words(), 1);
        assert_eq!(cmd.sgt(), Some(100));
        assert_eq!(cmd.protocol(), EtherProto::IPV4);
        assert_eq!(rest, &[0x45, 0x00]);
    }
}
