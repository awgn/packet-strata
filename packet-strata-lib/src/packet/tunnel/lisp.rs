//! LISP (Locator/ID Separation Protocol) Data Plane parser (RFC 6830, `UDP 4341`)
//!
//! Implements zero-copy parsing for 8-byte RFC 6830 LISP Data Plane headers used in
//! Cisco SD-Access (DNA Center) campus fabrics and enterprise EID-to-RLOC overlays.
//!
//! # LISP Data Header Format (RFC 6830 Section 5.1, 8 bytes)
//!
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |N|L|E|V|I|flags|            Nonce/Map-Version                  |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                 Instance ID/Locator-Status-Bits               |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```

use std::fmt::{self, Formatter};

use zerocopy::byteorder::{BigEndian, U32};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::packet::{HeaderParser, PacketHeader};

/// IANA-assigned LISP Data Plane UDP destination port (`4341`)
pub const LISP_DATA_PORT: u16 = 4341;

/// IANA-assigned LISP Control Plane UDP port (`4342`)
pub const LISP_CONTROL_PORT: u16 = 4342;

/// Fixed 8-byte RFC 6830 LISP Data Plane header.
#[repr(C, packed)]
#[derive(
    FromBytes, IntoBytes, Unaligned, Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable,
)]
pub struct LispHeader {
    flags_nonce: U32<BigEndian>,
    iid_lsb: U32<BigEndian>,
}

impl LispHeader {
    /// Returns the leading 8-bit LISP flags byte (`N|L|E|V|I|flags`).
    #[inline]
    pub fn flags(&self) -> u8 {
        (self.flags_nonce.get() >> 24) as u8
    }

    /// Returns true if the `N` (Nonce present) bit (`0x80`) is set.
    #[inline]
    pub fn has_nonce(&self) -> bool {
        (self.flags() & 0x80) != 0
    }

    /// Returns true if the `L` (Locator-Status-Bits enabled) bit (`0x40`) is set.
    #[inline]
    pub fn has_lsb(&self) -> bool {
        (self.flags() & 0x40) != 0
    }

    /// Returns true if the `E` (Echo-Nonce-Request) bit (`0x20`) is set.
    #[inline]
    pub fn has_echo_nonce(&self) -> bool {
        (self.flags() & 0x20) != 0
    }

    /// Returns true if the `V` (Map-Version present) bit (`0x10`) is set.
    #[inline]
    pub fn has_map_version(&self) -> bool {
        (self.flags() & 0x10) != 0
    }

    /// Returns true if the `I` (Instance ID present) bit (`0x08`) is set.
    #[inline]
    pub fn has_instance_id(&self) -> bool {
        (self.flags() & 0x08) != 0
    }

    /// Returns the 24-bit LISP Nonce when `N = 1`.
    #[inline]
    pub fn nonce(&self) -> Option<u32> {
        if self.has_nonce() {
            Some(self.flags_nonce.get() & 0x00FF_FFFF)
        } else {
            None
        }
    }

    /// Returns `(source_map_version, dest_map_version)` (12 bits each, RFC 6834) when `V = 1`.
    #[inline]
    pub fn map_versions(&self) -> Option<(u16, u16)> {
        if self.has_map_version() {
            let v = self.flags_nonce.get() & 0x00FF_FFFF;
            Some((((v >> 12) & 0x0FFF) as u16, (v & 0x0FFF) as u16))
        } else {
            None
        }
    }

    /// Returns the 24-bit LISP Instance ID (VRF / Virtual Network ID) when `I = 1`.
    #[inline]
    pub fn instance_id(&self) -> Option<u32> {
        if self.has_instance_id() {
            Some((self.iid_lsb.get() >> 8) & 0x00FF_FFFF)
        } else {
            None
        }
    }

    /// Returns the Locator-Status-Bits (`8` bits when `I = 1`, `32` bits when `I = 0`) when `L = 1`.
    #[inline]
    pub fn locator_status_bits(&self) -> Option<u32> {
        if !self.has_lsb() {
            None
        } else if self.has_instance_id() {
            Some(self.iid_lsb.get() & 0xFF)
        } else {
            Some(self.iid_lsb.get())
        }
    }
}

impl PacketHeader for LispHeader {
    const NAME: &'static str = "LispHeader";
    type InnerType = u8;

    #[inline]
    fn inner_type(&self) -> Self::InnerType {
        self.flags()
    }

    #[inline]
    fn total_len(&self, _buf: &[u8]) -> usize {
        Self::FIXED_LEN
    }

    #[inline]
    fn is_valid(&self) -> bool {
        // RFC 6830 Section 5.3: N and V bits MUST NOT both be set, and E requires N=1
        if self.has_nonce() && self.has_map_version() {
            return false;
        }
        if self.has_echo_nonce() && !self.has_nonce() {
            return false;
        }
        true
    }
}

impl HeaderParser for LispHeader {
    type Output<'a> = &'a LispHeader;

    #[inline]
    fn into_view<'a>(header: &'a Self, _raw_options: &'a [u8]) -> Self::Output<'a> {
        header
    }
}

impl fmt::Display for LispHeader {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "LISP flags=0x{:02x}", self.flags())?;
        if let Some(iid) = self.instance_id() {
            write!(f, " iid={}", iid)?;
        }
        if let Some(nonce) = self.nonce() {
            write!(f, " nonce=0x{:06x}", nonce)?;
        }
        Ok(())
    }
}

/// Fast check whether a UDP payload on port `4341` is a valid LISP Data Plane packet
/// encapsulating an IPv4 or IPv6 packet.
#[inline]
pub fn is_lisp_data_payload(buf: &[u8]) -> bool {
    if buf.len() < 28 {
        return false;
    }
    let flags = buf[0];
    let has_n = (flags & 0x80) != 0;
    let has_e = (flags & 0x20) != 0;
    let has_v = (flags & 0x10) != 0;
    if (has_n && has_v) || (has_e && !has_n) {
        return false;
    }
    let inner_ver = buf[8] >> 4;
    (inner_ver == 4 && buf.len() >= 28) || (inner_ver == 6 && buf.len() >= 48)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lisp_header_parse() {
        assert_eq!(std::mem::size_of::<LispHeader>(), 8);
        let raw = [0xC8, 0x12, 0x34, 0x56, 0x00, 0x10, 0x03, 0x03, 0x45, 0x00];
        let (lisp, rest) = LispHeader::from_bytes(&raw).unwrap();
        assert!(lisp.has_nonce());
        assert!(lisp.has_lsb());
        assert!(lisp.has_instance_id());
        assert_eq!(lisp.nonce(), Some(0x123456));
        assert_eq!(lisp.instance_id(), Some(4099));
        assert_eq!(lisp.locator_status_bits(), Some(3));
        assert_eq!(rest, &[0x45, 0x00]);
    }
}
