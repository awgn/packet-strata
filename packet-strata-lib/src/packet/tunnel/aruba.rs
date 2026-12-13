//! Aruba Instant / Campus AP WLAN GRE tunnel parser (`GRE 0x8200..=0x8370` & `0x9000`)
//!
//! Aruba Networks access points tunnel wireless and wired traffic to Mobility Controllers
//! using GRE (`IP protocol 47`) with vendor-specific GRE Protocol Types:
//! - `0x8200`, `0x8210`, `0x8220`, ..., `0x8370`: Native IEEE 802.11 frames (where
//!   `(proto - 0x8200) >> 4` encodes the Aruba BSSID / radio index `0..=23`), with
//!   L3 user payloads encapsulated in 8-byte IEEE 802.2 LLC/SNAP headers.
//! - `0x9000`: Bridged IEEE 802.3 Ethernet frames over Aruba GRE.

use std::fmt::{self, Formatter};

use zerocopy::FromBytes;

use crate::packet::ether::EthAddr;
use crate::packet::protocol::EtherProto;
use crate::packet::tunnel::capwap::parse_ieee80211_llc_snap;
use crate::packet::PacketHeaderError;

/// Base GRE protocol type for Aruba WLAN (`0x8200`).
pub const ARUBA_GRE_WLAN_BASE: u16 = 0x8200;

/// Highest Aruba WLAN BSSID-indexed GRE protocol type (`0x8370`).
pub const ARUBA_GRE_WLAN_MAX: u16 = 0x8370;

/// Aruba GRE bridged Ethernet protocol type (`0x9000`).
pub const ARUBA_GRE_ETHERNET: u16 = 0x9000;

/// Returns `Some(bssid_index)` (`0..=23`) if `proto` is an Aruba WLAN GRE protocol (`0x8200..=0x8370`, low nibble `0`).
#[inline]
pub fn aruba_wlan_bssid_index(proto: EtherProto) -> Option<u8> {
    let raw = proto.0.get();
    if (ARUBA_GRE_WLAN_BASE..=ARUBA_GRE_WLAN_MAX).contains(&raw) && (raw & 0x000F) == 0 {
        Some(((raw - ARUBA_GRE_WLAN_BASE) >> 4) as u8)
    } else {
        None
    }
}

/// Compact `Copy` representation (20 bytes) of an IEEE 802.11 header encapsulated inside Aruba WLAN GRE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArubaWlanHeader {
    /// Receiver / BSSID / Destination MAC (`Address 1`, always present on 10+ byte 802.11 frames)
    pub addr1: EthAddr,
    /// Transmitter / STA MAC (`Address 2`, zeroed on 1-address Control frames such as ACK/CTS)
    pub addr2: EthAddr,
    /// Inner LLC/SNAP EtherType when this frame is an unencrypted 802.11 Data + LLC/SNAP frame
    pub inner_proto: Option<EtherProto>,
    /// Aruba GRE BSSID index (`(gre_proto - 0x8200) >> 4`)
    pub bssid_index: u8,
    /// 2-bit IEEE 802.11 Frame Type (`0` = Management, `1` = Control, `2` = Data)
    pub frame_type: u8,
    /// 4-bit IEEE 802.11 Subtype (`8` = QoS Data, `0` = Data / AssocReq, etc.)
    pub subtype: u8,
    /// True if the IEEE 802.11 `Protected` flag (WEP/TKIP/CCMP) is set
    pub is_protected: bool,
}

impl ArubaWlanHeader {
    /// Parses an IEEE 802.11 frame inside Aruba WLAN GRE (`0x8200..=0x8370`).
    ///
    /// When the frame is an unencrypted 802.11 Data / QoS Data frame carrying an LLC/SNAP header,
    /// `inner_proto` is `Some(ether_proto)` and the returned slice starts at the inner L3 header.
    #[inline]
    pub fn parse(bssid_index: u8, buf: &[u8]) -> Result<(Self, &[u8]), PacketHeaderError> {
        if buf.len() < 10 {
            return Err(PacketHeaderError::TooShort("ArubaWlanHeader"));
        }
        let fc0 = buf[0];
        let fc1 = buf[1];
        if (fc0 & 0x03) != 0 {
            return Err(PacketHeaderError::Invalid("ArubaWlanHeader: 802.11 version != 0"));
        }

        let frame_type = (fc0 >> 2) & 0x03;
        let subtype = (fc0 >> 4) & 0x0F;
        let is_protected = (fc1 & 0x40) != 0;

        let addr1 = EthAddr::read_from_bytes(&buf[4..10]).unwrap_or_default();
        let addr2 = buf
            .get(10..16)
            .and_then(|s| EthAddr::read_from_bytes(s).ok())
            .unwrap_or_default();

        if let Some((proto, l3)) = parse_ieee80211_llc_snap(buf, false) {
            Ok((
                Self {
                    addr1,
                    addr2,
                    inner_proto: Some(proto),
                    bssid_index,
                    frame_type,
                    subtype,
                    is_protected,
                },
                l3,
            ))
        } else {
            Ok((
                Self {
                    addr1,
                    addr2,
                    inner_proto: None,
                    bssid_index,
                    frame_type,
                    subtype,
                    is_protected,
                },
                buf,
            ))
        }
    }
}

impl fmt::Display for ArubaWlanHeader {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Aruba-WLAN idx={} type={} subtype={} ta={} ra={}",
            self.bssid_index, self.frame_type, self.subtype, self.addr2, self.addr1
        )?;
        if let Some(proto) = self.inner_proto {
            write!(f, " proto={}", proto)?;
        } else if self.is_protected {
            write!(f, " [protected]")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aruba_bssid_index_and_size() {
        assert!(std::mem::size_of::<ArubaWlanHeader>() <= 24);
        assert_eq!(aruba_wlan_bssid_index(EtherProto::from(0x8200)), Some(0));
        assert_eq!(aruba_wlan_bssid_index(EtherProto::from(0x8210)), Some(1));
        assert_eq!(aruba_wlan_bssid_index(EtherProto::from(0x8220)), Some(2));
        assert_eq!(aruba_wlan_bssid_index(EtherProto::from(0x0800)), None);
    }
}
