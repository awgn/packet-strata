mod common;

use std::net::Ipv4Addr;

use packet_strata::packet::header::{NetworkLayer, TunnelLayer};
use packet_strata::packet::iter::{LinkType, PacketIter};
use packet_strata::packet::{Packet, ParseMode};
use packet_strata::tracker::vni::VniLayer;
use smallvec::SmallVec;

/// Frame 1 (128 bytes) of `pcaps/vntag.pcap`:
/// Ethernet (0x8926) -> VN-Tag (dir=0, ptr=0, dvif=0, svif=0, proto=0x8100) -> 802.1Q (vid=11, proto=0x0800) -> IPv4 (1.1.1.1 -> 1.1.2.1, proto=253)
#[rustfmt::skip]
const VNTAG_PKT: [u8; 128] = [
    0x00, 0x00, 0x01, 0x02, 0x00, 0x01, 0x00, 0x00, 0x01, 0x01, 0x00, 0x01, 0x89, 0x26, 0x00, 0x00,
    0x00, 0x00, 0x81, 0x00, 0x00, 0x0b, 0x08, 0x00, 0x45, 0x00, 0x00, 0x64, 0xac, 0xb8, 0x00, 0x00,
    0xff, 0xfd, 0x08, 0xe1, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x02, 0x01, 0x1b, 0x79, 0x4b, 0x17,
    0x5f, 0xac, 0x06, 0xab, 0xa6, 0x58, 0x41, 0x25, 0x5f, 0x34, 0xe2, 0x8c, 0xae, 0x99, 0xcd, 0x04,
    0xbf, 0x24, 0xd9, 0x48, 0x80, 0x1f, 0x4e, 0xf8, 0x12, 0xdc, 0x0b, 0x6d, 0x45, 0x32, 0x74, 0x39,
    0x06, 0x19, 0xcc, 0x75, 0xbf, 0x7a, 0x7b, 0x5f, 0x95, 0xde, 0xa5, 0xa3, 0xeb, 0xdc, 0x42, 0xdf,
    0x57, 0xcd, 0x94, 0xa3, 0x01, 0xfe, 0x79, 0x83, 0xbf, 0xcb, 0xd3, 0x06, 0xed, 0xd9, 0x88, 0xb6,
    0xf6, 0x9b, 0x20, 0x62, 0x63, 0xfa, 0x16, 0x39, 0x48, 0x01, 0x1d, 0x6a, 0xa5, 0xf1, 0xb8, 0x7d,
];

#[test]
fn test_vntag_with_inner_vlan_detunneling() {
    let pkt = Packet::from_bytes(&VNTAG_PKT, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    assert_eq!(pkt.tunnels().len(), 2);
    match pkt.tunnels()[0].tunnel() {
        TunnelLayer::VnTag(vntag) => {
            assert!(!vntag.is_from_bridge());
            assert!(!vntag.is_vif_list());
            assert_eq!(vntag.dvif(), 0);
            assert_eq!(vntag.svif(), 0);
        }
        other => panic!("Expected VN-Tag, got {:?}", other),
    }
    match pkt.network() {
        Some(NetworkLayer::Ipv4(ip)) => {
            assert_eq!(ip.src_ip(), Ipv4Addr::new(1, 1, 1, 1));
            assert_eq!(ip.dst_ip(), Ipv4Addr::new(1, 1, 2, 1));
        }
        other => panic!("Expected inner IPv4, got {:?}", other),
    }

    let names: Vec<&str> = PacketIter::new(&VNTAG_PKT, LinkType::Ethernet)
        .map(|h| h.unwrap().name())
        .collect();
    assert_eq!(names, ["Ethernet", "VN-Tag", "802.1Q", "IPv4", "Unknown"]);

    let vni = SmallVec::<[VniLayer; 4]>::try_from(&pkt).unwrap();
    assert_eq!(
        vni.as_slice(),
        &[
            VniLayer::VnTag { dvif: 0, svif: 0 },
            VniLayer::Vlan { vid: 11 }
        ]
    );
}

#[test]
fn test_vntag_nonzero_vif_and_pcap() {
    let mut custom = VNTAG_PKT;
    // Set d=1, p=0, dvif=0x0123 -> 0x8123; svif=0x0456 -> 0x0456
    custom[14] = 0x81;
    custom[15] = 0x23;
    custom[16] = 0x04;
    custom[17] = 0x56;
    let pkt = Packet::from_bytes(&custom, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    let vni = SmallVec::<[VniLayer; 4]>::try_from(&pkt).unwrap();
    assert_eq!(
        vni.as_slice(),
        &[
            VniLayer::VnTag {
                dvif: 0x0123,
                svif: 0x0456
            },
            VniLayer::Vlan { vid: 11 }
        ]
    );

    if let Some((dlt, pkts)) = common::read_pcap_packets("vntag.pcap") {
        assert_eq!(pkts.len(), 3);
        for raw in &pkts {
            let lt = LinkType::from_dlt_or_guess(Some(dlt), raw);
            let p = Packet::from_bytes(raw, lt, ParseMode::Innermost).unwrap();
            assert!(
                p.tunnels()
                    .iter()
                    .any(|t| matches!(t.tunnel(), TunnelLayer::VnTag(_)))
            );
            assert!(matches!(p.network(), Some(NetworkLayer::Ipv4(_))));
        }
    }
}
