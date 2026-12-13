mod common;

use std::net::Ipv4Addr;

use packet_strata::packet::header::{NetworkLayer, TransportLayer, TunnelLayer};
use packet_strata::packet::iter::{LinkType, PacketIter};
use packet_strata::packet::{Packet, ParseMode};
use packet_strata::tracker::vni::VniLayer;
use smallvec::SmallVec;

/// Frame 1 (116 bytes) of `pcaps/aruba-gre.pcap`:
/// Ethernet -> 802.1Q(300) -> IPv4 (10.3.34.171 -> 10.33.10.23) -> GRE (0x8200) -> IEEE 802.11 QoS Data + LLC/SNAP -> IPv4 (10.37.36.92 -> 205.185.216.10) -> TCP (58973 -> 80)
#[rustfmt::skip]
const ARUBA_GRE_8200_PKT: [u8; 116] = [
    0x00, 0x11, 0xdc, 0x00, 0x00, 0x01, 0xf0, 0x5c, 0x19, 0xcf, 0xc8, 0xd6, 0x81, 0x00, 0x01, 0x2c,
    0x08, 0x00, 0x45, 0x00, 0x00, 0x62, 0x4b, 0x03, 0x00, 0x00, 0xff, 0x2f, 0x2f, 0x84, 0x0a, 0x03,
    0x22, 0xab, 0x0a, 0x21, 0x0a, 0x17, 0x00, 0x00, 0x82, 0x00, 0x88, 0x01, 0x00, 0x00, 0xf0, 0x5c,
    0x19, 0x7c, 0x8d, 0x70, 0x5c, 0x5f, 0x67, 0x02, 0x2e, 0x7a, 0x00, 0x11, 0xdc, 0x00, 0x00, 0x01,
    0x80, 0x7d, 0x00, 0x00, 0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00, 0x45, 0x00, 0x00, 0x28,
    0x6e, 0xa8, 0x40, 0x00, 0x80, 0x06, 0xb7, 0xe2, 0x0a, 0x25, 0x24, 0x5c, 0xcd, 0xb9, 0xd8, 0x0a,
    0xe6, 0x5d, 0x00, 0x50, 0x05, 0xe6, 0xe9, 0x1b, 0xd4, 0x48, 0x5b, 0x00, 0x50, 0x11, 0x40, 0x96,
    0x95, 0xff, 0x00, 0x00,
];

/// Frame 1 (93 bytes) of `pcaps/aruba-gre-eth.pcap`:
/// Ethernet -> IPv4 -> GRE (0x9000 Aruba L2 Bridged Ethernet) -> Ethernet -> IPv4 (10.20.30.40 -> 8.8.8.8) -> ICMP
#[rustfmt::skip]
const ARUBA_GRE_9000_PKT: [u8; 93] = [
    0x00, 0x11, 0xdc, 0x00, 0x00, 0x01, 0xf0, 0x5c, 0x19, 0xcf, 0xc8, 0xd6, 0x08, 0x00, 0x45, 0x00,
    0x00, 0x4f, 0x12, 0x34, 0x40, 0x00, 0x40, 0x2f, 0xe7, 0x66, 0x0a, 0x03, 0x22, 0xab, 0x0a, 0x21,
    0x0a, 0x17, 0x00, 0x00, 0x90, 0x00, 0x00, 0x25, 0xb4, 0xaa, 0xbb, 0x02, 0x5c, 0x5f, 0x67, 0x02,
    0x2e, 0x7a, 0x08, 0x00, 0x45, 0x00, 0x00, 0x29, 0x12, 0x34, 0x40, 0x00, 0x40, 0x01, 0xf0, 0x54,
    0x0a, 0x14, 0x1e, 0x28, 0x08, 0x08, 0x08, 0x08, 0x08, 0x00, 0x16, 0x1f, 0x44, 0x44, 0x00, 0x01,
    0x70, 0x61, 0x63, 0x6b, 0x65, 0x74, 0x2d, 0x73, 0x74, 0x72, 0x61, 0x74, 0x61,
];

#[test]
fn test_aruba_gre_80211_and_eth_detunneling() {
    let pkt =
        Packet::from_bytes(&ARUBA_GRE_8200_PKT, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    assert_eq!(pkt.tunnels().len(), 2);
    match pkt.tunnels()[1].tunnel() {
        TunnelLayer::ArubaWlan(aruba) => {
            assert_eq!(aruba.bssid_index, 0);
            assert_eq!(aruba.frame_type, 2);
            assert_eq!(aruba.subtype, 8);
            assert!(!aruba.is_protected);
        }
        other => panic!("Expected ArubaWlan, got {:?}", other),
    }
    match pkt.network() {
        Some(NetworkLayer::Ipv4(ip)) => {
            assert_eq!(ip.src_ip(), Ipv4Addr::new(10, 37, 36, 92));
            assert_eq!(ip.dst_ip(), Ipv4Addr::new(205, 185, 216, 10));
        }
        other => panic!("Expected inner IPv4, got {:?}", other),
    }
    match pkt.transport() {
        Some(TransportLayer::Tcp(tcp)) => {
            assert_eq!(tcp.src_port(), 58973);
            assert_eq!(tcp.dst_port(), 80);
        }
        other => panic!("Expected inner TCP, got {:?}", other),
    }

    let names: Vec<&str> = PacketIter::new(&ARUBA_GRE_8200_PKT, LinkType::Ethernet)
        .map(|h| h.unwrap().name())
        .collect();
    assert_eq!(
        names,
        ["Ethernet", "IPv4", "GRE", "Aruba-WLAN", "IPv4", "TCP"]
    );

    let vni = SmallVec::<[VniLayer; 4]>::try_from(&pkt).unwrap();
    assert!(matches!(
        vni.as_slice(),
        [
            VniLayer::Vlan { vid: 300 },
            VniLayer::Gre {
                protocol_type: 0x8200,
                ..
            },
            VniLayer::ArubaWlan { bssid_index: 0 }
        ]
    ));

    // Aruba GRE 0x9000 (Bridged 802.3 Ethernet)
    let eth_pkt =
        Packet::from_bytes(&ARUBA_GRE_9000_PKT, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    assert_eq!(eth_pkt.tunnels().len(), 1);
    match eth_pkt.network() {
        Some(NetworkLayer::Ipv4(ip)) => {
            assert_eq!(ip.src_ip(), Ipv4Addr::new(10, 20, 30, 40));
            assert_eq!(ip.dst_ip(), Ipv4Addr::new(8, 8, 8, 8));
        }
        other => panic!("Expected inner IPv4 over Aruba GRE 0x9000, got {:?}", other),
    }
    assert!(matches!(eth_pkt.transport(), Some(TransportLayer::Icmp(_))));
}

#[test]
fn test_aruba_gre_pcaps() {
    for file in [
        "aruba-gre.pcap",
        "aruba-gre-8210.pcap",
        "aruba-gre-eth.pcap",
    ] {
        if let Some((dlt, pkts)) = common::read_pcap_packets(file) {
            assert!(!pkts.is_empty());
            let mut detunneled_l3 = 0usize;
            for raw in &pkts {
                let lt = LinkType::from_dlt_or_guess(Some(dlt), raw);
                let pkt = Packet::from_bytes(raw, lt, ParseMode::Innermost).unwrap();
                assert!(!pkt.tunnels().is_empty(), "expected GRE tunnel in {file}");
                if pkt.network().is_some() {
                    detunneled_l3 += 1;
                }
            }
            assert!(detunneled_l3 > 0, "expected detunneled L3 packets in {file}");
        }
    }
}
