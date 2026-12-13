mod common;

use std::net::Ipv4Addr;

use packet_strata::packet::ether::EtherHeaderVlan;
use packet_strata::packet::header::{LinkLayer, NetworkLayer, TransportLayer, TunnelLayer};
use packet_strata::packet::iter::{LinkType, PacketIter};
use packet_strata::packet::{Packet, ParseMode};
use packet_strata::tracker::vni::VniLayer;
use smallvec::SmallVec;

/// Frame 1 of `pcaps/qinq-triple.pcap` (77 bytes):
/// Ethernet (0x9100) -> VLAN 1000 (0x88A8) -> 802.1ad VLAN 200 (0x8100) -> VLAN 30 (0x0800) -> IPv4 (10.1.2.3 -> 10.1.2.4) -> TCP (44444 -> 8080)
#[rustfmt::skip]
const QINQ_TRIPLE_PKT: [u8; 77] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x91, 0x00, 0xa3, 0xe8,
    0x88, 0xa8, 0x60, 0xc8, 0x81, 0x00, 0x20, 0x1e, 0x08, 0x00, 0x45, 0x00, 0x00, 0x33, 0x12, 0x34,
    0x40, 0x00, 0x40, 0x06, 0x10, 0x89, 0x0a, 0x01, 0x02, 0x03, 0x0a, 0x01, 0x02, 0x04, 0xad, 0x9c,
    0x1f, 0x90, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x14, 0x50, 0x18, 0xfa, 0xf0, 0x7a, 0x58,
    0x00, 0x00, 0x71, 0x69, 0x6e, 0x71, 0x2d, 0x74, 0x72, 0x69, 0x70, 0x6c, 0x65,
];

/// Header prefix from Frame 1 of `pcaps/802_1ad.pcap` (adapted total_length=28):
/// Ethernet (0x88A8) -> 802.1ad S-VLAN 30 (0x8100) -> 802.1Q C-VLAN 100 (0x0800) -> IPv4 (192.85.1.22 -> 192.85.1.14)
#[rustfmt::skip]
const IEEE_8021AD_QINQ_PKT: [u8; 50] = [
    0x00, 0x10, 0x94, 0x00, 0x00, 0x0c, 0x00, 0x10, 0x94, 0x00, 0x00, 0x14, 0x88, 0xa8, 0x00, 0x1e,
    0x81, 0x00, 0x00, 0x64, 0x08, 0x00, 0x45, 0x00, 0x00, 0x1c, 0x54, 0xb0, 0x00, 0x00, 0xff, 0x11,
    0x00, 0x00, 0xc0, 0x55, 0x01, 0x16, 0xc0, 0x55, 0x01, 0x0e, 0x04, 0xd2, 0x16, 0x2e, 0x00, 0x08,
    0x00, 0x00,
];

#[test]
fn test_8021ad_qinq_double_vlan_detunneling() {
    let pkt = Packet::from_bytes(
        &IEEE_8021AD_QINQ_PKT,
        LinkType::Ethernet,
        ParseMode::Innermost,
    )
    .unwrap();
    match pkt.link() {
        LinkLayer::Ethernet(EtherHeaderVlan::VLAN8021QNested(_, svlan, cvlan)) => {
            assert_eq!(svlan.vlan_id(), 30);
            assert_eq!(cvlan.vlan_id(), 100);
        }
        other => panic!("Expected 802.1ad + 802.1Q nested VLANs, got {:?}", other),
    }
    match pkt.network() {
        Some(NetworkLayer::Ipv4(ip)) => {
            assert_eq!(ip.src_ip(), Ipv4Addr::new(192, 85, 1, 22));
            assert_eq!(ip.dst_ip(), Ipv4Addr::new(192, 85, 1, 14));
        }
        other => panic!("Expected IPv4, got {:?}", other),
    }
    assert!(matches!(pkt.transport(), Some(TransportLayer::Udp(_))));

    let vni = SmallVec::<[VniLayer; 4]>::try_from(&pkt).unwrap();
    assert_eq!(
        vni.as_slice(),
        &[VniLayer::Vlan { vid: 30 }, VniLayer::Vlan { vid: 100 }]
    );
}

#[test]
fn test_qinq_triple_vlan_detunneling() {
    let pkt =
        Packet::from_bytes(&QINQ_TRIPLE_PKT, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    match pkt.link() {
        LinkLayer::Ethernet(eth @ EtherHeaderVlan::VLAN8021QTriple(_, vlans)) => {
            assert_eq!(eth.vlan_count(), 3);
            assert_eq!(vlans[0].vlan_id(), 1000);
            assert_eq!(vlans[0].vlan_pcp(), 5);
            assert_eq!(vlans[1].vlan_id(), 200);
            assert_eq!(vlans[1].vlan_pcp(), 3);
            assert_eq!(vlans[2].vlan_id(), 30);
            assert_eq!(vlans[2].vlan_pcp(), 1);
        }
        other => panic!("Expected triple VLAN, got {:?}", other),
    }
    match pkt.transport() {
        Some(TransportLayer::Tcp(tcp)) => {
            assert_eq!(tcp.src_port(), 44444);
            assert_eq!(tcp.dst_port(), 8080);
        }
        other => panic!("Expected TCP, got {:?}", other),
    }
    assert_eq!(pkt.data(), b"qinq-triple");

    let vni = SmallVec::<[VniLayer; 4]>::try_from(&pkt).unwrap();
    assert_eq!(
        vni.as_slice(),
        &[
            VniLayer::Vlan { vid: 1000 },
            VniLayer::Vlan { vid: 200 },
            VniLayer::Vlan { vid: 30 }
        ]
    );
}

#[test]
fn test_pbb_with_outer_8021ad_btag_still_parses_as_pbb() {
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]); // B-DA
    frame.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]); // B-SA
    frame.extend_from_slice(&[0x88, 0xA8, 0x01, 0xF4]); // B-Tag: B-VID = 500
    frame.extend_from_slice(&[0x88, 0xE7, 0x00, 0x00, 0x01, 0x00]); // I-Tag: I-SID = 256
    frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]); // C-DA
    frame.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]); // C-SA
    frame.extend_from_slice(&[0x08, 0x00]); // IPv4
    frame.extend_from_slice(&[
        0x45, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x00, 0x00, 0x40, 0x01, 0x00, 0x00, 10, 0, 0, 1, 10, 0,
        0, 2, 0x08, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01,
    ]);

    let pkt = Packet::from_bytes(&frame, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    assert_eq!(pkt.tunnels().len(), 1);
    match pkt.tunnels()[0].tunnel() {
        TunnelLayer::Pbb(pbb) => {
            assert_eq!(pbb.bvid(), Some(500));
            assert_eq!(pbb.isid(), 256);
        }
        other => panic!("Expected PBB with B-Tag, got {:?}", other),
    }
    let names: Vec<&str> = PacketIter::new(&frame, LinkType::Ethernet)
        .map(|h| h.unwrap().name())
        .collect();
    assert_eq!(names, ["Ethernet", "PBB", "Ethernet", "IPv4", "ICMP"]);
}

#[test]
fn test_qinq_pcap_files() {
    for (file, expected_vlan_depth) in [
        ("802_1ad.pcap", 2usize),
        ("qinq-http.pcap", 2),
        ("qinq-triple.pcap", 3),
    ] {
        if let Some((dlt, pkts)) = common::read_pcap_packets(file) {
            assert!(!pkts.is_empty());
            for raw in &pkts {
                let lt = LinkType::from_dlt_or_guess(Some(dlt), raw);
                let pkt = Packet::from_bytes(raw, lt, ParseMode::Innermost).unwrap();
                match pkt.link() {
                    LinkLayer::Ethernet(eth) => assert_eq!(eth.vlan_count(), expected_vlan_depth),
                    other => panic!("Expected Ethernet, got {:?}", other),
                }
                assert!(pkt.network().is_some(), "expected network layer in {file}");
            }
        }
    }
}
