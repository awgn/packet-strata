mod common;

use std::net::Ipv4Addr;

use packet_strata::packet::ether::EtherHeaderVlan;
use packet_strata::packet::header::{LinkLayer, NetworkLayer, TransportLayer, TunnelLayer};
use packet_strata::packet::iter::{LinkType, PacketIter};
use packet_strata::packet::{Packet, ParseMode};
use packet_strata::tracker::vni::VniLayer;
use smallvec::SmallVec;

/// Frame 24 (71 bytes) of `pcaps/mpls-twolevel.pcap`: Ethernet -> MPLS (2 labels: 18, 16) -> IPv4 (10.31.0.1 -> 10.34.0.1) -> TCP (11001 -> 23)
#[rustfmt::skip]
const MPLS_TWOLEVEL_PKT: [u8; 71] = [
    0x00, 0x30, 0x96, 0xe6, 0xfc, 0x39, 0x00, 0x30, 0x96, 0x05, 0x28, 0x38, 0x88, 0x47, 0x00, 0x01,
    0x2a, 0xff, 0x00, 0x01, 0x0b, 0xff, 0x45, 0xb0, 0x00, 0x31, 0x00, 0x02, 0x00, 0x00, 0xff, 0x06,
    0xa6, 0xd2, 0x0a, 0x1f, 0x00, 0x01, 0x0a, 0x22, 0x00, 0x01, 0x2a, 0xf9, 0x00, 0x17, 0xcf, 0x84,
    0x85, 0x3a, 0xc5, 0x39, 0x72, 0xd3, 0x50, 0x18, 0x10, 0x20, 0xb3, 0x6b, 0x00, 0x00, 0xff, 0xfd,
    0x03, 0xff, 0xfb, 0x1f, 0xff, 0xfb, 0x21,
];

/// Frame 1 (103 bytes) of `pcaps/mpls-in-udp.pcap`: Ethernet -> IPv4 -> UDP (49152 -> 6635) -> MPLS (label=1000) -> IPv4 (10.99.0.1 -> 10.99.0.2) -> UDP (12345 -> 53)
#[rustfmt::skip]
const MPLS_IN_UDP_PKT: [u8; 103] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00, 0x45, 0x00,
    0x00, 0x59, 0x12, 0x34, 0x40, 0x00, 0x40, 0x11, 0xa4, 0x5c, 0xc0, 0x00, 0x02, 0x01, 0xc0, 0x00,
    0x02, 0x02, 0xc0, 0x00, 0x19, 0xeb, 0x00, 0x45, 0x2e, 0xf5, 0x00, 0x3e, 0x87, 0x40, 0x45, 0x00,
    0x00, 0x39, 0x12, 0x34, 0x40, 0x00, 0x40, 0x11, 0x13, 0xb8, 0x0a, 0x63, 0x00, 0x01, 0x0a, 0x63,
    0x00, 0x02, 0x30, 0x39, 0x00, 0x35, 0x00, 0x25, 0xd8, 0xcb, 0x12, 0x34, 0x01, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63,
    0x6f, 0x6d, 0x00, 0x00, 0x01, 0x00, 0x01,
];

/// Frame 8 (289 bytes) of `pcaps/pbb.pcap`: Ethernet + 802.1Q (vid=4051) -> PBB I-Tag (I-SID=2014020) -> Customer Ethernet + 802.1Q (vid=4020) -> IPv4 (10.199.249.11 -> 10.199.249.12) -> TCP (49601 -> 49416)
#[rustfmt::skip]
const PBB_PKT: [u8; 289] = [
    0x02, 0xcc, 0xcc, 0x00, 0x3c, 0xff, 0x02, 0xcc, 0xcc, 0x00, 0x3a, 0xff, 0x81, 0x00, 0x0f, 0xd3,
    0x88, 0xe7, 0x00, 0x1e, 0xbb, 0x44, 0x10, 0x60, 0x4b, 0x7d, 0xba, 0x75, 0x10, 0x60, 0x4b, 0x7f,
    0x2d, 0x27, 0x81, 0x00, 0x0f, 0xb4, 0x08, 0x00, 0x45, 0x00, 0x00, 0xf9, 0x43, 0x22, 0x40, 0x00,
    0x80, 0x06, 0xaf, 0x36, 0x0a, 0xc7, 0xf9, 0x0b, 0x0a, 0xc7, 0xf9, 0x0c, 0xc1, 0xc1, 0xc1, 0x08,
    0x80, 0x44, 0xb7, 0xb7, 0x1a, 0x10, 0x16, 0x9f, 0x50, 0x18, 0x40, 0x29, 0x6d, 0x83, 0x00, 0x00,
    0x2d, 0x72, 0x77, 0x78, 0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x20, 0x31, 0x20, 0x75, 0x73, 0x65,
    0x72, 0x20, 0x67, 0x72, 0x6f, 0x75, 0x70, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x31,
    0x39, 0x33, 0x34, 0x38, 0x35, 0x33, 0x20, 0x44, 0x65, 0x63, 0x20, 0x30, 0x32, 0x20, 0x32, 0x30,
    0x31, 0x33, 0x20, 0x20, 0x34, 0x30, 0x30, 0x30, 0x5f, 0x35, 0x38, 0x30, 0x30, 0x31, 0x5f, 0x64,
    0x69, 0x61, 0x67, 0x2e, 0x62, 0x69, 0x6e, 0x0d, 0x0a, 0x2d, 0x72, 0x77, 0x78, 0x2d, 0x2d, 0x2d,
    0x2d, 0x2d, 0x2d, 0x20, 0x31, 0x20, 0x75, 0x73, 0x65, 0x72, 0x20, 0x67, 0x72, 0x6f, 0x75, 0x70,
    0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x31, 0x32, 0x33, 0x33, 0x36, 0x31, 0x31, 0x36, 0x20,
    0x4d, 0x61, 0x79, 0x20, 0x32, 0x35, 0x20, 0x32, 0x30, 0x31, 0x36, 0x20, 0x20, 0x34, 0x38, 0x30,
    0x30, 0x5f, 0x35, 0x39, 0x33, 0x30, 0x32, 0x33, 0x73, 0x2e, 0x69, 0x6d, 0x67, 0x0d, 0x0a, 0x2d,
    0x72, 0x77, 0x78, 0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x20, 0x31, 0x20, 0x75, 0x73, 0x65, 0x72,
    0x20, 0x67, 0x72, 0x6f, 0x75, 0x70, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x33,
    0x31, 0x35, 0x32, 0x37, 0x31, 0x20, 0x4d, 0x61, 0x72, 0x20, 0x32, 0x31, 0x20, 0x30, 0x39, 0x3a,
    0x34, 0x34, 0x20, 0x53, 0x6e, 0x6d, 0x70, 0x57, 0x61, 0x6c, 0x6b, 0x2e, 0x7a, 0x69, 0x70, 0x0d,
    0x0a,
];

#[test]
fn test_mpls_twolevel_and_mpls_in_udp() {
    let pkt =
        Packet::from_bytes(&MPLS_TWOLEVEL_PKT, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    assert_eq!(pkt.tunnels().len(), 1);
    match pkt.tunnels()[0].tunnel() {
        TunnelLayer::Mpls(stack) => assert_eq!(stack.iter().count(), 2),
        other => panic!("Expected MPLS stack, got {:?}", other),
    }
    match pkt.network() {
        Some(NetworkLayer::Ipv4(ip)) => {
            assert_eq!(ip.src_ip(), Ipv4Addr::new(10, 31, 0, 1));
            assert_eq!(ip.dst_ip(), Ipv4Addr::new(10, 34, 0, 1));
        }
        other => panic!("Expected inner IPv4, got {:?}", other),
    }
    match pkt.transport() {
        Some(TransportLayer::Tcp(tcp)) => {
            assert_eq!(tcp.src_port(), 11001);
            assert_eq!(tcp.dst_port(), 23);
        }
        other => panic!("Expected inner TCP, got {:?}", other),
    }
    let vni = SmallVec::<[VniLayer; 4]>::try_from(&pkt).unwrap();
    assert_eq!(
        vni.as_slice(),
        &[VniLayer::Mpls { label: 18 }, VniLayer::Mpls { label: 16 }]
    );

    // MPLS-in-UDP (RFC 7510)
    let udp_mpls =
        Packet::from_bytes(&MPLS_IN_UDP_PKT, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    assert_eq!(udp_mpls.tunnels().len(), 1);
    match udp_mpls.network() {
        Some(NetworkLayer::Ipv4(ip)) => {
            assert_eq!(ip.src_ip(), Ipv4Addr::new(10, 99, 0, 1));
            assert_eq!(ip.dst_ip(), Ipv4Addr::new(10, 99, 0, 2));
        }
        other => panic!("Expected inner IPv4, got {:?}", other),
    }
    match udp_mpls.transport() {
        Some(TransportLayer::Udp(udp)) => {
            assert_eq!(udp.src_port(), 12345);
            assert_eq!(udp.dst_port(), 53);
        }
        other => panic!("Expected inner UDP, got {:?}", other),
    }
}

#[test]
fn test_pbb_8021ah_detunneling() {
    let pkt = Packet::from_bytes(&PBB_PKT, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    assert_eq!(pkt.tunnels().len(), 1);
    match pkt.tunnels()[0].tunnel() {
        TunnelLayer::Pbb(pbb) => {
            assert_eq!(pbb.isid(), 0x001ebb44);
            assert_eq!(pbb.bvid(), None);
        }
        other => panic!("Expected PBB tunnel, got {:?}", other),
    }
    match pkt.link() {
        LinkLayer::Ethernet(EtherHeaderVlan::VLAN8021Q(_, vlan)) => {
            assert_eq!(vlan.vlan_id(), 4020);
        }
        other => panic!("Expected inner customer Ethernet + VLAN 4020, got {:?}", other),
    }
    match pkt.network() {
        Some(NetworkLayer::Ipv4(ip)) => {
            assert_eq!(ip.src_ip(), Ipv4Addr::new(10, 199, 249, 11));
            assert_eq!(ip.dst_ip(), Ipv4Addr::new(10, 199, 249, 12));
        }
        other => panic!("Expected inner IPv4, got {:?}", other),
    }
    match pkt.transport() {
        Some(TransportLayer::Tcp(tcp)) => {
            assert_eq!(tcp.src_port(), 49601);
            assert_eq!(tcp.dst_port(), 49416);
        }
        other => panic!("Expected inner TCP, got {:?}", other),
    }

    let names: Vec<&str> = PacketIter::new(&PBB_PKT, LinkType::Ethernet)
        .map(|h| h.unwrap().name())
        .collect();
    assert_eq!(names, ["Ethernet", "PBB", "Ethernet", "IPv4", "TCP"]);
}

#[test]
fn test_mpls_and_pbb_pcaps() {
    if let Some((dlt, pkts)) = common::read_pcap_packets("pbb.pcap") {
        assert_eq!(pkts.len(), 12);
        let mut inner_v4 = 0usize;
        let mut inner_arp = 0usize;
        let mut inner_l2_other = 0usize;
        for raw in &pkts {
            let lt = LinkType::from_dlt_or_guess(Some(dlt), raw);
            common::assert_iter_ok(raw, lt);
            let pkt = Packet::from_bytes(raw, lt, ParseMode::Innermost).unwrap();
            assert_eq!(pkt.tunnels().len(), 1);
            assert!(matches!(pkt.tunnels()[0].tunnel(), TunnelLayer::Pbb(_)));
            if pkt.arp().is_some() {
                inner_arp += 1;
            } else if matches!(pkt.network(), Some(NetworkLayer::Ipv4(_))) {
                inner_v4 += 1;
            } else {
                inner_l2_other += 1;
            }
        }
        assert_eq!((inner_v4, inner_arp, inner_l2_other), (10, 1, 1));
    }

    if let Some((dlt, pkts)) = common::read_pcap_packets("mpls-in-udp.pcap") {
        assert_eq!(pkts.len(), 1);
        let lt = LinkType::from_dlt_or_guess(Some(dlt), &pkts[0]);
        common::assert_iter_ok(&pkts[0], lt);
        let pkt = Packet::from_bytes(&pkts[0], lt, ParseMode::Innermost).unwrap();
        assert_eq!(pkt.tunnels().len(), 1);
        assert!(matches!(pkt.tunnels()[0].tunnel(), TunnelLayer::Mpls(_)));
    }

    for file in ["eompls-vlan.pcap", "eompls-nocw.pcap"] {
        if let Some((dlt, pkts)) = common::read_pcap_packets(file) {
            assert!(!pkts.is_empty());
            for raw in &pkts {
                let lt = LinkType::from_dlt_or_guess(Some(dlt), raw);
                common::assert_iter_ok(raw, lt);
                let pkt = Packet::from_bytes(raw, lt, ParseMode::Innermost).unwrap();
                assert_eq!(pkt.tunnels().len(), 1, "expected MPLS tunnel in {file}");
                assert!(pkt.transport().is_some(), "expected inner L4 in {file}");
            }
        }
    }

    // Mixed router captures containing both MPLS/EoMPLS frames and normal non-tunneled traffic
    // (EIGRP, IS-IS over 802.3/LLC, RSVP, LDP, Cisco Loopback, plain IPv4 TCP/UDP/ICMP).
    for (
        file,
        expected_total,
        expected_mpls,
        expected_normal,
        expected_normal_v4,
        expected_inner_v4,
    ) in [
        ("mpls-basic.pcap", 58usize, 17usize, 41usize, 35usize, 17usize),
        ("mpls-twolevel.pcap", 38, 15, 23, 17, 15),
        ("eompls.pcap", 56, 50, 6, 0, 30),
    ] {
        if let Some((dlt, pkts)) = common::read_pcap_packets(file) {
            assert_eq!(pkts.len(), expected_total, "packet count in {file}");
            let mut mpls_count = 0usize;
            let mut normal_count = 0usize;
            let mut normal_v4 = 0usize;
            let mut inner_v4 = 0usize;
            for raw in &pkts {
                let lt = LinkType::from_dlt_or_guess(Some(dlt), raw);
                common::assert_iter_ok(raw, lt);
                let pkt = Packet::from_bytes(raw, lt, ParseMode::Innermost).unwrap();
                if pkt.tunnels().is_empty() {
                    normal_count += 1;
                    if matches!(pkt.network(), Some(NetworkLayer::Ipv4(_))) {
                        normal_v4 += 1;
                    }
                } else {
                    assert!(
                        pkt.tunnels()
                            .iter()
                            .any(|t| matches!(t.tunnel(), TunnelLayer::Mpls(_))),
                        "expected MPLS tunnel layer in {file}"
                    );
                    mpls_count += 1;
                    if matches!(pkt.network(), Some(NetworkLayer::Ipv4(_))) {
                        inner_v4 += 1;
                    }
                }
            }
            assert_eq!(
                (mpls_count, normal_count, normal_v4, inner_v4),
                (
                    expected_mpls,
                    expected_normal,
                    expected_normal_v4,
                    expected_inner_v4
                ),
                "mixed traffic mismatch in {file}"
            );
        }
    }
}

/// Frame 1 (144 bytes) of `pcaps/eompls-vlan.pcap`:
/// Ethernet -> MPLS (labels 19, 16) -> PW Ethernet Control Word (`0x00000000`) -> Ethernet (cc:00:...) + 802.1Q (vid=1) -> IPv4 (192.168.1.1 -> 192.168.1.2) -> ICMP
#[rustfmt::skip]
const EOMPLS_CW_VLAN_PKT: [u8; 144] = [
    0xcc, 0x03, 0x04, 0xdc, 0x00, 0x10, 0xcc, 0x04, 0x04, 0xdc, 0x00, 0x10, 0x88, 0x47, 0x00, 0x01,
    0x30, 0xfe, 0x00, 0x01, 0x01, 0xff, 0x00, 0x00, 0x00, 0x00, 0xcc, 0x00, 0x0a, 0x64, 0x00, 0x00,
    0xcc, 0x07, 0x0d, 0x08, 0x00, 0x00, 0x81, 0x00, 0x00, 0x01, 0x08, 0x00, 0x45, 0x00, 0x00, 0x64,
    0x00, 0x05, 0x00, 0x00, 0xff, 0x01, 0x38, 0x40, 0xc0, 0xa8, 0x01, 0x01, 0xc0, 0xa8, 0x01, 0x02,
    0x08, 0x00, 0xb4, 0x90, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0xc9, 0xb4,
    0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd,
    0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd,
    0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd,
    0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd,
];

/// Frame 2 (72 bytes) of `pcaps/eompls-nocw.pcap`:
/// Ethernet -> MPLS (label 200) -> Ethernet without CW (Dst MAC `42:01:0a:00:00:02`, nibble 4!) -> IPv4 (10.50.2.1 -> 10.50.2.2) -> ICMP
#[rustfmt::skip]
const EOMPLS_NOCW_MAC4_PKT: [u8; 72] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x88, 0x47, 0x00, 0x0c,
    0x81, 0x40, 0x42, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x42, 0x01, 0x0a, 0x00, 0x00, 0x01, 0x08, 0x00,
    0x45, 0x00, 0x00, 0x28, 0x12, 0x34, 0x40, 0x00, 0x40, 0x01, 0x10, 0x3b, 0x0a, 0x32, 0x02, 0x01,
    0x0a, 0x32, 0x02, 0x02, 0x08, 0x00, 0x9a, 0xe8, 0x22, 0x22, 0x00, 0x01, 0x6d, 0x61, 0x63, 0x2d,
    0x6e, 0x69, 0x62, 0x62, 0x6c, 0x65, 0x2d, 0x34,
];

#[test]
fn test_eompls_control_word_and_nocw_detunneling() {
    let cw_pkt = Packet::from_bytes(
        &EOMPLS_CW_VLAN_PKT,
        LinkType::Ethernet,
        ParseMode::Innermost,
    )
    .unwrap();
    assert_eq!(cw_pkt.tunnels().len(), 1);
    match cw_pkt.link() {
        LinkLayer::Ethernet(EtherHeaderVlan::VLAN8021Q(_, vlan)) => {
            assert_eq!(vlan.vlan_id(), 1);
        }
        other => panic!("Expected inner Ethernet + VLAN 1, got {:?}", other),
    }
    match cw_pkt.network() {
        Some(NetworkLayer::Ipv4(ip)) => {
            assert_eq!(ip.src_ip(), Ipv4Addr::new(192, 168, 1, 1));
            assert_eq!(ip.dst_ip(), Ipv4Addr::new(192, 168, 1, 2));
        }
        other => panic!("Expected inner IPv4, got {:?}", other),
    }
    assert!(matches!(cw_pkt.transport(), Some(TransportLayer::Icmp(_))));

    let names: Vec<&str> = PacketIter::new(&EOMPLS_CW_VLAN_PKT, LinkType::Ethernet)
        .map(|h| h.unwrap().name())
        .collect();
    assert_eq!(names, ["Ethernet", "MPLS", "Ethernet", "IPv4", "ICMP"]);

    // EoMPLS without CW where Dst MAC starts with 0x4X
    let nocw_pkt = Packet::from_bytes(
        &EOMPLS_NOCW_MAC4_PKT,
        LinkType::Ethernet,
        ParseMode::Innermost,
    )
    .unwrap();
    assert_eq!(nocw_pkt.tunnels().len(), 1);
    match nocw_pkt.network() {
        Some(NetworkLayer::Ipv4(ip)) => {
            assert_eq!(ip.src_ip(), Ipv4Addr::new(10, 50, 2, 1));
            assert_eq!(ip.dst_ip(), Ipv4Addr::new(10, 50, 2, 2));
        }
        other => panic!("Expected inner IPv4, got {:?}", other),
    }
    assert_eq!(nocw_pkt.data(), b"mac-nibble-4");
}
