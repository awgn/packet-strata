mod common;

use std::net::Ipv4Addr;

use packet_strata::packet::header::{NetworkLayer, TransportLayer, TunnelLayer};
use packet_strata::packet::iter::{LinkType, PacketIter};
use packet_strata::packet::{Packet, ParseMode};
use packet_strata::tracker::vni::VniLayer;
use smallvec::SmallVec;

/// Frame 1 (148 bytes) of `pcaps/vxlan.pcap`: Ethernet -> IPv4 (192.168.203.1 -> 192.168.202.1) -> UDP (45149 -> 4789) -> VXLAN (vni=0) -> Ethernet -> IPv4 (192.168.203.3 -> 192.168.203.5) -> ICMP
#[rustfmt::skip]
const VXLAN_PKT: [u8; 148] = [
    0x00, 0x16, 0x3e, 0x08, 0x71, 0xcf, 0x36, 0xdc, 0x85, 0x1e, 0xb3, 0x40, 0x08, 0x00, 0x45, 0x00,
    0x00, 0x86, 0xd2, 0xc0, 0x40, 0x00, 0x40, 0x11, 0x51, 0x52, 0xc0, 0xa8, 0xcb, 0x01, 0xc0, 0xa8,
    0xca, 0x01, 0xb0, 0x5d, 0x12, 0xb5, 0x00, 0x72, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x30, 0x88, 0x01, 0x00, 0x02, 0x00, 0x16, 0x3e, 0x37, 0xf6, 0x04, 0x08, 0x00,
    0x45, 0x00, 0x00, 0x54, 0x00, 0x00, 0x40, 0x00, 0x40, 0x01, 0x23, 0x4f, 0xc0, 0xa8, 0xcb, 0x03,
    0xc0, 0xa8, 0xcb, 0x05, 0x08, 0x00, 0xf6, 0xf2, 0x05, 0x0c, 0x00, 0x01, 0xfc, 0xe2, 0x97, 0x51,
    0x00, 0x00, 0x00, 0x00, 0xa6, 0xf8, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x11, 0x12, 0x13,
    0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23,
    0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33,
    0x34, 0x35, 0x36, 0x37,
];

/// Frame 1 (200 bytes) of `pcaps/geneve-options.pcap`: Ethernet -> IPv4 -> UDP (6667 -> 6081) -> Geneve (vni=0x0c012e, 3 options = 76 bytes) -> Ethernet -> IPv4 -> TCP (39088 -> 80)
#[rustfmt::skip]
const GENEVE_OPTS_PKT: [u8; 200] = [
    0x72, 0xc4, 0x94, 0x48, 0x56, 0xa8, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x08, 0x00, 0x45, 0x00,
    0x00, 0xba, 0x00, 0x00, 0x00, 0x00, 0x40, 0x11, 0x24, 0x0e, 0xc0, 0xa8, 0x21, 0xb3, 0xc0, 0xa8,
    0xb3, 0x21, 0x1a, 0x0b, 0x17, 0xc1, 0x00, 0xa6, 0xe8, 0x90, 0x13, 0x00, 0x65, 0x58, 0x0c, 0x01,
    0x2e, 0x00, 0x01, 0x00, 0x01, 0x04, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x30,
    0x61, 0x62, 0x63, 0x64, 0x65, 0x00, 0x01, 0x00, 0x02, 0x09, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35,
    0x36, 0x37, 0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35,
    0x36, 0x37, 0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x30, 0x00, 0x00, 0x00, 0x01, 0x00,
    0x03, 0x03, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x00, 0x00, 0x62, 0x94,
    0x75, 0x30, 0xe1, 0x8f, 0x26, 0xed, 0x54, 0xf8, 0xc4, 0x28, 0x08, 0x00, 0x45, 0x00, 0x00, 0x3c,
    0x62, 0xdf, 0x40, 0x00, 0x40, 0x06, 0x88, 0x71, 0x0a, 0x00, 0x00, 0xe2, 0x5f, 0xd9, 0xe4, 0xb0,
    0x98, 0xb0, 0x00, 0x50, 0x91, 0xea, 0xd1, 0xc9, 0x00, 0x00, 0x00, 0x00, 0xa0, 0x02, 0xfd, 0x5c,
    0x4f, 0x9a, 0x00, 0x00, 0x02, 0x04, 0x05, 0x82, 0x04, 0x02, 0x08, 0x0a, 0xd2, 0x26, 0x24, 0x68,
    0x00, 0x00, 0x00, 0x00, 0x01, 0x03, 0x03, 0x07,
];

#[test]
fn test_vxlan_detunneling() {
    let pkt = Packet::from_bytes(&VXLAN_PKT, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    assert_eq!(pkt.tunnels().len(), 1);
    match pkt.tunnels()[0].tunnel() {
        TunnelLayer::Vxlan(vxlan) => {
            assert!(vxlan.is_vni_valid());
            assert_eq!(vxlan.vni(), 0);
        }
        other => panic!("Expected VXLAN, got {:?}", other),
    }
    match pkt.network() {
        Some(NetworkLayer::Ipv4(ip)) => {
            assert_eq!(ip.src_ip(), Ipv4Addr::new(192, 168, 203, 3));
            assert_eq!(ip.dst_ip(), Ipv4Addr::new(192, 168, 203, 5));
        }
        other => panic!("Expected inner IPv4, got {:?}", other),
    }
    assert!(matches!(pkt.transport(), Some(TransportLayer::Icmp(_))));

    let names: Vec<&str> = PacketIter::new(&VXLAN_PKT, LinkType::Ethernet)
        .map(|h| h.unwrap().name())
        .collect();
    assert_eq!(
        names,
        ["Ethernet", "IPv4", "UDP", "VXLAN", "Ethernet", "IPv4", "ICMP"]
    );
}

#[test]
fn test_geneve_with_options_detunneling() {
    let pkt =
        Packet::from_bytes(&GENEVE_OPTS_PKT, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    assert_eq!(pkt.tunnels().len(), 1);
    match pkt.tunnels()[0].tunnel() {
        TunnelLayer::Geneve(geneve) => {
            assert_eq!(geneve.vni(), 0x0c012e);
            assert_eq!(geneve.options_length(), 76);
            assert_eq!(geneve.options_iter().count(), 3);
        }
        other => panic!("Expected Geneve, got {:?}", other),
    }
    match pkt.network() {
        Some(NetworkLayer::Ipv4(ip)) => {
            assert_eq!(ip.src_ip(), Ipv4Addr::new(10, 0, 0, 226));
            assert_eq!(ip.dst_ip(), Ipv4Addr::new(95, 217, 228, 176));
        }
        other => panic!("Expected inner IPv4, got {:?}", other),
    }
    match pkt.transport() {
        Some(TransportLayer::Tcp(tcp)) => {
            assert_eq!(tcp.src_port(), 39088);
            assert_eq!(tcp.dst_port(), 80);
        }
        other => panic!("Expected inner TCP, got {:?}", other),
    }

    let vni = SmallVec::<[VniLayer; 4]>::try_from(&pkt).unwrap();
    assert!(matches!(
        vni.as_slice(),
        [VniLayer::Geneve {
            vni: 0x0c012e,
            protocol_type: 0x6558,
            ..
        }]
    ));
}

#[test]
fn test_vxlan_and_geneve_pcaps() {
    for file in [
        "vxlan.pcap",
        "vxlan-http.pcap",
        "vxlan-gbp.pcap",
        "vxlan-8472.pcap",
        "geneve.pcap",
        "geneve-options.pcap",
    ] {
        if let Some((dlt, pkts)) = common::read_pcap_packets(file) {
            assert!(!pkts.is_empty());
            for raw in &pkts {
                let lt = LinkType::from_dlt_or_guess(Some(dlt), raw);
                let pkt = Packet::from_bytes(raw, lt, ParseMode::Innermost).unwrap();
                assert_eq!(pkt.tunnels().len(), 1, "expected tunnel in {file}");
            }
        }
    }

    if let Some((dlt, pkts)) = common::read_pcap_packets("vxlan-gbp.pcap") {
        let lt = LinkType::from_dlt_or_guess(Some(dlt), &pkts[0]);
        let pkt = Packet::from_bytes(&pkts[0], lt, ParseMode::Innermost).unwrap();
        match pkt.tunnels()[0].tunnel() {
            TunnelLayer::Vxlan(vxlan) => {
                assert!(vxlan.has_gbp());
                assert_eq!(vxlan.vni(), 11);
                assert_eq!(vxlan.group_policy_id(), Some(53746));
            }
            other => panic!("Expected VXLAN, got {:?}", other),
        }
        let vni = SmallVec::<[VniLayer; 4]>::try_from(&pkt).unwrap();
        assert!(matches!(
            vni.as_slice(),
            [VniLayer::Vxlan {
                vni: 11,
                group_id: 53746,
                ..
            }]
        ));
    }

    if let Some((dlt, pkts)) = common::read_pcap_packets("vxlan-gpe.pcap") {
        assert_eq!(pkts.len(), 4);
        // Frame 1: IPv4
        let lt = LinkType::from_dlt_or_guess(Some(dlt), &pkts[0]);
        let p0 = Packet::from_bytes(&pkts[0], lt, ParseMode::Innermost).unwrap();
        assert!(matches!(p0.network(), Some(NetworkLayer::Ipv4(_))));
        assert!(matches!(p0.transport(), Some(TransportLayer::Tcp(_))));

        // Frame 2: IPv6
        let p1 = Packet::from_bytes(&pkts[1], lt, ParseMode::Innermost).unwrap();
        assert!(matches!(p1.network(), Some(NetworkLayer::Ipv6(_))));
        assert!(matches!(p1.transport(), Some(TransportLayer::Icmp6(_))));

        // Frame 3: Ethernet + IPv4 + ICMP
        let p2 = Packet::from_bytes(&pkts[2], lt, ParseMode::Innermost).unwrap();
        assert!(matches!(p2.network(), Some(NetworkLayer::Ipv4(_))));
        assert!(matches!(p2.transport(), Some(TransportLayer::Icmp(_))));

        // Frame 4: VXLAN-GPE -> MPLS(300) -> IPv4 -> TCP
        let p3 = Packet::from_bytes(&pkts[3], lt, ParseMode::Innermost).unwrap();
        assert_eq!(p3.tunnels().len(), 2);
        let vni = SmallVec::<[VniLayer; 4]>::try_from(&p3).unwrap();
        assert!(matches!(
            vni.as_slice(),
            [
                VniLayer::VxlanGpe {
                    vni: 5005,
                    next_protocol: 0x05,
                    ..
                },
                VniLayer::Mpls { label: 300 }
            ]
        ));
    }
}

/// Frame 1 (105 bytes) of `pcaps/vxlan-8472.pcap`: UDP dst 8472 -> VXLAN (VNI=8472, GBP D=1 A=1 GPID=4242) -> Ethernet -> IPv4 -> ICMP
#[rustfmt::skip]
const VXLAN_8472_PKT: [u8; 105] = [
    0x52, 0x54, 0x00, 0xaa, 0xbb, 0x02, 0x52, 0x54, 0x00, 0xaa, 0xbb, 0x01, 0x08, 0x00, 0x45, 0x00,
    0x00, 0x5b, 0x12, 0x34, 0x40, 0x00, 0x40, 0x11, 0xd0, 0x3a, 0xac, 0x10, 0x00, 0x01, 0xac, 0x10,
    0x00, 0x02, 0xc8, 0x22, 0x21, 0x18, 0x00, 0x47, 0xe8, 0x96, 0x88, 0x48, 0x10, 0x92, 0x00, 0x21,
    0x18, 0x00, 0x02, 0x42, 0x0a, 0xf4, 0x01, 0x02, 0x02, 0x42, 0x0a, 0xf4, 0x01, 0x01, 0x08, 0x00,
    0x45, 0x00, 0x00, 0x29, 0x12, 0x34, 0x40, 0x00, 0x40, 0x01, 0x10, 0xb6, 0x0a, 0xf4, 0x01, 0x01,
    0x0a, 0xf4, 0x01, 0x02, 0x08, 0x00, 0x49, 0x52, 0x11, 0x11, 0x00, 0x01, 0x70, 0x61, 0x63, 0x6b,
    0x65, 0x74, 0x2d, 0x73, 0x74, 0x72, 0x61, 0x74, 0x61,
];

/// Frame 1 (90 bytes) of `pcaps/vxlan-gpe.pcap`: UDP dst 4790 -> VXLAN-GPE (VNI=5001, NextProto=1 IPv4) -> IPv4 (10.10.1.1 -> 10.10.1.2) -> TCP (44556 -> 443)
#[rustfmt::skip]
const VXLAN_GPE_IPV4_PKT: [u8; 90] = [
    0x52, 0x54, 0x00, 0x11, 0x22, 0x02, 0x52, 0x54, 0x00, 0x11, 0x22, 0x01, 0x08, 0x00, 0x45, 0x00,
    0x00, 0x4c, 0x12, 0x34, 0x40, 0x00, 0x40, 0x11, 0xd4, 0x02, 0xc6, 0x33, 0x64, 0x01, 0xc6, 0x33,
    0x64, 0x02, 0xcf, 0x09, 0x12, 0xb6, 0x00, 0x38, 0x4a, 0x70, 0x0c, 0x00, 0x00, 0x01, 0x00, 0x13,
    0x89, 0x00, 0x45, 0x00, 0x00, 0x28, 0x12, 0x34, 0x40, 0x00, 0x40, 0x06, 0x12, 0x86, 0x0a, 0x0a,
    0x01, 0x01, 0x0a, 0x0a, 0x01, 0x02, 0xae, 0x0c, 0x01, 0xbb, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00,
    0x00, 0x00, 0x50, 0x02, 0xfa, 0xf0, 0xee, 0xaf, 0x00, 0x00,
];

#[test]
fn test_vxlan_8472_and_gbp_detunneling() {
    let pkt =
        Packet::from_bytes(&VXLAN_8472_PKT, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    assert_eq!(pkt.tunnels().len(), 1);
    match pkt.tunnels()[0].tunnel() {
        TunnelLayer::Vxlan(vxlan) => {
            assert_eq!(vxlan.vni(), 8472);
            assert!(vxlan.has_gbp());
            assert!(vxlan.dont_learn());
            assert!(vxlan.policy_applied());
            assert_eq!(vxlan.group_policy_id(), Some(4242));
        }
        other => panic!("Expected VXLAN on port 8472, got {:?}", other),
    }
    match pkt.network() {
        Some(NetworkLayer::Ipv4(ip)) => {
            assert_eq!(ip.src_ip(), Ipv4Addr::new(10, 244, 1, 1));
            assert_eq!(ip.dst_ip(), Ipv4Addr::new(10, 244, 1, 2));
        }
        other => panic!("Expected inner IPv4, got {:?}", other),
    }
    let vni = SmallVec::<[VniLayer; 4]>::try_from(&pkt).unwrap();
    assert!(matches!(
        vni.as_slice(),
        [VniLayer::Vxlan {
            vni: 8472,
            group_id: 4242,
            ..
        }]
    ));
}

#[test]
fn test_vxlan_gpe_detunneling() {
    let pkt =
        Packet::from_bytes(&VXLAN_GPE_IPV4_PKT, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    assert_eq!(pkt.tunnels().len(), 1);
    match pkt.tunnels()[0].tunnel() {
        TunnelLayer::VxlanGpe(gpe) => {
            assert_eq!(gpe.vni(), 5001);
            assert!(gpe.is_vni_valid());
            assert!(gpe.has_next_protocol());
            assert!(!gpe.is_oam());
            assert_eq!(gpe.next_protocol(), 0x01);
        }
        other => panic!("Expected VXLAN-GPE, got {:?}", other),
    }
    match pkt.network() {
        Some(NetworkLayer::Ipv4(ip)) => {
            assert_eq!(ip.src_ip(), Ipv4Addr::new(10, 10, 1, 1));
            assert_eq!(ip.dst_ip(), Ipv4Addr::new(10, 10, 1, 2));
        }
        other => panic!("Expected inner IPv4, got {:?}", other),
    }
    match pkt.transport() {
        Some(TransportLayer::Tcp(tcp)) => {
            assert_eq!(tcp.src_port(), 44556);
            assert_eq!(tcp.dst_port(), 443);
        }
        other => panic!("Expected inner TCP, got {:?}", other),
    }

    let names: Vec<&str> = PacketIter::new(&VXLAN_GPE_IPV4_PKT, LinkType::Ethernet)
        .map(|h| h.unwrap().name())
        .collect();
    assert_eq!(names, ["Ethernet", "IPv4", "UDP", "VXLAN-GPE", "IPv4", "TCP"]);
}
