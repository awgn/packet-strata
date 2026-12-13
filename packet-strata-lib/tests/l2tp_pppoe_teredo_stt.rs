mod common;

use std::net::{Ipv4Addr, Ipv6Addr};

use packet_strata::packet::header::{NetworkLayer, TransportLayer, TunnelLayer};
use packet_strata::packet::iter::{LinkType, PacketIter};
use packet_strata::packet::{Packet, ParseMode};
use packet_strata::tracker::vni::VniLayer;
use smallvec::SmallVec;

/// Frame 27 (100 bytes) of `pcaps/l2tpv2.pcap`: Ethernet -> IPv4 -> UDP (1701 -> 1701) -> L2TPv2 (tid=62495, sid=9822) -> PPP (IPv6) -> IPv6 -> ICMPv6 Router Solicitation
#[rustfmt::skip]
const L2TPV2_PPP_IPV6_PKT: [u8; 100] = [
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x08, 0x00, 0x45, 0x00,
    0x00, 0x56, 0xc9, 0x09, 0x00, 0x00, 0x40, 0x11, 0x9b, 0x95, 0x0a, 0xfb, 0x00, 0x02, 0x0a, 0xfb,
    0x00, 0x01, 0x06, 0xa5, 0x06, 0xa5, 0x00, 0x42, 0x00, 0x00, 0x00, 0x02, 0xf4, 0x1f, 0x26, 0x5e,
    0xff, 0x03, 0x00, 0x57, 0x60, 0x00, 0x00, 0x00, 0x00, 0x08, 0x3a, 0xff, 0xfe, 0x80, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xac, 0x1d, 0xb9, 0x28, 0x6e, 0xbb, 0x27, 0x24, 0xff, 0x02, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x85, 0x00, 0x82, 0x11,
    0x00, 0x00, 0x00, 0x00,
];

/// Frame 1 (92 bytes) of `pcaps/l2tpv3.pcap`: Ethernet -> IPv4 (proto 115) -> L2TPv3 (sid=0x1234) -> Ethernet (52:54:00:...) -> IPv4 (172.16.1.10 -> 172.16.1.20) -> TCP (54321 -> 80)
#[rustfmt::skip]
const L2TPV3_PKT: [u8; 92] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00, 0x45, 0x00,
    0x00, 0x4e, 0x12, 0x34, 0x40, 0x00, 0x40, 0x73, 0xd3, 0x9e, 0xc6, 0x33, 0x64, 0x01, 0xc6, 0x33,
    0x64, 0x02, 0x00, 0x00, 0x12, 0x34, 0x52, 0x54, 0x00, 0x12, 0x34, 0x56, 0x52, 0x54, 0x00, 0x65,
    0x43, 0x21, 0x08, 0x00, 0x45, 0x00, 0x00, 0x28, 0x12, 0x34, 0x40, 0x00, 0x40, 0x06, 0xce, 0x5d,
    0xac, 0x10, 0x01, 0x0a, 0xac, 0x10, 0x01, 0x14, 0xd4, 0x31, 0x00, 0x50, 0x00, 0x00, 0x03, 0xe8,
    0x00, 0x00, 0x00, 0x00, 0x50, 0x02, 0xfa, 0xf0, 0x82, 0x49, 0x00, 0x00,
];

/// Frame 4 (150 bytes) of `pcaps/pppoe-http.pcap`: Ethernet -> PPPoE Session (sid=0x002d) -> PPP (compressed proto 0x21) -> IPv4 (10.100.0.0 -> 142.250.179.131) -> TCP (57013 -> 80) -> HTTP GET
#[rustfmt::skip]
const PPPOE_HTTP_PKT: [u8; 150] = [
    0x00, 0x0c, 0x29, 0x39, 0xf3, 0xc3, 0x00, 0x0c, 0x29, 0x20, 0x8e, 0xa1, 0x88, 0x64, 0x11, 0x00,
    0x00, 0x2d, 0x00, 0x82, 0x21, 0x45, 0x00, 0x00, 0x81, 0x00, 0x00, 0x40, 0x00, 0x40, 0x06, 0xed,
    0x95, 0x0a, 0x64, 0x00, 0x00, 0x8e, 0xfa, 0xb3, 0x83, 0xde, 0xb5, 0x00, 0x50, 0xd4, 0xbd, 0x76,
    0x55, 0x50, 0x2b, 0xc8, 0xdd, 0x80, 0x18, 0x02, 0x02, 0xe5, 0xeb, 0x00, 0x00, 0x01, 0x01, 0x08,
    0x0a, 0xcb, 0xae, 0x92, 0x75, 0xe1, 0xc6, 0xbc, 0x4f, 0x47, 0x45, 0x54, 0x20, 0x2f, 0x20, 0x48,
    0x54, 0x54, 0x50, 0x2f, 0x31, 0x2e, 0x31, 0x0d, 0x0a, 0x48, 0x6f, 0x73, 0x74, 0x3a, 0x20, 0x77,
    0x77, 0x77, 0x2e, 0x67, 0x6f, 0x6f, 0x67, 0x6c, 0x65, 0x2e, 0x6e, 0x6c, 0x0d, 0x0a, 0x55, 0x73,
    0x65, 0x72, 0x2d, 0x41, 0x67, 0x65, 0x6e, 0x74, 0x3a, 0x20, 0x63, 0x75, 0x72, 0x6c, 0x2f, 0x37,
    0x2e, 0x37, 0x36, 0x2e, 0x31, 0x0d, 0x0a, 0x41, 0x63, 0x63, 0x65, 0x70, 0x74, 0x3a, 0x20, 0x2a,
    0x2f, 0x2a, 0x0d, 0x0a, 0x0d, 0x0a,
];

/// Frame 3 (108 bytes) of `pcaps/teredo.pcap`: Ethernet -> IPv4 -> UDP (52674 -> 3544) -> Teredo -> IPv6 -> ICMPv6 Echo Request
#[rustfmt::skip]
const TEREDO_PKT: [u8; 108] = [
    0x28, 0x10, 0x7b, 0x51, 0x4c, 0x50, 0x8c, 0xa9, 0x82, 0x75, 0x5d, 0x62, 0x08, 0x00, 0x45, 0x00,
    0x00, 0x5e, 0x88, 0x88, 0x00, 0x00, 0x40, 0x11, 0xd7, 0x02, 0xc0, 0xa8, 0x00, 0x66, 0x53, 0xaa,
    0x06, 0x4c, 0xcd, 0xc2, 0x0d, 0xd8, 0x00, 0x4a, 0x6e, 0x74, 0x60, 0x00, 0x00, 0x00, 0x00, 0x1a,
    0x3a, 0x80, 0x20, 0x01, 0x00, 0x00, 0x53, 0xaa, 0x06, 0x4c, 0x20, 0x4e, 0x32, 0x3d, 0xa3, 0xcd,
    0x9b, 0xcf, 0x20, 0x01, 0x41, 0xd0, 0x00, 0x01, 0x95, 0x98, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x80, 0x00, 0x0a, 0x80, 0x4d, 0xd2, 0x5d, 0xbb, 0x4f, 0xf4, 0x6d, 0x05, 0xca, 0xa4,
    0x2d, 0xd1, 0xd4, 0x45, 0x75, 0x38, 0x2c, 0xec, 0xf8, 0x8d, 0xa1, 0xa9,
];

/// Frame 1 (135 bytes) of `pcaps/stt.pcap`: Ethernet -> IPv4 -> STT pseudo-TCP (50000 -> 7471) + STT Frame (ctx=0xabcdef, vlan=100) -> Ethernet -> IPv4 (10.200.1.10 -> 10.200.1.20) -> TCP (45678 -> 443)
#[rustfmt::skip]
const STT_PKT: [u8; 135] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00, 0x45, 0x00,
    0x00, 0x79, 0x12, 0x34, 0x40, 0x00, 0x40, 0x06, 0xd0, 0x1f, 0xac, 0x14, 0x00, 0x01, 0xac, 0x14,
    0x00, 0x02, 0xc3, 0x50, 0x1d, 0x2f, 0x00, 0x51, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x50, 0x18,
    0xfa, 0xf0, 0x24, 0x5a, 0x00, 0x00, 0x00, 0x0c, 0x22, 0x00, 0x05, 0xb4, 0x10, 0x64, 0x00, 0x00,
    0x00, 0x00, 0x00, 0xab, 0xcd, 0xef, 0x00, 0x00, 0x52, 0x54, 0x00, 0xcc, 0xdd, 0x02, 0x52, 0x54,
    0x00, 0xcc, 0xdd, 0x01, 0x08, 0x00, 0x45, 0x00, 0x00, 0x31, 0x12, 0x34, 0x40, 0x00, 0x40, 0x06,
    0x10, 0xe6, 0x0a, 0xc8, 0x01, 0x0a, 0x0a, 0xc8, 0x01, 0x14, 0xb2, 0x6e, 0x01, 0xbb, 0x00, 0x00,
    0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x50, 0x18, 0xfa, 0xf0, 0xbd, 0x85, 0x00, 0x00, 0x68, 0x65,
    0x6c, 0x6c, 0x6f, 0x2d, 0x73, 0x74, 0x74,
];

#[test]
fn test_l2tpv2_and_l2tpv3_detunneling() {
    // L2TPv2 + PPP + IPv6 + ICMPv6
    let pkt2 =
        Packet::from_bytes(&L2TPV2_PPP_IPV6_PKT, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    assert_eq!(pkt2.tunnels().len(), 2);
    match pkt2.tunnels()[0].tunnel() {
        TunnelLayer::L2tpv2(l2tp) => {
            assert_eq!(l2tp.tunnel_id(), 0xf41f);
            assert_eq!(l2tp.session_id(), 0x265e);
        }
        other => panic!("Expected L2TPv2, got {:?}", other),
    }
    assert!(matches!(pkt2.tunnels()[1].tunnel(), TunnelLayer::Ppp(_)));
    assert!(matches!(pkt2.network(), Some(NetworkLayer::Ipv6(_))));
    assert!(matches!(pkt2.transport(), Some(TransportLayer::Icmp6(_))));

    // L2TPv3 over IP + Ethernet + IPv4 + TCP
    let pkt3 = Packet::from_bytes(&L2TPV3_PKT, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    assert_eq!(pkt3.tunnels().len(), 1);
    match pkt3.tunnels()[0].tunnel() {
        TunnelLayer::L2tpv3(l2tp) => assert_eq!(l2tp.session_id(), 0x1234),
        other => panic!("Expected L2TPv3, got {:?}", other),
    }
    match pkt3.network() {
        Some(NetworkLayer::Ipv4(ip)) => {
            assert_eq!(ip.src_ip(), Ipv4Addr::new(172, 16, 1, 10));
            assert_eq!(ip.dst_ip(), Ipv4Addr::new(172, 16, 1, 20));
        }
        other => panic!("Expected inner IPv4, got {:?}", other),
    }
    match pkt3.transport() {
        Some(TransportLayer::Tcp(tcp)) => {
            assert_eq!(tcp.src_port(), 54321);
            assert_eq!(tcp.dst_port(), 80);
        }
        other => panic!("Expected inner TCP, got {:?}", other),
    }
}

#[test]
fn test_pppoe_teredo_and_stt_detunneling() {
    // PPPoE + PPP + IPv4 + TCP + HTTP
    let pppoe =
        Packet::from_bytes(&PPPOE_HTTP_PKT, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    assert_eq!(pppoe.tunnels().len(), 2);
    match pppoe.tunnels()[0].tunnel() {
        TunnelLayer::Pppoe(hdr) => assert_eq!(hdr.session_id(), 0x002d),
        other => panic!("Expected PPPoE, got {:?}", other),
    }
    assert!(pppoe.data().starts_with(b"GET / HTTP/1.1\r\n"));

    // Teredo + IPv6 + ICMPv6
    let teredo = Packet::from_bytes(&TEREDO_PKT, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    assert_eq!(teredo.tunnels().len(), 1);
    match teredo.network() {
        Some(NetworkLayer::Ipv6(ip6)) => {
            assert_eq!(
                ip6.src_ip(),
                "2001:0:53aa:64c:204e:323d:a3cd:9bcf"
                    .parse::<Ipv6Addr>()
                    .unwrap()
            );
            assert_eq!(
                ip6.dst_ip(),
                "2001:41d0:1:9598::1".parse::<Ipv6Addr>().unwrap()
            );
        }
        other => panic!("Expected inner IPv6, got {:?}", other),
    }
    assert!(matches!(teredo.transport(), Some(TransportLayer::Icmp6(_))));

    // STT + Ethernet + IPv4 + TCP
    let stt = Packet::from_bytes(&STT_PKT, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    assert_eq!(stt.tunnels().len(), 1);
    match stt.tunnels()[0].tunnel() {
        TunnelLayer::Stt(hdr) => {
            assert_eq!(hdr.context_id(), 0xabcdef);
            assert_eq!(hdr.vlan_id(), Some(100));
        }
        other => panic!("Expected STT, got {:?}", other),
    }
    match stt.network() {
        Some(NetworkLayer::Ipv4(ip)) => {
            assert_eq!(ip.src_ip(), Ipv4Addr::new(10, 200, 1, 10));
            assert_eq!(ip.dst_ip(), Ipv4Addr::new(10, 200, 1, 20));
        }
        other => panic!("Expected inner IPv4, got {:?}", other),
    }
    match stt.transport() {
        Some(TransportLayer::Tcp(tcp)) => {
            assert_eq!(tcp.src_port(), 45678);
            assert_eq!(tcp.dst_port(), 443);
        }
        other => panic!("Expected inner TCP, got {:?}", other),
    }
    assert_eq!(stt.data(), b"hello-stt");

    let vni = SmallVec::<[VniLayer; 4]>::try_from(&stt).unwrap();
    assert!(matches!(
        vni.as_slice(),
        [VniLayer::Stt {
            context_id: 0xabcdef,
            ..
        }]
    ));

    let names: Vec<&str> = PacketIter::new(&STT_PKT, LinkType::Ethernet)
        .map(|h| h.unwrap().name())
        .collect();
    assert_eq!(
        names,
        ["Ethernet", "IPv4", "TCP", "STT", "Ethernet", "IPv4", "TCP"]
    );
}

#[test]
fn test_l2tp_pppoe_teredo_stt_pcaps() {
    // L2TPv2: 33 frames -> 11 L2TPv2 control (T=1, 1 tunnel layer, no inner L3)
    //                    + 22 L2TPv2 data + PPP (2 tunnel layers: 4 inner IPv6 ICMPv6 + 18 PPP LCP/PAP/IPCP/IPv6CP)
    if let Some((dlt, pkts)) = common::read_pcap_packets("l2tpv2.pcap") {
        assert_eq!(pkts.len(), 33);
        let mut ctrl = 0usize;
        let mut ppp_ctrl = 0usize;
        let mut inner_v6 = 0usize;
        for raw in &pkts {
            let lt = LinkType::from_dlt_or_guess(Some(dlt), raw);
            common::assert_iter_ok(raw, lt);
            let pkt = Packet::from_bytes(raw, lt, ParseMode::Innermost).unwrap();
            match pkt.tunnels().len() {
                1 => {
                    assert!(matches!(pkt.tunnels()[0].tunnel(), TunnelLayer::L2tpv2(_)));
                    assert!(pkt.network().is_none());
                    ctrl += 1;
                }
                2 => {
                    assert!(matches!(pkt.tunnels()[0].tunnel(), TunnelLayer::L2tpv2(_)));
                    assert!(matches!(pkt.tunnels()[1].tunnel(), TunnelLayer::Ppp(_)));
                    if matches!(pkt.network(), Some(NetworkLayer::Ipv6(_))) {
                        inner_v6 += 1;
                    } else {
                        assert!(pkt.network().is_none());
                        ppp_ctrl += 1;
                    }
                }
                n => panic!("Unexpected tunnel depth {n} in l2tpv2.pcap"),
            }
        }
        assert_eq!((ctrl, ppp_ctrl, inner_v6), (11, 18, 4));
    }

    if let Some((dlt, pkts)) = common::read_pcap_packets("l2tpv3.pcap") {
        assert_eq!(pkts.len(), 2);
        for raw in &pkts {
            let lt = LinkType::from_dlt_or_guess(Some(dlt), raw);
            common::assert_iter_ok(raw, lt);
            let pkt = Packet::from_bytes(raw, lt, ParseMode::Innermost).unwrap();
            assert_eq!(pkt.tunnels().len(), 1);
            assert!(matches!(pkt.tunnels()[0].tunnel(), TunnelLayer::L2tpv3(_)));
            assert!(matches!(pkt.network(), Some(NetworkLayer::Ipv4(_))));
        }
    }

    if let Some((dlt, pkts)) = common::read_pcap_packets("pppoe-http.pcap") {
        assert_eq!(pkts.len(), 30);
        for raw in &pkts {
            let lt = LinkType::from_dlt_or_guess(Some(dlt), raw);
            common::assert_iter_ok(raw, lt);
            let pkt = Packet::from_bytes(raw, lt, ParseMode::Innermost).unwrap();
            assert_eq!(pkt.tunnels().len(), 2);
            assert!(matches!(pkt.network(), Some(NetworkLayer::Ipv4(_))));
            assert!(matches!(pkt.transport(), Some(TransportLayer::Tcp(_))));
        }
    }

    // PPPoE discovery + PPP negotiation capture: 12 PPPoE Discovery (0x8863) + 55 PPPoE Session + PPP control
    if let Some((dlt, pkts)) = common::read_pcap_packets("pppoe.pcap") {
        assert_eq!(pkts.len(), 67);
        let mut discovery = 0usize;
        let mut session_ppp = 0usize;
        for raw in &pkts {
            let lt = LinkType::from_dlt_or_guess(Some(dlt), raw);
            common::assert_iter_ok(raw, lt);
            let pkt = Packet::from_bytes(raw, lt, ParseMode::Innermost).unwrap();
            match pkt.tunnels().len() {
                1 => {
                    assert!(matches!(pkt.tunnels()[0].tunnel(), TunnelLayer::Pppoe(_)));
                    discovery += 1;
                }
                2 => {
                    assert!(matches!(pkt.tunnels()[0].tunnel(), TunnelLayer::Pppoe(_)));
                    assert!(matches!(pkt.tunnels()[1].tunnel(), TunnelLayer::Ppp(_)));
                    session_ppp += 1;
                }
                n => panic!("Unexpected tunnel depth {n} in pppoe.pcap"),
            }
        }
        assert_eq!((discovery, session_ppp), (12, 55));
    }

    // Mixed Teredo + normal STUN/UDP NAT-traversal captures
    for (file, expected_total, expected_teredo, expected_normal_udp) in [
        ("teredo.pcap", 41usize, 4usize, 37usize),
        ("teredo-bubble.pcap", 29, 4, 25),
    ] {
        if let Some((dlt, pkts)) = common::read_pcap_packets(file) {
            assert_eq!(pkts.len(), expected_total);
            let mut teredo_count = 0usize;
            let mut normal_udp_count = 0usize;
            for raw in &pkts {
                let lt = LinkType::from_dlt_or_guess(Some(dlt), raw);
                common::assert_iter_ok(raw, lt);
                let pkt = Packet::from_bytes(raw, lt, ParseMode::Innermost).unwrap();
                if pkt.tunnels().is_empty() {
                    // Normal non-tunnel UDP packet: outer IPv4 + UDP must remain intact
                    assert!(matches!(pkt.network(), Some(NetworkLayer::Ipv4(_))));
                    assert!(matches!(pkt.transport(), Some(TransportLayer::Udp(_))));
                    normal_udp_count += 1;
                } else {
                    assert_eq!(pkt.tunnels().len(), 1);
                    assert!(matches!(pkt.tunnels()[0].tunnel(), TunnelLayer::Teredo(_)));
                    assert!(matches!(pkt.network(), Some(NetworkLayer::Ipv6(_))));
                    teredo_count += 1;
                }
            }
            assert_eq!(
                (teredo_count, normal_udp_count),
                (expected_teredo, expected_normal_udp),
                "mixed traffic mismatch in {file}"
            );
        }
    }

    if let Some((dlt, pkts)) = common::read_pcap_packets("stt.pcap") {
        assert_eq!(pkts.len(), 1);
        let lt = LinkType::from_dlt_or_guess(Some(dlt), &pkts[0]);
        common::assert_iter_ok(&pkts[0], lt);
        let pkt = Packet::from_bytes(&pkts[0], lt, ParseMode::Innermost).unwrap();
        assert_eq!(pkt.tunnels().len(), 1);
        assert!(matches!(pkt.tunnels()[0].tunnel(), TunnelLayer::Stt(_)));
        assert!(matches!(pkt.network(), Some(NetworkLayer::Ipv4(_))));
    }
}
