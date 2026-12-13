mod common;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use packet_strata::packet::header::{LinkLayer, NetworkLayer, TransportLayer, TunnelLayer};
use packet_strata::packet::iter::{Header, LinkType, PacketIter};
use packet_strata::packet::protocol::EtherProto;
use packet_strata::packet::{Packet, ParseMode};
use packet_strata::tracker::vni::VniLayer;
use smallvec::SmallVec;

// Both frames come from the captures attached to Wireshark issue 8211
// (https://gitlab.com/wireshark/wireshark/-/issues/8211).

/// Frame 1 (134 bytes) of `etherip-20120115.pcap` (Wireshark issue 8211): Ethernet -> IPv4 (10.1.1.1 -> 10.1.1.1, proto 97) -> EtherIP `0x3000` -> Ethernet -> IPv4 -> ICMP echo request
#[rustfmt::skip]
const ETHERIP_RFC_PKT: [u8; 134] = [
    0x2c, 0x27, 0xd7, 0x14, 0xf1, 0x07, 0xb4, 0x99, 0xba, 0xba, 0x7e, 0x44, 0x08, 0x00, 0x45, 0x03,
    0x00, 0x78, 0x90, 0x9c, 0x00, 0x00, 0x17, 0x61, 0xfc, 0x82, 0x0a, 0x01, 0x01, 0x01, 0x0a, 0x01,
    0x01, 0x01, 0x30, 0x00, 0x52, 0x54, 0x00, 0x02, 0x54, 0x02, 0x00, 0x0e, 0x0c, 0x4c, 0xf4, 0xc4,
    0x08, 0x00, 0x45, 0x00, 0x00, 0x54, 0x00, 0x00, 0x40, 0x00, 0x40, 0x01, 0x2c, 0x7a, 0xac, 0x11,
    0xdb, 0x05, 0xac, 0x11, 0xdb, 0x06, 0x08, 0x00, 0xee, 0x43, 0x55, 0xaa, 0x41, 0x2a, 0xa1, 0x0f,
    0xef, 0x50, 0xf6, 0x83, 0x01, 0x00, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11,
    0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21,
    0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31,
    0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
];

/// Frame 7 (106 bytes) of `etherip.pcap` (Wireshark issue 8211): Ethernet -> IPv4 (192.168.133.40 -> 192.168.133.41, proto 97) -> EtherIP `0x0300` (reversed) -> Ethernet -> IPv6 -> ICMPv6 router solicitation
#[rustfmt::skip]
const ETHERIP_REVERSED_PKT: [u8; 106] = [
    0x08, 0x00, 0x27, 0xf0, 0x1f, 0x51, 0x08, 0x00, 0x27, 0xbf, 0x94, 0xa1, 0x08, 0x00, 0x45, 0x00,
    0x00, 0x5c, 0xc4, 0xec, 0x00, 0x00, 0x40, 0x61, 0x29, 0xb2, 0xc0, 0xa8, 0x85, 0x28, 0xc0, 0xa8,
    0x85, 0x29, 0x03, 0x00, 0x33, 0x33, 0x00, 0x00, 0x00, 0x02, 0x08, 0x00, 0x27, 0x5e, 0xb7, 0x63,
    0x86, 0xdd, 0x60, 0x00, 0x00, 0x00, 0x00, 0x10, 0x3a, 0xff, 0xfe, 0x80, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0xe8, 0x49, 0x3a, 0x32, 0xb7, 0xa5, 0xdb, 0x62, 0xff, 0x02, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x85, 0x00, 0xdf, 0xe7, 0x00, 0x00,
    0x00, 0x00, 0x01, 0x01, 0x08, 0x00, 0x27, 0x5e, 0xb7, 0x63,
];

fn inner_eth_source(packet: &Packet<'_>) -> [u8; 6] {
    match packet.link() {
        LinkLayer::Ethernet(eth) => eth.source().octets(),
        other => panic!("Expected inner Ethernet link layer, got {:?}", other),
    }
}

#[test]
fn test_etherip_rfc_innermost() {
    let packet = Packet::from_bytes(&ETHERIP_RFC_PKT, LinkType::Ethernet, ParseMode::Innermost)
        .expect("Failed to parse EtherIP packet");

    assert_eq!(packet.tunnels().len(), 1);
    let tunnel = &packet.tunnels()[0];
    match tunnel.outer() {
        Some(NetworkLayer::Ipv4(ipv4)) => {
            assert_eq!(ipv4.src_ip(), Ipv4Addr::new(10, 1, 1, 1));
            assert_eq!(ipv4.dst_ip(), Ipv4Addr::new(10, 1, 1, 1));
        }
        other => panic!("Expected outer IPv4, got {:?}", other),
    }
    match tunnel.tunnel() {
        TunnelLayer::EtherIp(etherip) => {
            assert_eq!(etherip.version(), 3);
            assert_eq!(etherip.reserved(), 0);
            assert!(!etherip.is_reversed());
        }
        other => panic!("Expected EtherIP tunnel, got {:?}", other),
    }

    // Inner Ethernet frame, sent by 00:0e:0c:4c:f4:c4
    assert_eq!(
        inner_eth_source(&packet),
        [0x00, 0x0e, 0x0c, 0x4c, 0xf4, 0xc4]
    );

    match packet.network() {
        Some(NetworkLayer::Ipv4(ipv4)) => {
            assert_eq!(ipv4.src_ip(), Ipv4Addr::new(172, 17, 219, 5));
            assert_eq!(ipv4.dst_ip(), Ipv4Addr::new(172, 17, 219, 6));
        }
        other => panic!("Expected inner IPv4, got {:?}", other),
    }
    assert!(matches!(packet.transport(), Some(TransportLayer::Icmp(_))));
}

#[test]
fn test_etherip_reversed_innermost() {
    let packet = Packet::from_bytes(
        &ETHERIP_REVERSED_PKT,
        LinkType::Ethernet,
        ParseMode::Innermost,
    )
    .expect("Failed to parse reversed EtherIP packet");

    assert_eq!(packet.tunnels().len(), 1);
    match packet.tunnels()[0].tunnel() {
        TunnelLayer::EtherIp(etherip) => {
            assert_eq!(etherip.version(), 3);
            assert_eq!(etherip.reserved(), 0);
            assert!(etherip.is_reversed());
        }
        other => panic!("Expected EtherIP tunnel, got {:?}", other),
    }

    assert_eq!(
        inner_eth_source(&packet),
        [0x08, 0x00, 0x27, 0x5e, 0xb7, 0x63]
    );
    match packet.network() {
        Some(NetworkLayer::Ipv6(ipv6)) => {
            assert_eq!(
                ipv6.src_ip(),
                "fe80::e849:3a32:b7a5:db62".parse::<Ipv6Addr>().unwrap()
            );
            assert_eq!(ipv6.dst_ip(), "ff02::2".parse::<Ipv6Addr>().unwrap());
        }
        other => panic!("Expected inner IPv6, got {:?}", other),
    }
    assert!(matches!(packet.transport(), Some(TransportLayer::Icmp6(_))));
}

#[test]
fn test_etherip_outermost_stops_at_outer_ip() {
    let packet = Packet::from_bytes(&ETHERIP_RFC_PKT, LinkType::Ethernet, ParseMode::Outermost)
        .expect("Failed to parse EtherIP packet");

    assert!(packet.tunnels().is_empty());
    match packet.network() {
        Some(NetworkLayer::Ipv4(ipv4)) => assert_eq!(ipv4.src_ip(), Ipv4Addr::new(10, 1, 1, 1)),
        other => panic!("Expected outer IPv4, got {:?}", other),
    }
    assert!(packet.transport().is_none());
    // Outer IPv4 total length 120 - 20 bytes of header
    assert_eq!(packet.data().len(), 100);
    assert_eq!(packet.data().first_chunk::<2>(), Some(&[0x30, 0x00]));
}

#[test]
fn test_etherip_iteration() {
    let mut iter = PacketIter::new(&ETHERIP_RFC_PKT, LinkType::Ethernet);
    let names: Vec<&str> = iter
        .by_ref()
        .map(|h| h.expect("header must parse").name())
        .collect();
    assert_eq!(
        names,
        ["Ethernet", "IPv4", "EtherIP", "Ethernet", "IPv4", "ICMP"]
    );

    let mut iter = PacketIter::new(&ETHERIP_REVERSED_PKT, LinkType::Ethernet);
    let header = iter.nth(2).unwrap().unwrap();
    assert!(header.is_tunnel());
    match header {
        Header::EtherIp(etherip) => assert!(etherip.is_reversed()),
        other => panic!("Expected EtherIP header, got {:?}", other),
    }
}

#[test]
fn test_etherip_unknown_header_stays_on_outer_ip() {
    let mut pkt = ETHERIP_RFC_PKT;
    // Version 4 is not EtherIP: the payload must not be decoded as an Ethernet frame
    pkt[34] = 0x40;

    let packet = Packet::from_bytes(&pkt, LinkType::Ethernet, ParseMode::Innermost)
        .expect("An unknown header must not fail the packet");
    assert!(packet.tunnels().is_empty());
    match packet.network() {
        Some(NetworkLayer::Ipv4(ipv4)) => assert_eq!(ipv4.src_ip(), Ipv4Addr::new(10, 1, 1, 1)),
        other => panic!("Expected outer IPv4, got {:?}", other),
    }
    assert!(packet.transport().is_none());
    assert_eq!(packet.data().first(), Some(&0x40));

    let last = PacketIter::new(&pkt, LinkType::Ethernet)
        .last()
        .unwrap()
        .unwrap();
    assert!(last.is_unknown());
}

#[test]
fn test_etherip_header_only_payload() {
    // Outer IPv4 carrying just the 2-byte EtherIP header and no frame
    let mut pkt = ETHERIP_RFC_PKT[..36].to_vec();
    pkt[16..18].copy_from_slice(&22u16.to_be_bytes());
    let packet = Packet::from_bytes(&pkt, LinkType::Ethernet, ParseMode::Innermost)
        .expect("A header without a frame must parse");
    assert_eq!(packet.tunnels().len(), 1);
    assert!(packet.network().is_none());
    assert!(packet.data().is_empty());
}

#[test]
fn test_etherip_vni_layer_is_direction_independent() {
    let mut swapped = ETHERIP_REVERSED_PKT;
    swapped[26..30].copy_from_slice(&ETHERIP_REVERSED_PKT[30..34]);
    swapped[30..34].copy_from_slice(&ETHERIP_REVERSED_PKT[26..30]);
    let forward = Packet::from_bytes(
        &ETHERIP_REVERSED_PKT,
        LinkType::Ethernet,
        ParseMode::Innermost,
    )
    .unwrap();
    let backward = Packet::from_bytes(&swapped, LinkType::Ethernet, ParseMode::Innermost).unwrap();

    let expected = VniLayer::EtherIp {
        endpoints: [
            IpAddr::V4(Ipv4Addr::new(192, 168, 133, 40)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 133, 41)),
        ],
    };
    for packet in [&forward, &backward] {
        let stack = SmallVec::<[VniLayer; 4]>::try_from(packet).unwrap();
        assert_eq!(stack.as_slice(), std::slice::from_ref(&expected));
    }
    assert_eq!(
        expected.to_string(),
        "etherip(192.168.133.40↔192.168.133.41)"
    );
}

#[test]
fn test_etherip_inner_ether_type() {
    let packet =
        Packet::from_bytes(&ETHERIP_RFC_PKT, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    match packet.link() {
        LinkLayer::Ethernet(eth) => assert_eq!(eth.inner_type(), EtherProto::IPV4),
        other => panic!("Expected inner Ethernet link layer, got {:?}", other),
    }
}

#[test]
fn test_etherip_over_ipv6_and_ext_headers() {
    let inner_frame = &ETHERIP_RFC_PKT[36..]; // 98-byte Ethernet + IPv4 + ICMP frame
    let src_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "2001:db8::2".parse().unwrap();

    let build_v6_etherip =
        |src: Ipv6Addr, dst: Ipv6Addr, with_hop_by_hop: bool, etherip_hdr: u16| {
            let mut pkt = Vec::new();
            // Outer Ethernet header (14 bytes)
            pkt.extend_from_slice(&[
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x86, 0xdd,
            ]);
            // Outer IPv6 header (40 bytes)
            let ext_len = if with_hop_by_hop { 8 } else { 0 };
            let payload_len = (ext_len + 2 + inner_frame.len()) as u16;
            let next_hdr = if with_hop_by_hop { 0u8 } else { 97u8 };
            pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
            pkt.extend_from_slice(&payload_len.to_be_bytes());
            pkt.push(next_hdr);
            pkt.push(64);
            pkt.extend_from_slice(&src.octets());
            pkt.extend_from_slice(&dst.octets());
            if with_hop_by_hop {
                // Hop-by-Hop Options (8 bytes) -> Next Header = 97 (EtherIP)
                pkt.extend_from_slice(&[97, 0, 0, 0, 0, 0, 0, 0]);
            }
            pkt.extend_from_slice(&etherip_hdr.to_be_bytes());
            pkt.extend_from_slice(inner_frame);
            pkt
        };

    for (with_ext, hdr, is_rev) in [(false, 0x3000u16, false), (true, 0x0300u16, true)] {
        let raw = build_v6_etherip(src_v6, dst_v6, with_ext, hdr);

        // Innermost parsing
        let packet = Packet::from_bytes(&raw, LinkType::Ethernet, ParseMode::Innermost)
            .expect("Failed to parse IPv6 EtherIP packet");
        assert_eq!(packet.tunnels().len(), 1);
        match packet.tunnels()[0].outer() {
            Some(NetworkLayer::Ipv6(ipv6)) => {
                assert_eq!(ipv6.src_ip(), src_v6);
                assert_eq!(ipv6.dst_ip(), dst_v6);
            }
            other => panic!("Expected outer IPv6, got {:?}", other),
        }
        match packet.tunnels()[0].tunnel() {
            TunnelLayer::EtherIp(etherip) => {
                assert_eq!(etherip.version(), 3);
                assert_eq!(etherip.reserved(), 0);
                assert_eq!(etherip.is_reversed(), is_rev);
            }
            other => panic!("Expected EtherIP tunnel, got {:?}", other),
        }
        match packet.network() {
            Some(NetworkLayer::Ipv4(ipv4)) => {
                assert_eq!(ipv4.src_ip(), Ipv4Addr::new(172, 17, 219, 5));
                assert_eq!(ipv4.dst_ip(), Ipv4Addr::new(172, 17, 219, 6));
            }
            other => panic!("Expected inner IPv4, got {:?}", other),
        }
        assert!(matches!(packet.transport(), Some(TransportLayer::Icmp(_))));

        // Outermost parsing stops at outer IPv6
        let outer_only = Packet::from_bytes(&raw, LinkType::Ethernet, ParseMode::Outermost)
            .expect("Failed to parse outermost IPv6 EtherIP packet");
        assert!(outer_only.tunnels().is_empty());
        assert!(matches!(outer_only.network(), Some(NetworkLayer::Ipv6(_))));
        assert_eq!(outer_only.data().len(), 2 + inner_frame.len());
        assert_eq!(
            outer_only.data().first_chunk::<2>(),
            Some(&hdr.to_be_bytes())
        );

        // PacketIter yields full stack
        let names: Vec<&str> = PacketIter::new(&raw, LinkType::Ethernet)
            .map(|h| h.expect("header must parse").name())
            .collect();
        assert_eq!(
            names,
            ["Ethernet", "IPv6", "EtherIP", "Ethernet", "IPv4", "ICMP"]
        );
    }

    // VNI layer with IPv6 endpoints is direction-independent
    let fwd_raw = build_v6_etherip(src_v6, dst_v6, false, 0x3000);
    let rev_raw = build_v6_etherip(dst_v6, src_v6, true, 0x3000);
    let fwd = Packet::from_bytes(&fwd_raw, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    let rev = Packet::from_bytes(&rev_raw, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    let expected_vni = VniLayer::EtherIp {
        endpoints: [IpAddr::V6(src_v6), IpAddr::V6(dst_v6)],
    };
    for pkt in [&fwd, &rev] {
        let stack = SmallVec::<[VniLayer; 4]>::try_from(pkt).unwrap();
        assert_eq!(stack.as_slice(), std::slice::from_ref(&expected_vni));
    }
}

#[test]
fn test_etherip_pcaps() {
    if let Some((dlt, pkts)) = common::read_pcap_packets("etherip-20120115.pcap") {
        assert_eq!(pkts.len(), 1);
        let lt = LinkType::from_dlt_or_guess(Some(dlt), &pkts[0]);
        common::assert_iter_ok(&pkts[0], lt);
        let pkt = Packet::from_bytes(&pkts[0], lt, ParseMode::Innermost).unwrap();
        assert_eq!(pkt.tunnels().len(), 1);
        assert!(matches!(pkt.tunnels()[0].tunnel(), TunnelLayer::EtherIp(_)));
        assert!(matches!(pkt.network(), Some(NetworkLayer::Ipv4(_))));
        assert!(matches!(pkt.transport(), Some(TransportLayer::Icmp(_))));
    }

    if let Some((dlt, pkts)) = common::read_pcap_packets("etherip.pcap") {
        assert_eq!(pkts.len(), 13);
        let mut inner_v4 = 0usize;
        let mut inner_v6 = 0usize;
        for raw in &pkts {
            let lt = LinkType::from_dlt_or_guess(Some(dlt), raw);
            common::assert_iter_ok(raw, lt);
            let pkt = Packet::from_bytes(raw, lt, ParseMode::Innermost).unwrap();
            assert_eq!(pkt.tunnels().len(), 1);
            assert!(matches!(pkt.tunnels()[0].tunnel(), TunnelLayer::EtherIp(_)));
            match pkt.network() {
                Some(NetworkLayer::Ipv4(_)) => inner_v4 += 1,
                Some(NetworkLayer::Ipv6(_)) => inner_v6 += 1,
                other => panic!("Expected inner IPv4 or IPv6 in etherip.pcap, got {:?}", other),
            }
        }
        assert_eq!((inner_v4, inner_v6), (4, 9));
    }
}
