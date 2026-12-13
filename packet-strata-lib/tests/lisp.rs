mod common;

use std::net::{Ipv4Addr, Ipv6Addr};

use packet_strata::packet::header::{NetworkLayer, TransportLayer, TunnelLayer};
use packet_strata::packet::iter::{LinkType, PacketIter};
use packet_strata::packet::{Packet, ParseMode};
use packet_strata::tracker::vni::VniLayer;
use smallvec::SmallVec;

/// Frame 1 (90 bytes) of `pcaps/lisp-data.pcap`:
/// Ethernet -> IPv4 (198.18.0.1 -> 198.18.0.2) -> UDP (51111 -> 4341) -> LISP (N=1, L=1, I=1, Nonce=0x123456, InstanceID=4099, LSB=3) -> IPv4 (10.43.41.1 -> 10.43.41.2) -> TCP (54341 -> 443)
#[rustfmt::skip]
const LISP_IPV4_PKT: [u8; 90] = [
    0x00, 0x25, 0xb4, 0x43, 0x41, 0x02, 0x00, 0x25, 0xb4, 0x43, 0x41, 0x01, 0x08, 0x00, 0x45, 0x00,
    0x00, 0x4c, 0x12, 0x34, 0x40, 0x00, 0x40, 0x11, 0x9c, 0x45, 0xc6, 0x12, 0x00, 0x01, 0xc6, 0x12,
    0x00, 0x02, 0xc7, 0xa7, 0x10, 0xf5, 0x00, 0x38, 0x01, 0xb1, 0xc8, 0x12, 0x34, 0x56, 0x00, 0x10,
    0x03, 0x03, 0x45, 0x00, 0x00, 0x28, 0x12, 0x34, 0x40, 0x00, 0x40, 0x06, 0xc2, 0x43, 0x0a, 0x2b,
    0x29, 0x01, 0x0a, 0x2b, 0x29, 0x02, 0xd4, 0x45, 0x01, 0xbb, 0x00, 00, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x00, 0x50, 0x02, 0xfa, 0xf0, 0x78, 0x97, 0x00, 0x00,
];

/// Frame 2 (102 bytes) of `pcaps/lisp-data.pcap`:
/// Ethernet -> IPv4 -> UDP (51112 -> 4341) -> LISP (L=1, I=0, LSB=0x0f) -> IPv6 (2001:db8:4341::1 -> 2001:db8:4341::2) -> ICMPv6
#[rustfmt::skip]
const LISP_IPV6_PKT: [u8; 102] = [
    0x00, 0x25, 0xb4, 0x43, 0x41, 0x02, 0x00, 0x25, 0xb4, 0x43, 0x41, 0x01, 0x08, 0x00, 0x45, 0x00,
    0x00, 0x58, 0x12, 0x34, 0x40, 0x00, 0x40, 0x11, 0x9c, 0x39, 0xc6, 0x12, 0x00, 0x01, 0xc6, 0x12,
    0x00, 0x02, 0xc7, 0xa8, 0x10, 0xf5, 0x00, 0x44, 0xc0, 0x8a, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x0f, 0x60, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x3a, 0x40, 0x20, 0x01, 0x0d, 0xb8, 0x43, 0x41,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x20, 0x01, 0x0d, 0xb8, 0x43, 0x41,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x80, 0x00, 0xbd, 0xe5, 0x00, 0x01,
    0x00, 0x01, 0x6c, 0x69, 0x73, 0x70,
];

#[test]
fn test_lisp_ipv4_and_ipv6_detunneling() {
    let p1 = Packet::from_bytes(&LISP_IPV4_PKT, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    assert_eq!(p1.tunnels().len(), 1);
    match p1.tunnels()[0].tunnel() {
        TunnelLayer::Lisp(lisp) => {
            assert_eq!(lisp.nonce(), Some(0x123456));
            assert_eq!(lisp.instance_id(), Some(4099));
            assert_eq!(lisp.locator_status_bits(), Some(3));
        }
        other => panic!("Expected LISP, got {:?}", other),
    }
    match p1.network() {
        Some(NetworkLayer::Ipv4(ip)) => {
            assert_eq!(ip.src_ip(), Ipv4Addr::new(10, 43, 41, 1));
            assert_eq!(ip.dst_ip(), Ipv4Addr::new(10, 43, 41, 2));
        }
        other => panic!("Expected inner IPv4, got {:?}", other),
    }
    assert!(matches!(p1.transport(), Some(TransportLayer::Tcp(_))));

    let names: Vec<&str> = PacketIter::new(&LISP_IPV4_PKT, LinkType::Ethernet)
        .map(|h| h.unwrap().name())
        .collect();
    assert_eq!(names, ["Ethernet", "IPv4", "UDP", "LISP", "IPv4", "TCP"]);

    let vni1 = SmallVec::<[VniLayer; 4]>::try_from(&p1).unwrap();
    assert!(matches!(
        vni1.as_slice(),
        [VniLayer::Lisp {
            instance_id: Some(4099),
            ..
        }]
    ));

    // Inner IPv6 without Instance ID
    let p2 = Packet::from_bytes(&LISP_IPV6_PKT, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    match p2.network() {
        Some(NetworkLayer::Ipv6(ip)) => {
            assert_eq!(
                ip.src_ip(),
                "2001:db8:4341::1".parse::<Ipv6Addr>().unwrap()
            );
            assert_eq!(
                ip.dst_ip(),
                "2001:db8:4341::2".parse::<Ipv6Addr>().unwrap()
            );
        }
        other => panic!("Expected inner IPv6, got {:?}", other),
    }
    assert!(matches!(p2.transport(), Some(TransportLayer::Icmp6(_))));
}

#[test]
fn test_lisp_pcaps() {
    if let Some((dlt, pkts)) = common::read_pcap_packets("lisp-data.pcap") {
        assert_eq!(pkts.len(), 2);
        for raw in &pkts {
            let lt = LinkType::from_dlt_or_guess(Some(dlt), raw);
            common::assert_iter_ok(raw, lt);
            let pkt = Packet::from_bytes(raw, lt, ParseMode::Innermost).unwrap();
            assert_eq!(pkt.tunnels().len(), 1);
            assert!(matches!(pkt.tunnels()[0].tunnel(), TunnelLayer::Lisp(_)));
            assert!(pkt.network().is_some());
        }
    }
    // Control-plane capture (19 VLAN-tagged UDP 4342 packets) must NOT be falsely detunneled
    // and must retain outer VLAN + IPv4 + UDP headers intact.
    if let Some((dlt, pkts)) = common::read_pcap_packets("lisp.pcap") {
        assert_eq!(pkts.len(), 19);
        for raw in &pkts {
            let lt = LinkType::from_dlt_or_guess(Some(dlt), raw);
            common::assert_iter_ok(raw, lt);
            let pkt = Packet::from_bytes(raw, lt, ParseMode::Innermost).unwrap();
            assert!(pkt.tunnels().is_empty());
            assert!(matches!(pkt.network(), Some(NetworkLayer::Ipv4(_))));
            assert!(matches!(pkt.transport(), Some(TransportLayer::Udp(_))));
        }
    }
}
