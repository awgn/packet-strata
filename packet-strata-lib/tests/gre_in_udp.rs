mod common;

use std::net::Ipv4Addr;

use packet_strata::packet::header::{NetworkLayer, TransportLayer, TunnelLayer};
use packet_strata::packet::iter::{LinkType, PacketIter};
use packet_strata::packet::{Packet, ParseMode};
use packet_strata::tracker::vni::VniLayer;
use smallvec::SmallVec;

/// Frame 1 (100 bytes) of `pcaps/gre-in-udp.pcap` (RFC 8086):
/// Ethernet -> IPv4 (192.168.0.107 -> 192.168.5.1) -> UDP (50343 -> 4754) -> GRE (0x0800) -> IPv4 (172.17.0.2 -> 1.1.1.1) -> UDP (51714 -> 53 DNS)
#[rustfmt::skip]
const GRE_IN_UDP_PKT: [u8; 100] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x45, 0x00,
    0x00, 0x56, 0xb2, 0x75, 0x40, 0x00, 0x40, 0x11, 0x01, 0x65, 0xc0, 0xa8, 0x00, 0x6b, 0xc0, 0xa8,
    0x05, 0x01, 0xc4, 0xa7, 0x12, 0x92, 0x00, 0x42, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x45, 0x00,
    0x00, 0x36, 0x47, 0xbe, 0x40, 0x00, 0x40, 0x11, 0x44, 0xe4, 0xac, 0x11, 0x00, 0x02, 0x01, 0x01,
    0x01, 0x01, 0xca, 0x02, 0x00, 0x35, 0x00, 0x22, 0xe1, 0x9f, 0xf9, 0x64, 0x01, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x7a, 0x65, 0x65, 0x6b, 0x03, 0x6f, 0x72, 0x67, 0x00,
    0x00, 0x01, 0x00, 0x01,
];

#[test]
fn test_gre_in_udp_detunneling() {
    let pkt =
        Packet::from_bytes(&GRE_IN_UDP_PKT, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    assert_eq!(pkt.tunnels().len(), 1);
    assert!(matches!(pkt.tunnels()[0].tunnel(), TunnelLayer::Gre(_)));

    match pkt.network() {
        Some(NetworkLayer::Ipv4(ip)) => {
            assert_eq!(ip.src_ip(), Ipv4Addr::new(172, 17, 0, 2));
            assert_eq!(ip.dst_ip(), Ipv4Addr::new(1, 1, 1, 1));
        }
        other => panic!("Expected inner IPv4, got {:?}", other),
    }
    match pkt.transport() {
        Some(TransportLayer::Udp(udp)) => {
            assert_eq!(udp.src_port(), 51714);
            assert_eq!(udp.dst_port(), 53);
        }
        other => panic!("Expected inner UDP, got {:?}", other),
    }

    let names: Vec<&str> = PacketIter::new(&GRE_IN_UDP_PKT, LinkType::Ethernet)
        .map(|h| h.unwrap().name())
        .collect();
    assert_eq!(names, ["Ethernet", "IPv4", "UDP", "GRE", "IPv4", "UDP"]);

    let vni = SmallVec::<[VniLayer; 4]>::try_from(&pkt).unwrap();
    assert!(matches!(
        vni.as_slice(),
        [VniLayer::Gre {
            protocol_type: 0x0800,
            key: None,
            ..
        }]
    ));
}

#[test]
fn test_gre_in_udp_pcap() {
    if let Some((dlt, pkts)) = common::read_pcap_packets("gre-in-udp.pcap") {
        assert!(!pkts.is_empty());
        for raw in &pkts {
            let lt = LinkType::from_dlt_or_guess(Some(dlt), raw);
            let pkt = Packet::from_bytes(raw, lt, ParseMode::Innermost).unwrap();
            assert_eq!(pkt.tunnels().len(), 1);
            assert!(matches!(pkt.tunnels()[0].tunnel(), TunnelLayer::Gre(_)));
            assert!(pkt.network().is_some());
        }
    }
}
