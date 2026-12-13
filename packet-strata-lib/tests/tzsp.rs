mod common;

use std::net::Ipv4Addr;

use packet_strata::packet::header::{NetworkLayer, TransportLayer, TunnelLayer};
use packet_strata::packet::iter::{LinkType, PacketIter};
use packet_strata::packet::tunnel::tzsp::{tzsp_encap, tzsp_tag};
use packet_strata::packet::{Packet, ParseMode};
use packet_strata::tracker::vni::VniLayer;
use smallvec::SmallVec;

/// Frame 1 (108 bytes) of `pcaps/tzsp.pcap`:
/// Ethernet -> IPv4 (10.88.0.1 -> 10.88.0.2) -> UDP (49888 -> 37008) -> TZSP (v1, type=0, encap=1 Ethernet, RSSI=-55, Channel=6, PAD, END) -> Ethernet -> IPv4 (192.168.88.10 -> 192.168.88.1) -> TCP (54321 -> 8291)
#[rustfmt::skip]
const TZSP_PKT: [u8; 108] = [
    0x52, 0x54, 0x00, 0x88, 0x00, 0x02, 0x52, 0x54, 0x00, 0x88, 0x00, 0x01, 0x08, 0x00, 0x45, 0x00,
    0x00, 0x5e, 0x12, 0x34, 0x40, 0x00, 0x40, 0x11, 0x13, 0xa9, 0x0a, 0x58, 0x00, 0x01, 0x0a, 0x58,
    0x00, 0x02, 0xc2, 0xe0, 0x90, 0x90, 0x00, 0x4a, 0xf0, 0x20, 0x01, 0x00, 0x00, 0x01, 0x0a, 0x01,
    0xc9, 0x12, 0x01, 0x06, 0x00, 0x01, 0x00, 0x0c, 0x42, 0xaa, 0xbb, 0x02, 0x00, 0x0c, 0x42, 0xaa,
    0xbb, 0x01, 0x08, 0x00, 0x45, 0x00, 0x00, 0x28, 0x12, 0x34, 0x40, 0x00, 0x40, 0x06, 0xf7, 0x3f,
    0xc0, 0xa8, 0x58, 0x0a, 0xc0, 0xa8, 0x58, 0x01, 0xd4, 0x31, 0x20, 0x63, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x50, 0x02, 0xfa, 0xf0, 0x8e, 0xff, 0x00, 0x00,
];

#[test]
fn test_tzsp_detunneling() {
    let pkt = Packet::from_bytes(&TZSP_PKT, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    assert_eq!(pkt.tunnels().len(), 1);
    match pkt.tunnels()[0].tunnel() {
        TunnelLayer::Tzsp(tzsp) => {
            assert_eq!(tzsp.version(), 1);
            assert_eq!(tzsp.packet_type(), 0);
            assert_eq!(tzsp.encap_protocol(), tzsp_encap::ETHERNET);
            let tags: Vec<_> = tzsp.tags().collect();
            assert_eq!(tags.len(), 2);
            assert_eq!(tags[0].tag, tzsp_tag::RAW_RSSI);
            assert_eq!(tags[1].tag, tzsp_tag::RX_CHANNEL);
        }
        other => panic!("Expected TZSP, got {:?}", other),
    }

    match pkt.network() {
        Some(NetworkLayer::Ipv4(ip)) => {
            assert_eq!(ip.src_ip(), Ipv4Addr::new(192, 168, 88, 10));
            assert_eq!(ip.dst_ip(), Ipv4Addr::new(192, 168, 88, 1));
        }
        other => panic!("Expected inner IPv4, got {:?}", other),
    }
    match pkt.transport() {
        Some(TransportLayer::Tcp(tcp)) => {
            assert_eq!(tcp.src_port(), 54321);
            assert_eq!(tcp.dst_port(), 8291);
        }
        other => panic!("Expected inner TCP, got {:?}", other),
    }

    let names: Vec<&str> = PacketIter::new(&TZSP_PKT, LinkType::Ethernet)
        .map(|h| h.unwrap().name())
        .collect();
    assert_eq!(
        names,
        ["Ethernet", "IPv4", "UDP", "TZSP", "Ethernet", "IPv4", "TCP"]
    );

    let vni = SmallVec::<[VniLayer; 4]>::try_from(&pkt).unwrap();
    assert!(matches!(
        vni.as_slice(),
        [VniLayer::Tzsp {
            encap_protocol: 1,
            ..
        }]
    ));
}

#[test]
fn test_tzsp_pcap() {
    if let Some((dlt, pkts)) = common::read_pcap_packets("tzsp.pcap") {
        assert_eq!(pkts.len(), 2);
        for raw in &pkts {
            let lt = LinkType::from_dlt_or_guess(Some(dlt), raw);
            let pkt = Packet::from_bytes(raw, lt, ParseMode::Innermost).unwrap();
            assert_eq!(pkt.tunnels().len(), 1);
            assert!(matches!(pkt.tunnels()[0].tunnel(), TunnelLayer::Tzsp(_)));
            assert!(matches!(pkt.network(), Some(NetworkLayer::Ipv4(_))));
        }
    }
}
