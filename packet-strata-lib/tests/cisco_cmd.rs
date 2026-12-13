mod common;

use std::net::Ipv4Addr;

use packet_strata::packet::header::{NetworkLayer, TransportLayer, TunnelLayer};
use packet_strata::packet::iter::{LinkType, PacketIter};
use packet_strata::packet::{Packet, ParseMode};
use packet_strata::tracker::vni::VniLayer;
use smallvec::SmallVec;

/// Frame 1 (62 bytes) of `pcaps/cisco-cmd-sgt.pcap`:
/// Ethernet (0x8909) -> Cisco-CMD (v1, len=1, SGT=100, proto=0x0800) -> IPv4 (10.100.1.10 -> 10.100.2.20) -> TCP (50123 -> 443)
#[rustfmt::skip]
const CISCO_CMD_PKT1: [u8; 62] = [
    0x00, 0x25, 0xb4, 0x11, 0x22, 0x02, 0x00, 0x25, 0xb4, 0x11, 0x22, 0x01, 0x89, 0x09, 0x01, 0x01,
    0x00, 0x01, 0x00, 0x64, 0x08, 0x00, 0x45, 0x00, 0x00, 0x28, 0x12, 0x34, 0x40, 0x00, 0x40, 0x06,
    0x10, 0xb7, 0x0a, 0x64, 0x01, 0x0a, 0x0a, 0x64, 0x02, 0x14, 0xc3, 0xcb, 0x01, 0xbb, 0x00, 0x00,
    0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x50, 0x02, 0xfa, 0xf0, 0xd7, 0x84, 0x00, 0x00,
];

/// Frame 2 (67 bytes) of `pcaps/cisco-cmd-sgt.pcap`:
/// Ethernet -> 802.1Q (vid=50, proto=0x8909) -> Cisco-CMD (SGT=2500, proto=0x0800) -> IPv4 -> ICMP
#[rustfmt::skip]
const CISCO_CMD_VLAN_PKT2: [u8; 67] = [
    0x00, 0x25, 0xb4, 0x11, 0x22, 0x01, 0x00, 0x25, 0xb4, 0x11, 0x22, 0x02, 0x81, 0x00, 0x00, 0x32,
    0x89, 0x09, 0x01, 0x01, 0x00, 0x01, 0x09, 0xc4, 0x08, 0x00, 0x45, 0x00, 0x00, 0x29, 0x12, 0x34,
    0x40, 0x00, 0x40, 0x01, 0x10, 0xbb, 0x0a, 0x64, 0x02, 0x14, 0x0a, 0x64, 0x01, 0x0a, 0x08, 0x00,
    0x27, 0x30, 0x33, 0x33, 0x00, 0x01, 0x70, 0x61, 0x63, 0x6b, 0x65, 0x74, 0x2d, 0x73, 0x74, 0x72,
    0x61, 0x74, 0x61,
];

#[test]
fn test_cisco_cmd_sgt_detunneling() {
    let pkt1 =
        Packet::from_bytes(&CISCO_CMD_PKT1, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    assert_eq!(pkt1.tunnels().len(), 1);
    match pkt1.tunnels()[0].tunnel() {
        TunnelLayer::CiscoCmd(cmd) => {
            assert_eq!(cmd.version(), 1);
            assert_eq!(cmd.sgt(), Some(100));
        }
        other => panic!("Expected Cisco-CMD, got {:?}", other),
    }
    match pkt1.network() {
        Some(NetworkLayer::Ipv4(ip)) => {
            assert_eq!(ip.src_ip(), Ipv4Addr::new(10, 100, 1, 10));
            assert_eq!(ip.dst_ip(), Ipv4Addr::new(10, 100, 2, 20));
        }
        other => panic!("Expected inner IPv4, got {:?}", other),
    }
    assert!(matches!(pkt1.transport(), Some(TransportLayer::Tcp(_))));

    let names: Vec<&str> = PacketIter::new(&CISCO_CMD_PKT1, LinkType::Ethernet)
        .map(|h| h.unwrap().name())
        .collect();
    assert_eq!(names, ["Ethernet", "Cisco-CMD", "IPv4", "TCP"]);

    // VLAN 50 + Cisco CMD SGT 2500
    let pkt2 = Packet::from_bytes(
        &CISCO_CMD_VLAN_PKT2,
        LinkType::Ethernet,
        ParseMode::Innermost,
    )
    .unwrap();
    let vni = SmallVec::<[VniLayer; 4]>::try_from(&pkt2).unwrap();
    assert_eq!(
        vni.as_slice(),
        &[
            VniLayer::Vlan { vid: 50 },
            VniLayer::CiscoCmd { sgt: 2500 }
        ]
    );
}

#[test]
fn test_cisco_cmd_pcap() {
    if let Some((dlt, pkts)) = common::read_pcap_packets("cisco-cmd-sgt.pcap") {
        assert_eq!(pkts.len(), 2);
        for raw in &pkts {
            let lt = LinkType::from_dlt_or_guess(Some(dlt), raw);
            let pkt = Packet::from_bytes(raw, lt, ParseMode::Innermost).unwrap();
            assert!(
                pkt.tunnels()
                    .iter()
                    .any(|t| matches!(t.tunnel(), TunnelLayer::CiscoCmd(_)))
            );
            assert!(matches!(pkt.network(), Some(NetworkLayer::Ipv4(_))));
        }
    }
}
