mod common;

use std::net::Ipv4Addr;

use packet_strata::packet::header::{NetworkLayer, TransportLayer, TunnelLayer};
use packet_strata::packet::iter::{LinkType, PacketIter};
use packet_strata::packet::{Packet, ParseMode};
use packet_strata::tracker::vni::VniLayer;
use smallvec::SmallVec;

/// Frame 1 (72 bytes) of `pcaps/nsh-md1.pcap`:
/// Ethernet (0x894F) -> NSH (MD Type 1, len=6, proto=1 IPv4, SPI=1, SI=2, ctx=[1,2,3,4]) -> IPv4 (10.0.0.1 -> 10.0.0.2) -> UDP (52377 -> 52464)
#[rustfmt::skip]
const NSH_MD1_PKT: [u8; 72] = [
    0x52, 0x54, 0x00, 0x00, 0x00, 0x01, 0x52, 0x54, 0x00, 0x00, 0x00, 0x02, 0x89, 0x4f, 0x00, 0x06,
    0x01, 0x01, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00,
    0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x45, 0x00, 0x00, 0x22, 0x28, 0x44, 0x40, 0x00, 0x40, 0x11,
    0xe9, 0x6a, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0xcc, 0x99, 0xcc, 0xf0, 0x00, 0x0e,
    0x00, 0x00, 0x64, 0x61, 0x74, 0x61, 0x0a, 0x0a,
];

/// Frame 1 (56 bytes) of `pcaps/nsh-md2.pcap`:
/// Ethernet (0x894F) -> NSH (MD Type 2, len=2, proto=1 IPv4, SPI=1, SI=2) -> IPv4 (10.0.0.1 -> 10.0.0.2) -> UDP
#[rustfmt::skip]
const NSH_MD2_PKT: [u8; 56] = [
    0x52, 0x54, 0x00, 0x00, 0x00, 0x01, 0x52, 0x54, 0x00, 0x00, 0x00, 0x02, 0x89, 0x4f, 0x00, 0x02,
    0x02, 0x01, 0x00, 0x00, 0x01, 0x02, 0x45, 0x00, 0x00, 0x22, 0x28, 0x44, 0x40, 0x00, 0x40, 0x11,
    0xe9, 0x6a, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0xcc, 0x99, 0xcc, 0xf0, 0x00, 0x0e,
    0x00, 0x00, 0x64, 0x61, 0x74, 0x61, 0x0a, 0x0a,
];

#[test]
fn test_nsh_md1_md2_and_vxlan_gpe_chaining() {
    let p1 = Packet::from_bytes(&NSH_MD1_PKT, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    assert_eq!(p1.tunnels().len(), 1);
    match p1.tunnels()[0].tunnel() {
        TunnelLayer::Nsh(nsh) => {
            assert_eq!(nsh.md_type(), 1);
            assert_eq!(nsh.service_path_id(), 1);
            assert_eq!(nsh.service_index(), 2);
            assert_eq!(nsh.md1_context(), Some([1, 2, 3, 4]));
        }
        other => panic!("Expected NSH, got {:?}", other),
    }
    match p1.network() {
        Some(NetworkLayer::Ipv4(ip)) => {
            assert_eq!(ip.src_ip(), Ipv4Addr::new(10, 0, 0, 1));
            assert_eq!(ip.dst_ip(), Ipv4Addr::new(10, 0, 0, 2));
        }
        other => panic!("Expected inner IPv4, got {:?}", other),
    }
    assert!(matches!(p1.transport(), Some(TransportLayer::Udp(_))));
    assert_eq!(p1.data(), b"data\n\n");

    let names: Vec<&str> = PacketIter::new(&NSH_MD1_PKT, LinkType::Ethernet)
        .map(|h| h.unwrap().name())
        .collect();
    assert_eq!(names, ["Ethernet", "NSH", "IPv4", "UDP"]);

    let p2 = Packet::from_bytes(&NSH_MD2_PKT, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    let vni2 = SmallVec::<[VniLayer; 4]>::try_from(&p2).unwrap();
    assert_eq!(vni2.as_slice(), &[VniLayer::Nsh { spi: 1, si: 2 }]);
}

#[test]
fn test_nsh_pcaps() {
    for file in ["nsh-md1.pcap", "nsh-md2.pcap"] {
        if let Some((dlt, pkts)) = common::read_pcap_packets(file) {
            assert!(!pkts.is_empty());
            for raw in &pkts {
                let lt = LinkType::from_dlt_or_guess(Some(dlt), raw);
                let pkt = Packet::from_bytes(raw, lt, ParseMode::Innermost).unwrap();
                assert_eq!(pkt.tunnels().len(), 1);
                assert!(matches!(pkt.tunnels()[0].tunnel(), TunnelLayer::Nsh(_)));
                assert!(matches!(pkt.network(), Some(NetworkLayer::Ipv4(_))));
            }
        }
    }
}
