mod common;

use std::net::Ipv4Addr;

use packet_strata::packet::header::{NetworkLayer, TransportLayer, TunnelLayer};
use packet_strata::packet::iter::{LinkType, PacketIter};
use packet_strata::packet::{Packet, ParseMode};
use packet_strata::tracker::vni::VniLayer;
use smallvec::SmallVec;

/// Frame 1 (105 bytes) of `pcaps/capwap-data.pcap`:
/// UDP 5247 -> CAPWAP-Data (T=0 IEEE 802.3 Ethernet, RID=1, WBID=1) -> Ethernet -> IPv4 (10.20.30.40 -> 8.8.8.8) -> ICMP
#[rustfmt::skip]
const CAPWAP_ETH_PKT: [u8; 105] = [
    0x00, 0x25, 0xb4, 0x00, 0x00, 0x02, 0x00, 0x25, 0xb4, 0x00, 0x00, 0x01, 0x08, 0x00, 0x45, 0x00,
    0x00, 0x5b, 0x12, 0x34, 0x40, 0x00, 0x40, 0x11, 0xd0, 0x2e, 0xac, 0x12, 0x00, 0x0a, 0xac, 0x12,
    0x00, 0x01, 0xcc, 0xf6, 0x14, 0x7f, 0x00, 0x47, 0x19, 0xfc, 0x00, 0x10, 0x42, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x25, 0xb4, 0xaa, 0xbb, 0x02, 0x5c, 0x5f, 0x67, 0x02, 0x2e, 0x7a, 0x08, 0x00,
    0x45, 0x00, 0x00, 0x29, 0x12, 0x34, 0x40, 0x00, 0x40, 0x01, 0xf0, 0x54, 0x0a, 0x14, 0x1e, 0x28,
    0x08, 0x08, 0x08, 0x08, 0x08, 0x00, 0x16, 0x1f, 0x44, 0x44, 0x00, 0x01, 0x70, 0x61, 0x63, 0x6b,
    0x65, 0x74, 0x2d, 0x73, 0x74, 0x72, 0x61, 0x74, 0x61,
];

/// Frame 2 (132 bytes) of `pcaps/capwap-data.pcap`:
/// UDP 5247 -> CAPWAP-Data (T=1 Native IEEE 802.11, M=1 Radio MAC f0:5c:19:7c:8d:70, HLEN=4) -> 802.11 QoS Data + LLC/SNAP -> IPv4 (10.20.30.40 -> 93.184.216.34) -> TCP (55123 -> 443)
#[rustfmt::skip]
const CAPWAP_80211_PKT: [u8; 132] = [
    0x00, 0x25, 0xb4, 0x00, 0x00, 0x02, 0x00, 0x25, 0xb4, 0x00, 0x00, 0x01, 0x08, 0x00, 0x45, 0x00,
    0x00, 0x76, 0x12, 0x34, 0x40, 0x00, 0x40, 0x11, 0xd0, 0x13, 0xac, 0x12, 0x00, 0x0a, 0xac, 0x12,
    0x00, 0x01, 0xcc, 0xf7, 0x14, 0x7f, 0x00, 0x62, 0x40, 0xc2, 0x00, 0x20, 0x43, 0x10, 0x00, 0x00,
    0x00, 0x00, 0x06, 0xf0, 0x5c, 0x19, 0x7c, 0x8d, 0x70, 0x00, 0x01, 0x88, 0x00, 0x00, 0xf0, 0x5c,
    0x19, 0x7c, 0x8d, 0x70, 0x5c, 0x5f, 0x67, 0x02, 0x2e, 0x7a, 0x00, 0x25, 0xb4, 0xaa, 0xbb, 0x02,
    0xa0, 0x00, 0x00, 0x00, 0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00, 0x45, 0x00, 0x00, 0x28,
    0x12, 0x34, 0x40, 0x00, 0x40, 0x06, 0xca, 0x85, 0x0a, 0x14, 0x1e, 0x28, 0x5d, 0xb8, 0xd8, 0x22,
    0xd7, 0x53, 0x01, 0xbb, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x50, 0x02, 0xfa, 0xf0,
    0x7d, 0xcb, 0x00, 0x00,
];

#[test]
fn test_capwap_8023_and_80211_detunneling() {
    // 1. T=0 (IEEE 802.3 Ethernet binding)
    let pkt1 =
        Packet::from_bytes(&CAPWAP_ETH_PKT, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    assert_eq!(pkt1.tunnels().len(), 1);
    match pkt1.tunnels()[0].tunnel() {
        TunnelLayer::Capwap(cw) => {
            assert_eq!(cw.rid(), 1);
            assert_eq!(cw.wbid(), 1);
            assert!(!cw.is_native_wireless());
        }
        other => panic!("Expected CAPWAP, got {:?}", other),
    }
    match pkt1.network() {
        Some(NetworkLayer::Ipv4(ip)) => {
            assert_eq!(ip.src_ip(), Ipv4Addr::new(10, 20, 30, 40));
            assert_eq!(ip.dst_ip(), Ipv4Addr::new(8, 8, 8, 8));
        }
        other => panic!("Expected inner IPv4, got {:?}", other),
    }
    assert!(matches!(pkt1.transport(), Some(TransportLayer::Icmp(_))));

    // 2. T=1 (Native IEEE 802.11 QoS Data + LLC/SNAP binding with M=1 Radio MAC)
    let pkt2 =
        Packet::from_bytes(&CAPWAP_80211_PKT, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    assert_eq!(pkt2.tunnels().len(), 1);
    match pkt2.tunnels()[0].tunnel() {
        TunnelLayer::Capwap(cw) => {
            assert!(cw.is_native_wireless());
            assert_eq!(
                cw.radio_mac(),
                Some(&[0xf0u8, 0x5c, 0x19, 0x7c, 0x8d, 0x70][..])
            );
        }
        other => panic!("Expected CAPWAP, got {:?}", other),
    }
    match pkt2.network() {
        Some(NetworkLayer::Ipv4(ip)) => {
            assert_eq!(ip.src_ip(), Ipv4Addr::new(10, 20, 30, 40));
            assert_eq!(ip.dst_ip(), Ipv4Addr::new(93, 184, 216, 34));
        }
        other => panic!("Expected inner IPv4, got {:?}", other),
    }
    match pkt2.transport() {
        Some(TransportLayer::Tcp(tcp)) => {
            assert_eq!(tcp.src_port(), 55123);
            assert_eq!(tcp.dst_port(), 443);
        }
        other => panic!("Expected inner TCP, got {:?}", other),
    }

    let names: Vec<&str> = PacketIter::new(&CAPWAP_80211_PKT, LinkType::Ethernet)
        .map(|h| h.unwrap().name())
        .collect();
    assert_eq!(names, ["Ethernet", "IPv4", "UDP", "CAPWAP", "IPv4", "TCP"]);

    let vni = SmallVec::<[VniLayer; 4]>::try_from(&pkt2).unwrap();
    assert!(matches!(
        vni.as_slice(),
        [VniLayer::Capwap {
            rid: 1,
            wbid: 1,
            ..
        }]
    ));

    // 3. Cisco WLC byte-swapped 802.11 Sequence Control with seq=17, frag=0 ([0x01, 0x10])
    let mut seq17 = CAPWAP_80211_PKT;
    seq17[80] = 0x01;
    seq17[81] = 0x10;
    let pkt_seq17 =
        Packet::from_bytes(&seq17, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    assert!(matches!(pkt_seq17.network(), Some(NetworkLayer::Ipv4(_))));

    // Non-zero 802.11 fragment (frag=1 in Cisco byte-swapped order: [0x01, 0x11]) stops at CAPWAP
    let mut frag1 = seq17;
    frag1[81] = 0x11;
    let pkt_frag1 =
        Packet::from_bytes(&frag1, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    assert_eq!(pkt_frag1.tunnels().len(), 1);
    assert!(pkt_frag1.network().is_none());
}

#[test]
fn test_capwap_pcaps() {
    if let Some((dlt, pkts)) = common::read_pcap_packets("capwap-data.pcap") {
        assert_eq!(pkts.len(), 2);
        for raw in &pkts {
            let lt = LinkType::from_dlt_or_guess(Some(dlt), raw);
            common::assert_iter_ok(raw, lt);
            let pkt = Packet::from_bytes(raw, lt, ParseMode::Innermost).unwrap();
            assert_eq!(pkt.tunnels().len(), 1);
            assert!(matches!(pkt.network(), Some(NetworkLayer::Ipv4(_))));
        }
    }

    // Real-world mixed Cisco WLC capture (422 frames):
    // - 249 normal/control frames (ARP, CDP over 802.3/LLC, DNS, CAPWAP Control + DTLS on UDP 5246)
    // - 173 CAPWAP Data frames on UDP 5247 (6 inner IPv4, 5 inner IPv6, 1 inner ARP, 161 802.11 Mgmt / non-IP)
    if let Some((dlt, pkts)) = common::read_pcap_packets("capwap.pcap") {
        assert_eq!(pkts.len(), 422);
        let mut normal = 0usize;
        let mut normal_v4 = 0usize;
        let mut normal_arp = 0usize;
        let mut capwap_data = 0usize;
        let mut inner_v4 = 0usize;
        let mut inner_v6 = 0usize;
        let mut inner_arp = 0usize;
        let mut inner_mgmt = 0usize;
        for raw in &pkts {
            let lt = LinkType::from_dlt_or_guess(Some(dlt), raw);
            common::assert_iter_ok(raw, lt);
            let pkt = Packet::from_bytes(raw, lt, ParseMode::Innermost).unwrap();
            if pkt.tunnels().is_empty() {
                normal += 1;
                if matches!(pkt.network(), Some(NetworkLayer::Ipv4(_))) {
                    normal_v4 += 1;
                } else if pkt.arp().is_some() {
                    normal_arp += 1;
                }
            } else {
                assert_eq!(pkt.tunnels().len(), 1);
                assert!(matches!(pkt.tunnels()[0].tunnel(), TunnelLayer::Capwap(_)));
                capwap_data += 1;
                if matches!(pkt.network(), Some(NetworkLayer::Ipv4(_))) {
                    inner_v4 += 1;
                } else if matches!(pkt.network(), Some(NetworkLayer::Ipv6(_))) {
                    inner_v6 += 1;
                } else if pkt.arp().is_some() {
                    inner_arp += 1;
                } else {
                    inner_mgmt += 1;
                }
            }
        }
        assert_eq!((normal, normal_v4, normal_arp), (249, 224, 16));
        assert_eq!(
            (capwap_data, inner_v4, inner_v6, inner_arp, inner_mgmt),
            (173, 6, 5, 1, 161)
        );
    }
}
