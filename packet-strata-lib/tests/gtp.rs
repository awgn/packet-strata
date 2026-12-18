mod common;

use std::net::{Ipv4Addr, Ipv6Addr};

use packet_strata::packet::header::{NetworkLayer, TransportLayer, TunnelLayer};
use packet_strata::packet::iter::{LinkType, PacketIter};
use packet_strata::packet::tunnel::gtpv1::{Gtpv1ExtensionType, Gtpv1MessageType};
use packet_strata::packet::tunnel::gtpv2::Gtpv2MessageType;
use packet_strata::packet::{Packet, ParseMode};
use packet_strata::tracker::vni::VniLayer;
use smallvec::SmallVec;

/// Frame 2 (106 bytes) of `pcaps/gtpv1-u-ipv6.pcap`: Ethernet -> IPv4 -> UDP (2152 -> 2152) -> GTPv1-U (TEID=0x91364467) -> IPv6 -> ICMPv6 Router Solicitation
#[rustfmt::skip]
const GTPV1_U_IPV6_PKT: [u8; 106] = [
    0x00, 0x00, 0x0c, 0x07, 0xac, 0xe8, 0x88, 0xe0, 0xf3, 0xc8, 0xbf, 0xf0, 0x08, 0x00, 0x45, 0x00,
    0x00, 0x5c, 0x4a, 0x80, 0x00, 0x00, 0x3c, 0x11, 0x4e, 0xe7, 0x76, 0x5c, 0x7c, 0x29, 0x76, 0x5c,
    0x7c, 0x48, 0x08, 0x68, 0x08, 0x68, 0x00, 0x48, 0x67, 0xc9, 0x30, 0xff, 0x00, 0x38, 0x91, 0x36,
    0x44, 0x67, 0x60, 0x00, 0x00, 0x00, 0x00, 0x10, 0x3a, 0xff, 0xfe, 0x80, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x22, 0x4c, 0x4f, 0xff, 0xfe, 0x43, 0x41, 0x4c, 0xff, 0x02, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x85, 0x00, 0x19, 0x77, 0x00, 0x00,
    0x00, 0x00, 0x01, 0x01, 0x20, 0x4c, 0x4f, 0x43, 0x41, 0x4c,
];

/// Frame 2 (187 bytes) of `pcaps/gtpv1-c.pcap`: Ethernet -> IPv4 -> UDP (34273 -> 2123) -> GTPv1-C Create PDP Context Request
#[rustfmt::skip]
const GTPV1_C_PKT: [u8; 187] = [
    0x00, 0x05, 0x85, 0xa6, 0x54, 0x5f, 0x00, 0x1e, 0xdf, 0x2d, 0x82, 0x8e, 0x08, 0x00, 0x45, 0x00,
    0x00, 0xad, 0x13, 0xae, 0x40, 0x00, 0x3f, 0x11, 0x30, 0x62, 0xc0, 0xa9, 0x64, 0x01, 0x0a, 0x64,
    0xc8, 0x21, 0x85, 0xe1, 0x08, 0x4b, 0x00, 0x99, 0xc6, 0xb3, 0x32, 0x10, 0x00, 0x89, 0x00, 0x00,
    0x00, 0x00, 0x13, 0x0b, 0x00, 0x00, 0x02, 0x64, 0x00, 0x40, 0x01, 0x00, 0x00, 0x01, 0xf1, 0x03,
    0x64, 0xf0, 0x60, 0xff, 0xfe, 0xff, 0x0e, 0xb0, 0x0f, 0xfd, 0x10, 0x32, 0xf0, 0x2b, 0xf9, 0x11,
    0x32, 0xf0, 0x2b, 0xf9, 0x14, 0x05, 0x80, 0x00, 0x02, 0xf1, 0x21, 0x83, 00, 0x07, 0x06, 0x65,
    0x65, 0x74, 0x65, 0x73, 0x74, 0x84, 0x00, 0x1a, 0x80, 0x80, 0x21, 0x16, 0x01, 0x01, 0x00, 0x16,
    0x03, 0x06, 0x00, 0x00, 0x00, 0x00, 0x81, 0x06, 0x00, 0x00, 0x00, 0x00, 0x83, 0x06, 0x00, 0x00,
    0x00, 0x00, 0x85, 0x00, 0x04, 0xc0, 0xa9, 0x64, 0x01, 0x85, 0x00, 0x04, 0xc0, 0xa9, 0x64, 0x01,
    0x86, 0x00, 0x08, 0x91, 0x68, 0x51, 0x22, 0x01, 0x00, 0x01, 0xf1, 0x87, 0x00, 0x0c, 0x02, 0x1b,
    0x42, 0x1f, 0x73, 0x8c, 0x40, 0x40, 0x74, 0x4b, 0x40, 0x40, 0x97, 0x00, 0x01, 0x02, 0x99, 0x00,
    0x02, 0x23, 0x20, 0xff, 0x00, 0x05, 0x2a, 0xab, 0x02, 0x01, 0x03,
];

/// Frame 2 (254 bytes) of `pcaps/gtpv2-c.pcap`: Ethernet -> IPv4 -> UDP (2123 -> 1024, response direction!) -> GTPv2-C Create Session Response
#[rustfmt::skip]
const GTPV2_C_RESP_PKT: [u8; 254] = [
    0x02, 0x95, 0xc6, 0xf7, 0x93, 0x4b, 0xe6, 0x40, 0x4a, 0x07, 0xea, 0xe2, 0x08, 0x00, 0x45, 0x00,
    0x00, 0xf0, 0x9b, 0x11, 0x00, 00, 0x7f, 0x11, 0x8b, 0x1d, 0x0a, 0x66, 0x00, 0x02, 0x0a, 0x65,
    0x00, 0x02, 0x08, 0x4b, 0x04, 0x00, 0x00, 0xdc, 0x00, 0x00, 0x48, 0x21, 0x00, 0xd0, 0x35, 0x52,
    0x92, 0x04, 0x4b, 0x54, 0x62, 0x00, 0x02, 0x00, 0x02, 0x00, 0x10, 0x00, 0x57, 0x00, 0x09, 0x01,
    0x87, 0x35, 0x52, 0x92, 0x06, 0x0a, 0x66, 0x00, 0x02, 0x4f, 0x00, 0x05, 0x00, 0x01, 0x21, 0x17,
    0x17, 0x01, 0x7f, 0x00, 0x01, 0x00, 0x01, 0x48, 0x00, 0x08, 0x00, 0x00, 0x00, 0x27, 0x0f, 0x00,
    0x00, 0x27, 0x0f, 0x5d, 0x00, 0x6c, 0x00, 0x49, 0x00, 0x01, 0x00, 0x05, 0x02, 0x00, 0x02, 0x00,
    0x10, 0x00, 0x54, 0x00, 0x2e, 0x00, 0x22, 0x20, 0x00, 0x18, 0x10, 0xdc, 0xdc, 0x00, 0x00, 0xff,
    0xff, 0x00, 0x00, 0x30, 0x84, 0x41, 0x07, 0xd0, 0x13, 0x88, 0x51, 0x07, 0xd0, 0x13, 0x88, 0x70,
    0x00, 0x00, 0x10, 0x00, 0x0f, 0x30, 0x84, 0x41, 0x07, 0xd0, 0x13, 0x88, 0x51, 0x07, 0xd0, 0x13,
    0x88, 0x70, 0x00, 0x00, 0x57, 0x00, 0x09, 0x02, 0x85, 0x35, 0x52, 0x92, 0x07, 0x0a, 0x66, 0x00,
    0x02, 0x50, 0x00, 0x16, 0x00, 0x18, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x5e, 0x00, 0x04, 0x00, 0x10,
    0x3a, 0x98, 0x05, 0x03, 0x00, 0x01, 0x00, 0x01, 0x88, 0x00, 0x17, 0x00, 0x6f, 0x66, 0x63, 0x73,
    0x2e, 0x6d, 0x6e, 0x63, 0x36, 0x35, 0x34, 0x2e, 0x6d, 0x63, 0x63, 0x39, 0x38, 0x37, 0x2e, 0x67,
    0x70, 0x72, 0x73, 0x84, 0x00, 0x07, 0x00, 0x01, 0xac, 0x10, 0x6b, 0x7a, 0x00, 0x01,
];

#[test]
fn test_gtpv1_u_ipv6_detunneling() {
    let pkt =
        Packet::from_bytes(&GTPV1_U_IPV6_PKT, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    assert_eq!(pkt.tunnels().len(), 1);
    match pkt.tunnels()[0].tunnel() {
        TunnelLayer::Gtpv1(gtp) => {
            assert!(gtp.is_gpdu());
            assert_eq!(gtp.teid(), 0x91364467);
        }
        other => panic!("Expected GTPv1-U, got {:?}", other),
    }
    match pkt.network() {
        Some(NetworkLayer::Ipv6(ip6)) => {
            assert_eq!(
                ip6.src_ip(),
                "fe80::224c:4fff:fe43:414c".parse::<Ipv6Addr>().unwrap()
            );
            assert_eq!(ip6.dst_ip(), "ff02::2".parse::<Ipv6Addr>().unwrap());
        }
        other => panic!("Expected inner IPv6, got {:?}", other),
    }
    assert!(matches!(pkt.transport(), Some(TransportLayer::Icmp6(_))));

    let vni = SmallVec::<[VniLayer; 4]>::try_from(&pkt).unwrap();
    assert!(matches!(
        vni.as_slice(),
        [VniLayer::GtpU {
            teid: 0x91364467,
            ..
        }]
    ));
}

#[test]
fn test_gtpv1_c_and_gtpv2_c_control_plane() {
    let gtp1c =
        Packet::from_bytes(&GTPV1_C_PKT, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    assert_eq!(gtp1c.tunnels().len(), 1);
    match gtp1c.tunnels()[0].tunnel() {
        TunnelLayer::Gtpv1(gtp) => {
            assert_eq!(
                gtp.message_type_enum(),
                Gtpv1MessageType::CreatePdpContextRequest
            );
            assert_eq!(gtp.sequence_number(), Some(0x130b));
        }
        other => panic!("Expected GTPv1-C, got {:?}", other),
    }

    let gtp2c =
        Packet::from_bytes(&GTPV2_C_RESP_PKT, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    assert_eq!(gtp2c.tunnels().len(), 1);
    match gtp2c.tunnels()[0].tunnel() {
        TunnelLayer::Gtpv2(gtp) => {
            assert_eq!(
                gtp.message_type_enum(),
                Gtpv2MessageType::CreateSessionResponse
            );
            assert_eq!(gtp.teid(), Some(0x35529204));
        }
        other => panic!("Expected GTPv2-C response, got {:?}", other),
    }

    let names: Vec<&str> = PacketIter::new(&GTPV2_C_RESP_PKT, LinkType::Ethernet)
        .map(|h| h.unwrap().name())
        .collect();
    assert_eq!(names, ["Ethernet", "IPv4", "UDP", "GTPv2"]);
}

#[test]
fn test_gtp_pcaps() {
    if let Some((dlt, pkts)) = common::read_pcap_packets("gtpv2-c.pcap") {
        assert_eq!(pkts.len(), 4);
        for raw in &pkts {
            let lt = LinkType::from_dlt_or_guess(Some(dlt), raw);
            common::assert_iter_ok(raw, lt);
            let pkt = Packet::from_bytes(raw, lt, ParseMode::Innermost).unwrap();
            assert_eq!(pkt.tunnels().len(), 1);
            assert!(matches!(pkt.tunnels()[0].tunnel(), TunnelLayer::Gtpv2(_)));
            assert!(pkt.network().is_none());
        }
    }

    if let Some((dlt, pkts)) = common::read_pcap_packets("gtpv1-u-ipv4.pcap") {
        assert_eq!(pkts.len(), 1);
        let lt = LinkType::from_dlt_or_guess(Some(dlt), &pkts[0]);
        common::assert_iter_ok(&pkts[0], lt);
        let pkt = Packet::from_bytes(&pkts[0], lt, ParseMode::Innermost).unwrap();
        assert_eq!(pkt.tunnels().len(), 1);
        assert!(matches!(pkt.network(), Some(NetworkLayer::Ipv4(_))));
    }

    if let Some((dlt, pkts)) = common::read_pcap_packets("gtpv1-u-ipv6.pcap") {
        assert_eq!(pkts.len(), 2);
        for raw in &pkts {
            let lt = LinkType::from_dlt_or_guess(Some(dlt), raw);
            common::assert_iter_ok(raw, lt);
            let pkt = Packet::from_bytes(raw, lt, ParseMode::Innermost).unwrap();
            assert_eq!(pkt.tunnels().len(), 1);
            assert!(matches!(pkt.tunnels()[0].tunnel(), TunnelLayer::Gtpv1(_)));
            assert!(matches!(pkt.network(), Some(NetworkLayer::Ipv6(_))));
            assert!(pkt.transport().is_some());
        }
    }

    // Mixed capture: 2 GTPv1-C (UDP 2123) packets + 2 normal GPRS-NS (UDP 2157) packets
    if let Some((dlt, pkts)) = common::read_pcap_packets("gtpv1-c.pcap") {
        assert_eq!(pkts.len(), 4);
        let mut gtp_ctrl = 0usize;
        let mut normal_udp = 0usize;
        for raw in &pkts {
            let lt = LinkType::from_dlt_or_guess(Some(dlt), raw);
            common::assert_iter_ok(raw, lt);
            let pkt = Packet::from_bytes(raw, lt, ParseMode::Innermost).unwrap();
            if pkt.tunnels().is_empty() {
                normal_udp += 1;
                assert!(matches!(pkt.network(), Some(NetworkLayer::Ipv4(_))));
                assert!(matches!(pkt.transport(), Some(TransportLayer::Udp(_))));
            } else {
                assert_eq!(pkt.tunnels().len(), 1);
                assert!(matches!(pkt.tunnels()[0].tunnel(), TunnelLayer::Gtpv1(_)));
                assert!(pkt.network().is_none());
                gtp_ctrl += 1;
            }
        }
        assert_eq!((gtp_ctrl, normal_udp), (2, 2));
    }

    // Outer-fragmented GTPv1-U capture (2 IPv4 fragments of ID 0x208c: offset=0 MF=1 + offset=185 MF=0)
    if let Some((dlt, pkts)) = common::read_pcap_packets("gtp-ext-header.pcap") {
        assert_eq!(pkts.len(), 2);
        let lt0 = LinkType::from_dlt_or_guess(Some(dlt), &pkts[0]);
        let lt1 = LinkType::from_dlt_or_guess(Some(dlt), &pkts[1]);
        common::assert_iter_ok(&pkts[0], lt0);
        common::assert_iter_ok(&pkts[1], lt1);

        // Statelessly, each fragment stops at the outer fragmented IPv4 header without
        // dissecting truncated inner payload or fabricating L4 ports from fragment 2.
        let frag0 = Packet::from_bytes(&pkts[0], lt0, ParseMode::Innermost).unwrap();
        let frag1 = Packet::from_bytes(&pkts[1], lt1, ParseMode::Innermost).unwrap();
        for frag in [&frag0, &frag1] {
            assert!(frag.tunnels().is_empty());
            assert!(frag.transport().is_none());
            match frag.network() {
                Some(NetworkLayer::Ipv4(ip4)) => {
                    assert!(ip4.is_fragmenting());
                    assert_eq!(ip4.id(), 0x208c);
                }
                other => panic!("expected fragmented outer IPv4, got {other:?}"),
            }
        }
        assert_eq!(frag0.data().len(), 1480);
        assert_eq!(frag1.data().len(), 44);

        // Once the two outer IPv4 fragments are reassembled, Innermost parsing decapsulates
        // GTPv1-U (with extension header 0xC0) -> inner IPv4 -> inner TCP.
        let mut rebuilt = Vec::with_capacity(14 + 20 + 1524);
        rebuilt.extend_from_slice(&pkts[0][..34]);
        let total_len = (20 + frag0.data().len() + frag1.data().len()) as u16;
        rebuilt[16..18].copy_from_slice(&total_len.to_be_bytes());
        rebuilt[20..22].copy_from_slice(&0u16.to_be_bytes()); // clear MF and fragment offset
        rebuilt.extend_from_slice(frag0.data());
        rebuilt.extend_from_slice(frag1.data());

        let full = Packet::from_bytes(&rebuilt, lt0, ParseMode::Innermost).unwrap();
        assert_eq!(full.tunnels().len(), 1);
        assert!(matches!(full.tunnels()[0].tunnel(), TunnelLayer::Gtpv1(_)));
        assert!(matches!(full.network(), Some(NetworkLayer::Ipv4(_))));
        assert!(matches!(full.transport(), Some(TransportLayer::Tcp(_))));
        assert_eq!(full.data().len(), 1448);
    }

    if let Some((dlt, pkts)) = common::read_pcap_packets("gtpu-5g-pdu-session.pcap") {
        assert_eq!(pkts.len(), 2);
        for raw in &pkts {
            let lt = LinkType::from_dlt_or_guess(Some(dlt), raw);
            common::assert_iter_ok(raw, lt);
            let pkt = Packet::from_bytes(raw, lt, ParseMode::Innermost).unwrap();
            assert_eq!(pkt.tunnels().len(), 1);
            assert!(pkt.transport().is_some());
        }
    }
}

/// Frame 1 (108 bytes) of `pcaps/gtpu-5g-pdu-session.pcap`: 5G UL GTP-U with PDU Session Container (0x85, PDU Type=1, QFI=9) -> IPv4 -> TCP
#[rustfmt::skip]
const GTP_5G_UL_PKT: [u8; 108] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00, 0x45, 0x00,
    0x00, 0x5e, 0x12, 0x34, 0x40, 0x00, 0x40, 0x11, 0x43, 0x07, 0xc0, 0xa8, 0x32, 0x01, 0xc0, 0xa8,
    0x32, 0x02, 0x08, 0x68, 0x08, 0x68, 0x00, 0x4a, 0xf9, 0x7f, 0x34, 0xff, 0x00, 0x3a, 0x11, 0x22,
    0x33, 0x44, 0x00, 0x00, 0x00, 0x85, 0x01, 0x10, 0x09, 0x00, 0x45, 0x00, 0x00, 0x32, 0x12, 0x34,
    0x40, 0x00, 0x40, 0x06, 0xb4, 0x38, 0x64, 0x40, 0x00, 0x0a, 0x08, 0x08, 0x08, 0x08, 0xc8, 0x22,
    0x01, 0xbb, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0xc8, 0x50, 0x18, 0xfa, 0xf0, 0xcd, 0xa1,
    0x00, 0x00, 0x35, 0x67, 0x2d, 0x75, 0x6c, 0x2d, 0x64, 0x61, 0x74, 0x61,
];

/// Frame 2 (114 bytes) of `pcaps/gtpu-5g-pdu-session.pcap`: 5G DL GTP-U with chained 0x85 (QFI=5) + 0xC0 (PDCP) -> IPv6 -> UDP
#[rustfmt::skip]
const GTP_5G_DL_CHAINED_PKT: [u8; 114] = [
    0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x08, 0x00, 0x45, 0x00,
    0x00, 0x64, 0x12, 0x34, 0x40, 0x00, 0x40, 0x11, 0x43, 0x01, 0xc0, 0xa8, 0x32, 0x02, 0xc0, 0xa8,
    0x32, 0x01, 0x08, 0x68, 0x08, 0x68, 0x00, 0x50, 0x3c, 0x7e, 0x36, 0xff, 0x00, 0x40, 0xaa, 0xbb,
    0xcc, 0xdd, 0x00, 0x2a, 0x00, 0x85, 0x01, 0x00, 0x45, 0xc0, 0x01, 0x04, 0x20, 0x00, 0x60, 0x00,
    0x00, 0x00, 0x00, 0x0c, 0x11, 0x40, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x50, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x50, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x27, 0x0f, 0x27, 0x0f, 0x00, 0x0c, 0xff, 0xff, 0x35, 0x67,
    0x64, 0x6c,
];

#[test]
fn test_5g_gtpu_extension_headers_and_qfi_detunneling() {
    let ul = Packet::from_bytes(&GTP_5G_UL_PKT, LinkType::Ethernet, ParseMode::Innermost).unwrap();
    assert_eq!(ul.tunnels().len(), 1);
    match ul.tunnels()[0].tunnel() {
        TunnelLayer::Gtpv1(gtp) => {
            assert_eq!(gtp.teid(), 0x11223344);
            assert_eq!(gtp.pdu_session_type(), Some(1));
            assert_eq!(gtp.pdu_session_qfi(), Some(9));
            let exts: Vec<_> = gtp.extension_headers().collect();
            assert_eq!(exts.len(), 1);
            assert_eq!(exts[0].extension_type, Gtpv1ExtensionType::PduSessionContainer);
        }
        other => panic!("Expected 5G GTP-U, got {:?}", other),
    }
    match ul.network() {
        Some(NetworkLayer::Ipv4(ip)) => {
            assert_eq!(ip.src_ip(), Ipv4Addr::new(100, 64, 0, 10));
            assert_eq!(ip.dst_ip(), Ipv4Addr::new(8, 8, 8, 8));
        }
        other => panic!("Expected inner IPv4, got {:?}", other),
    }
    assert_eq!(ul.data(), b"5g-ul-data");

    let dl = Packet::from_bytes(
        &GTP_5G_DL_CHAINED_PKT,
        LinkType::Ethernet,
        ParseMode::Innermost,
    )
    .unwrap();
    assert_eq!(dl.tunnels().len(), 1);
    match dl.tunnels()[0].tunnel() {
        TunnelLayer::Gtpv1(gtp) => {
            assert_eq!(gtp.teid(), 0xaabbccdd);
            assert_eq!(gtp.sequence_number(), Some(42));
            assert_eq!(gtp.pdu_session_type(), Some(0));
            assert_eq!(gtp.pdu_session_qfi(), Some(5));
            let exts: Vec<_> = gtp.extension_headers().collect();
            assert_eq!(exts.len(), 2);
            assert_eq!(exts[0].extension_type, Gtpv1ExtensionType::PduSessionContainer);
            assert_eq!(exts[1].extension_type, Gtpv1ExtensionType::PdcpPduNumber);
        }
        other => panic!("Expected 5G GTP-U, got {:?}", other),
    }
    match dl.network() {
        Some(NetworkLayer::Ipv6(ip6)) => {
            assert_eq!(ip6.src_ip(), "2001:db8:50::1".parse::<Ipv6Addr>().unwrap());
            assert_eq!(ip6.dst_ip(), "2001:db8:50::2".parse::<Ipv6Addr>().unwrap());
        }
        other => panic!("Expected inner IPv6, got {:?}", other),
    }
    assert_eq!(dl.data(), b"5gdl");
}
