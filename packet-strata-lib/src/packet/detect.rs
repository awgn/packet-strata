//! Tunnel detection and protocol identification utilities.
//!
//! This module provides shared logic for detecting tunnel protocols and determining
//! the next layer to parse. Used by both `Packet` and `PacketIter`.

use super::ipv6::Ipv6HeaderExt;
use super::iter::LinkType;
use super::protocol::{EtherProto, IpProto};
use super::tunnel::{
    capwap::{is_capwap_plaintext, CAPWAP_DATA_PORT},
    geneve::GENEVE_PORT,
    gre::GRE_IN_UDP_PORT,
    gtpv1::{GTPV1_C_PORT, GTPV1_U_PORT},
    gue::{is_gue_payload, GUE_PORT},
    hp_erm::HP_ERM_PORT,
    l2tp::L2TP_PORT,
    lisp::{is_lisp_data_payload, LISP_DATA_PORT},
    stt::STT_PORT,
    teredo::TEREDO_PORT,
    tzsp::{is_tzsp_payload, TZSP_PORT},
    vxlan::{VXLAN_GPE_PORT, VXLAN_LEGACY_PORT, VXLAN_PORT},
};

/// Internal state machine for determining the next layer to parse
#[derive(Debug, Clone, Copy)]
pub(crate) enum NextLayer {
    /// Parse link layer based on LinkType
    Link(LinkType),
    /// Parse network layer based on EtherProto
    Network(EtherProto),
    /// Parse transport layer based on IpProto
    Transport(IpProto),
    /// Parse tunnel based on tunnel type detected from UDP ports or GRE
    Tunnel(TunnelType),
    /// Parsing complete, no more headers
    Done,
}

/// Types of tunnels that can be detected
#[derive(Debug, Clone, Copy)]
pub(crate) enum TunnelType {
    /// VXLAN tunnel (detected from UDP dst port 4789 or 8472)
    Vxlan,
    /// VXLAN-GPE tunnel (detected from UDP dst port 4790)
    VxlanGpe,
    /// Geneve tunnel (detected from UDP dst port 6081)
    Geneve,
    /// GRE tunnel (detected from IP protocol 47)
    Gre,
    /// MPLS tunnel (detected from EtherType or UDP port 6635)
    Mpls,
    /// Teredo tunnel (detected from UDP port 3544)
    Teredo,
    /// GTPv1 tunnel (detected from UDP ports 2123/2152)
    Gtpv1,
    /// GTPv2 tunnel (detected from UDP port 2123 + version check)
    Gtpv2,
    /// L2TPv2 tunnel (detected from UDP port 1701)
    L2tpv2,
    /// L2TPv3 tunnel (detected from IP protocol 115)
    L2tpv3,
    /// EtherIP tunnel (detected from IP protocol 97)
    EtherIp,
    /// ERSPAN Type I (GRE protocol 0x88BE without sequence number)
    ErspanI,
    /// ERSPAN Type II (GRE protocol 0x88BE with sequence number)
    ErspanII,
    /// ERSPAN Type III (GRE protocol 0x22EB)
    ErspanIII,
    /// NVGRE tunnel (detected from GRE with TEB protocol and key)
    Nvgre,
    /// PBB tunnel (detected from EtherType 0x88E7 I-Tag or 0x88A8 B-Tag)
    Pbb(EtherProto),
    /// STT tunnel (detected from TCP port 7471)
    Stt,
    /// PPTP tunnel (detected from GRE version 1)
    Pptp,
    /// PPPoE tunnel (detected from EtherType 0x8863 Discovery or 0x8864 Session)
    Pppoe,
    /// PPP encapsulation (detected from EtherProto::PPP 0x880B, PPPoE Session, or L2TPv2 Data)
    Ppp,
    /// TZSP packet mirroring (detected from UDP port 37008)
    Tzsp,
    /// HP ProCurve / ArubaOS-Switch Encapsulated Remote Mirroring (UDP port 7932)
    HpErm,
    /// Inline 802.1Q / QinQ VLAN tag appearing after an L2 shim (e.g., VN-Tag or Cisco CMD)
    Vlan,
    /// Cisco TrustSec MetaData / SGT (EtherType 0x8909)
    CiscoCmd,
    /// Cisco VN-Tag / IEEE 802.1BR (EtherType 0x8926)
    VnTag,
    /// CAPWAP Data tunnel (RFC 5415/5416, UDP port 5247)
    Capwap,
    /// Aruba WLAN IEEE 802.11 over GRE (`0x8200..=0x8370`), carrying the BSSID index
    ArubaWlan(u8),
    /// Generic UDP Encapsulation (`UDP 6080`)
    Gue,
    /// Network Service Header (`EtherType 0x894F`, RFC 8300)
    Nsh,
    /// SRv6 Segment Routing Header (RFC 8754) with trailing extension skip and upper protocol
    Srv6 {
        skip_after_srh: usize,
        upper_proto: IpProto,
    },
    /// Reduced SRv6 / RFC 8986 Ethernet-in-IPv6 (`IpProto::ETHERNET = 143` without SRH)
    Srv6Red,
    /// LISP Data Plane tunnel (RFC 6830, `UDP 4341`)
    Lisp,
}

/// Detect tunnel type from UDP ports
///
/// Checks destination port first (most common case), then source port
/// for bidirectional protocols like Teredo and L2TP.
#[inline]
pub(crate) fn detect_udp_tunnel(
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<TunnelType> {
    // Check destination port first (most common case)
    match dst_port {
        VXLAN_PORT => return Some(TunnelType::Vxlan),
        VXLAN_LEGACY_PORT
            if payload.is_empty() || (payload.len() >= 8 && (payload[0] & 0x08) != 0) =>
        {
            return Some(TunnelType::Vxlan);
        }
        VXLAN_GPE_PORT => return Some(TunnelType::VxlanGpe),
        GRE_IN_UDP_PORT => return Some(detect_gre_variant(payload)),
        GUE_PORT if payload.is_empty() || is_gue_payload(payload) => {
            return Some(TunnelType::Gue);
        }
        LISP_DATA_PORT if payload.is_empty() || is_lisp_data_payload(payload) => {
            return Some(TunnelType::Lisp);
        }
        GENEVE_PORT => return Some(TunnelType::Geneve),
        TEREDO_PORT => return Some(TunnelType::Teredo),
        6635 => return Some(TunnelType::Mpls), // MPLS over UDP
        TZSP_PORT if payload.is_empty() || is_tzsp_payload(payload) => {
            return Some(TunnelType::Tzsp);
        }
        HP_ERM_PORT
            if payload.is_empty()
                || (payload.len() >= 26 && looks_like_ethernet_frame(&payload[12..])) =>
        {
            return Some(TunnelType::HpErm);
        }
        CAPWAP_DATA_PORT if is_capwap_plaintext(payload) => {
            return Some(TunnelType::Capwap);
        }
        L2TP_PORT => return Some(TunnelType::L2tpv2), // L2TPv2 over UDP
        GTPV1_U_PORT => {
            // GTPv1-U user plane
            if let Some(gtp_type) = detect_gtp_version(payload) {
                return Some(gtp_type);
            }
        }
        GTPV1_C_PORT => {
            // GTP control plane (port 2123 shared by GTPv1-C and GTPv2-C)
            // Need to check version byte to distinguish
            if let Some(gtp_type) = detect_gtp_version(payload) {
                return Some(gtp_type);
            }
        }
        3386 => {
            // GTP' (GTP Prime)
            if let Some(gtp_type) = detect_gtp_version(payload) {
                return Some(gtp_type);
            }
        }
        _ => {}
    }

    // Check source port for Teredo (can be either direction)
    if src_port == TEREDO_PORT {
        return Some(TunnelType::Teredo);
    }

    // Check source port for L2TP (can be either direction)
    if src_port == L2TP_PORT {
        return Some(TunnelType::L2tpv2);
    }

    // Check source port for CAPWAP Data downlink (WLC -> AP)
    if src_port == CAPWAP_DATA_PORT && is_capwap_plaintext(payload) {
        return Some(TunnelType::Capwap);
    }

    // Check source port for GTP control/user responses (e.g. GTPv1-C / GTPv2-C from 2123)
    if matches!(src_port, GTPV1_C_PORT | GTPV1_U_PORT | 3386) {
        if let Some(gtp_type) = detect_gtp_version(payload) {
            return Some(gtp_type);
        }
    }

    None
}

/// Detect GTP version from first byte of payload
#[inline]
pub(crate) fn detect_gtp_version(payload: &[u8]) -> Option<TunnelType> {
    if payload.is_empty() {
        return None;
    }

    let version_byte = payload[0];
    match version_byte & 0xF0 {
        0x10 | 0x20 => Some(TunnelType::Gtpv1), // GTP' (versions 0, 1)
        0x30 => Some(TunnelType::Gtpv1),        // GTPv1
        0x40 => Some(TunnelType::Gtpv2),        // GTPv2
        _ => None,
    }
}

/// Detect GRE variant from the first bytes of the GRE header
///
/// Distinguishes between:
/// - PPTP: GRE version 1 (Enhanced GRE per RFC 2637)
/// - NVGRE: GRE version 0 with Key flag and TEB (0x6558) protocol
/// - Standard GRE: GRE version 0
#[inline]
pub(crate) fn detect_gre_variant(payload: &[u8]) -> TunnelType {
    if payload.len() < 4 {
        return TunnelType::Gre;
    }

    let flags_version = u16::from_be_bytes([payload[0], payload[1]]);
    let version = flags_version & 0x0007;
    let has_key = (flags_version & 0x2000) != 0;
    let protocol_type = u16::from_be_bytes([payload[2], payload[3]]);

    // Version 1 = Enhanced GRE (PPTP)
    if version == 1 {
        return TunnelType::Pptp;
    }

    // Version 0 with Key flag and TEB protocol = NVGRE
    if version == 0 && has_key && protocol_type == 0x6558 {
        return TunnelType::Nvgre;
    }

    // Default to standard GRE
    TunnelType::Gre
}

/// Score how plausibly `buf` begins with an Ethernet II or IEEE 802.3 frame:
/// - `0`: cannot be an Ethernet frame (`len < 14`, or invalid `< 0x0600` length)
/// - `1`: valid IEEE 802.3 length (`3..=1500` fitting in `len - 14`) or unknown EtherType `>= 0x0600`
/// - `2`: recognized enterprise / carrier / ICS EtherType (with inner L3 sanity for IPv4/IPv6/ARP)
///
/// Used to disambiguate EoMPLS with a 4-byte RFC 4385 Control Word (`0000...`) from EoMPLS
/// without a Control Word whose Destination MAC starts with nibble `0` (e.g. IEC 61850 GOOSE/SV
/// multicast `01:0c:cd:...`), preferring the Control Word on ties.
#[inline]
pub(crate) fn ethernet_score(buf: &[u8]) -> u8 {
    if buf.len() < 14 {
        return 0;
    }
    let type_or_len = u16::from_be_bytes([buf[12], buf[13]]);
    if type_or_len <= 1500 {
        return if type_or_len >= 3 && (type_or_len as usize) <= buf.len() - 14 {
            1
        } else {
            0
        };
    }
    if type_or_len < 0x0600 {
        return 0;
    }
    match type_or_len {
        0x0800 => {
            if buf.len() >= 34 && (buf[14] >> 4) == 4 && (5..=15).contains(&(buf[14] & 0x0F)) {
                2
            } else {
                0
            }
        }
        0x86DD => {
            if buf.len() >= 54 && (buf[14] >> 4) == 6 {
                2
            } else {
                0
            }
        }
        0x0806 | 0x8035 => {
            if buf.len() >= 42 && buf[14] == 0x00 && buf[15] == 0x01 {
                2
            } else {
                1
            }
        }
        0x8100 | 0x88A8 | 0x9100 | 0x9200 | 0x9300 // 802.1Q / 802.1ad / legacy QinQ
        | 0x8847 | 0x8848                           // MPLS unicast / multicast
        | 0x8863 | 0x8864                           // PPPoE discovery / session
        | 0x8809                                    // Slow Protocols (LACP)
        | 0x888E                                    // 802.1X EAPOL
        | 0x88CC                                    // LLDP
        | 0x88E5                                    // MACsec
        | 0x88E7                                    // IEEE 802.1ah PBB
        | 0x88F7                                    // IEEE 1588 PTP
        | 0x8909                                    // Cisco TrustSec CMD (SGT)
        | 0x8926                                    // Cisco VN-Tag (802.1BR)
        | 0x894F                                    // NSH (RFC 8300)
        | 0x88B8 | 0x88B9 | 0x88BA                  // IEC 61850 GOOSE / GSE / SV
        | 0x8892                                    // PROFINET
        | 0x88A4                                    // EtherCAT
        | 0x88E3                                    // MRP
        | 0x22F0                                    // IEEE 1722 AVTP
        | 0x9000 => 2,                              // Loopback / Configuration Test
        _ => 1,
    }
}

/// Check whether `buf` structurally resembles an Ethernet II or IEEE 802.3 frame
/// with a recognized EtherType or valid 802.3 LLC length.
#[inline]
pub(crate) fn looks_like_ethernet_frame(buf: &[u8]) -> bool {
    let score = ethernet_score(buf);
    score == 2 || (score == 1 && u16::from_be_bytes([buf[12], buf[13]]) <= 1500)
}

#[inline]
fn plausible_ipv4(d: &[u8]) -> bool {
    if d.len() < 20 || (d[0] >> 4) != 4 {
        return false;
    }
    let hdr_len = ((d[0] & 0x0F) as usize) * 4;
    let total_len = u16::from_be_bytes([d[2], d[3]]) as usize;
    hdr_len >= 20 && hdr_len <= total_len && total_len <= d.len()
}

#[inline]
fn ipv4_header_checksum_ok(hdr: &[u8]) -> bool {
    if hdr.len() >= 12 && hdr[10] == 0 && hdr[11] == 0 {
        return true;
    }
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < hdr.len() {
        sum += u16::from_be_bytes([hdr[i], hdr[i + 1]]) as u32;
        i += 2;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    (sum as u16) == 0xFFFF
}

#[inline]
fn plausible_ipv6(d: &[u8]) -> bool {
    if d.len() < 40 || (d[0] >> 4) != 6 {
        return false;
    }
    40 + (u16::from_be_bytes([d[4], d[5]]) as usize) <= d.len()
}

/// Classify and resolve the inner protocol and starting slice after an MPLS label stack (`S=1`):
/// 1. Explicit NULL bottom labels (`0` -> IPv4, `2` -> IPv6, RFC 3032)
/// 2. Associated Channel Header (`nibble == 1`, RFC 4385 / RFC 5586: `0x0021` IPv4, `0x0057` IPv6, or OAM/BFD)
/// 3. Self-consistent IPv4 / IPv6 headers
/// 4. Ethernet pseudowire with 4-byte RFC 4385 Control Word (`0000...`) vs raw Ethernet without Control Word
#[inline]
pub(crate) fn classify_mpls_inner(
    bottom_label: Option<u32>,
    payload: &[u8],
) -> (
    crate::packet::tunnel::mpls::MplsPayloadKind,
    Option<(NextLayer, &[u8])>,
) {
    use crate::packet::tunnel::mpls::{MplsAchHeader, MplsPayloadKind};

    if payload.is_empty() {
        return (MplsPayloadKind::Unknown, None);
    }

    // 1. Explicit NULL bottom labels explicitly specify the inner network protocol (RFC 3032).
    if bottom_label == Some(0) {
        return (
            MplsPayloadKind::Ipv4,
            Some((NextLayer::Network(EtherProto::IPV4), payload)),
        );
    }
    if bottom_label == Some(2) {
        return (
            MplsPayloadKind::Ipv6,
            Some((NextLayer::Network(EtherProto::IPV6), payload)),
        );
    }

    let nibble = payload[0] >> 4;

    // 2. Associated Channel Header (RFC 4385 / RFC 5586): PW VCCV or G-ACh after GAL (label 13).
    // Header format: 0001 | version(0) | reserved(0) | channel_type(16).
    if nibble == 1
        && payload.len() >= 4
        && (bottom_label == Some(13) || (payload[0] == 0x10 && payload[1] == 0x00))
    {
        let ach = [payload[0], payload[1], payload[2], payload[3]];
        let channel = u16::from_be_bytes([payload[2], payload[3]]);
        let rest = &payload[4..];
        if channel == MplsAchHeader::CHANNEL_IPV4 && (rest.len() < 20 || plausible_ipv4(rest)) {
            return (
                MplsPayloadKind::AchIpv4(ach),
                Some((NextLayer::Network(EtherProto::IPV4), rest)),
            );
        }
        if channel == MplsAchHeader::CHANNEL_IPV6 && (rest.len() < 40 || plausible_ipv6(rest)) {
            return (
                MplsPayloadKind::AchIpv6(ach),
                Some((NextLayer::Network(EtherProto::IPV6), rest)),
            );
        }
        if bottom_label == Some(13) || ethernet_score(payload) < 2 {
            return (MplsPayloadKind::Ach(ach), Some((NextLayer::Done, rest)));
        }
    }

    // 3. Self-consistent IPv4 / IPv6 headers.
    if nibble == 4 {
        if plausible_ipv4(payload) {
            let hdr_len = ((payload[0] & 0x0F) as usize) * 4;
            if ipv4_header_checksum_ok(&payload[..hdr_len]) || ethernet_score(payload) < 2 {
                return (
                    MplsPayloadKind::Ipv4,
                    Some((NextLayer::Network(EtherProto::IPV4), payload)),
                );
            }
        } else if payload.len() < 14 && (5..=15).contains(&(payload[0] & 0x0F)) {
            return (
                MplsPayloadKind::Ipv4,
                Some((NextLayer::Network(EtherProto::IPV4), payload)),
            );
        }
    }

    if nibble == 6 && (plausible_ipv6(payload) || payload.len() < 14) {
        return (
            MplsPayloadKind::Ipv6,
            Some((NextLayer::Network(EtherProto::IPV6), payload)),
        );
    }

    // 4. Ethernet pseudowire: compare Control Word + Ethernet vs Ethernet without Control Word,
    // preferring the 4-byte RFC 4385 Control Word on ties when nibble == 0.
    let without_cw = ethernet_score(payload);
    let with_cw = if nibble == 0 && payload.len() >= 4 {
        ethernet_score(&payload[4..])
    } else {
        0
    };

    if with_cw > 0 && with_cw >= without_cw {
        let cw = [payload[0], payload[1], payload[2], payload[3]];
        return (
            MplsPayloadKind::EthernetWithCw(cw),
            Some((NextLayer::Link(LinkType::Ethernet), &payload[4..])),
        );
    }

    if without_cw > 0 || (nibble == 0 && payload.len() < 14) {
        return (
            MplsPayloadKind::Ethernet,
            Some((NextLayer::Link(LinkType::Ethernet), payload)),
        );
    }

    (MplsPayloadKind::Unknown, None)
}

/// Resolve the inner protocol and starting slice after an MPLS label stack (`S=1`).
#[inline]
#[allow(dead_code)]
pub(crate) fn resolve_mpls_inner(payload: &[u8]) -> Option<(NextLayer, &[u8])> {
    classify_mpls_inner(None, payload).1
}

/// Detect next protocol after MPLS based on first nibble
#[inline]
#[allow(dead_code)]
pub(crate) fn detect_mpls_inner_protocol(payload: &[u8]) -> Option<NextLayer> {
    resolve_mpls_inner(payload).map(|(next, _)| next)
}

/// Find the upper layer protocol for an IPv6 packet by parsing extension headers
///
/// Walks through the extension header chain and returns the final next_header
/// value which indicates the transport protocol.
#[inline]
pub(crate) fn find_ipv6_upper_protocol(ipv6: &Ipv6HeaderExt<'_>) -> IpProto {
    // If there are no extension headers, the next_header is the transport protocol
    if ipv6.raw_extensions.is_empty() {
        return ipv6.next_header();
    }

    // Walk through extension headers to find the last next_header value
    let mut remaining = ipv6.raw_extensions;
    let mut current_header = ipv6.next_header();

    for _ in 0..32 {
        if remaining.len() < 2 {
            break;
        }

        let next_header = IpProto(remaining[0]);
        let ext_len = match current_header {
            // Fragment header is fixed 8 bytes (byte 1 is reserved)
            IpProto::IPV6_FRAG => 8,
            // Authentication Header (RFC 4302): length in 4-byte units, minus 2
            IpProto::AH => ((remaining[1] as usize) + 2) * 4,
            // Standard extension headers (RFC 8200): (hdr_ext_len + 1) * 8
            _ => ((remaining[1] as usize) + 1) * 8,
        };

        if remaining.len() < ext_len {
            break;
        }

        current_header = next_header;
        remaining = &remaining[ext_len..];
        if remaining.is_empty() {
            break;
        }
    }

    current_header
}

/// Check if a TCP port indicates an STT tunnel
#[inline]
pub(crate) fn is_stt_port(port: u16) -> bool {
    port == STT_PORT
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_udp_tunnel_vxlan() {
        assert!(matches!(
            detect_udp_tunnel(12345, VXLAN_PORT, &[]),
            Some(TunnelType::Vxlan)
        ));
    }

    #[test]
    fn test_detect_udp_tunnel_geneve() {
        assert!(matches!(
            detect_udp_tunnel(12345, GENEVE_PORT, &[]),
            Some(TunnelType::Geneve)
        ));
    }

    #[test]
    fn test_detect_udp_tunnel_teredo_dst() {
        assert!(matches!(
            detect_udp_tunnel(12345, TEREDO_PORT, &[]),
            Some(TunnelType::Teredo)
        ));
    }

    #[test]
    fn test_detect_udp_tunnel_teredo_src() {
        assert!(matches!(
            detect_udp_tunnel(TEREDO_PORT, 12345, &[]),
            Some(TunnelType::Teredo)
        ));
    }

    #[test]
    fn test_detect_udp_tunnel_l2tp() {
        assert!(matches!(
            detect_udp_tunnel(12345, L2TP_PORT, &[]),
            Some(TunnelType::L2tpv2)
        ));
    }

    #[test]
    fn test_detect_udp_tunnel_none() {
        assert!(detect_udp_tunnel(12345, 80, &[]).is_none());
    }

    #[test]
    fn test_detect_gtp_version_v1() {
        // GTPv1 version byte: 0x30
        assert!(matches!(
            detect_gtp_version(&[0x30]),
            Some(TunnelType::Gtpv1)
        ));
    }

    #[test]
    fn test_detect_gtp_version_v2() {
        // GTPv2 version byte: 0x40
        assert!(matches!(
            detect_gtp_version(&[0x40]),
            Some(TunnelType::Gtpv2)
        ));
    }

    #[test]
    fn test_detect_gtp_version_empty() {
        assert!(detect_gtp_version(&[]).is_none());
    }

    #[test]
    fn test_detect_gre_standard() {
        // Standard GRE: version 0, no special flags
        let gre = [0x00, 0x00, 0x08, 0x00]; // IPv4 inner
        assert!(matches!(detect_gre_variant(&gre), TunnelType::Gre));
    }

    #[test]
    fn test_detect_gre_pptp() {
        // PPTP: GRE version 1
        let gre = [0x00, 0x01, 0x88, 0x0B]; // version 1
        assert!(matches!(detect_gre_variant(&gre), TunnelType::Pptp));
    }

    #[test]
    fn test_detect_gre_nvgre() {
        // NVGRE: version 0, key flag set, TEB protocol
        let gre = [0x20, 0x00, 0x65, 0x58]; // Key flag + TEB
        assert!(matches!(detect_gre_variant(&gre), TunnelType::Nvgre));
    }

    #[test]
    fn test_detect_gre_too_short() {
        assert!(matches!(detect_gre_variant(&[0x00]), TunnelType::Gre));
    }

    #[test]
    fn test_detect_mpls_inner_ipv4() {
        // First nibble 4 = IPv4
        let payload = [0x45, 0x00, 0x00, 0x28];
        assert!(matches!(
            detect_mpls_inner_protocol(&payload),
            Some(NextLayer::Network(EtherProto::IPV4))
        ));
    }

    #[test]
    fn test_detect_mpls_inner_ipv6() {
        // First nibble 6 = IPv6
        let payload = [0x60, 0x00, 0x00, 0x00];
        assert!(matches!(
            detect_mpls_inner_protocol(&payload),
            Some(NextLayer::Network(EtherProto::IPV6))
        ));
    }

    #[test]
    fn test_detect_mpls_inner_ethernet() {
        // First nibble 0 = Ethernet
        let payload = [0x00, 0x11, 0x22, 0x33];
        assert!(matches!(
            detect_mpls_inner_protocol(&payload),
            Some(NextLayer::Link(LinkType::Ethernet))
        ));
    }

    #[test]
    fn test_detect_mpls_inner_empty() {
        assert!(detect_mpls_inner_protocol(&[]).is_none());
    }

    #[test]
    fn test_is_stt_port() {
        assert!(is_stt_port(STT_PORT));
        assert!(!is_stt_port(80));
    }
}
