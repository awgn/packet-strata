use packet_strata::packet::header::{LinkLayer, NetworkLayer, TransportLayer, TunnelLayer};
use packet_strata::packet::iter::{Header, LinkType, PacketIter};
use packet_strata::packet::tunnel::ipip::IpipType;
use packet_strata::packet::{Packet, ParseMode};

use crate::stats::{LocalStats, Stats, FLUSH_INTERVAL};
use crate::{Args, FlowTracker};
use packet_strata::metadata::PacketMetadata;

/// Process a single packet using the PacketIter iterator
///
/// This function iterates through all headers in the packet and
/// updates the appropriate counters.
#[inline(always)]
pub fn process_packet<'a, Pkt: PacketMetadata>(
    _pkt_count: u64,
    dlt: Option<u32>,
    pkt: &'a Pkt,
    local_stats: &mut LocalStats,
    stats: &Stats,
    flow_tracker: &mut FlowTracker,
    args: &Args,
) {
    if args.full_parse {
        process_full_packet(
            _pkt_count,
            dlt,
            pkt,
            local_stats,
            stats,
            flow_tracker,
            args,
        );
    } else {
        process_iterate_headers(_pkt_count, dlt, pkt, local_stats, stats, args);
    }
}

#[inline(always)]
fn record_header_stats(header: Header<'_>, local_stats: &mut LocalStats) {
    match header {
        // Link layer
        Header::Ethernet(eth) => {
            local_stats.ethernet += 1;
            if eth.has_vlan() {
                local_stats.vlan += 1;
            }
        }
        Header::Sll(_) => local_stats.sll += 1,
        Header::Sllv2(_) => local_stats.sllv2 += 1,
        Header::Null(_) => local_stats.null += 1,

        // Network layer
        Header::Ipv4(_) => local_stats.ipv4 += 1,
        Header::Ipv6(_) => local_stats.ipv6 += 1,
        Header::Arp(_) => local_stats.arp += 1,

        // Transport layer
        Header::Tcp(_) => local_stats.tcp += 1,
        Header::Udp(_) => local_stats.udp += 1,
        Header::Sctp(_) => local_stats.sctp += 1,
        Header::Icmp(_) => local_stats.icmp += 1,
        Header::Icmp6(_) => local_stats.icmpv6 += 1,

        // Tunnel protocols
        Header::Vxlan(_) => local_stats.vxlan += 1,
        Header::VxlanGpe(_) => local_stats.vxlan_gpe += 1,
        Header::Geneve(_) => local_stats.geneve += 1,
        Header::Gre(_) => local_stats.gre += 1,
        Header::Nvgre(_) => local_stats.nvgre += 1,
        Header::Mpls(_) => local_stats.mpls += 1,
        Header::Teredo(_) => local_stats.teredo += 1,
        Header::Gtpv1(_) => local_stats.gtpv1 += 1,
        Header::Gtpv2(_) => local_stats.gtpv2 += 1,
        Header::L2tpv2(_) => local_stats.l2tpv2 += 1,
        Header::L2tpv3(_) => local_stats.l2tpv3 += 1,
        Header::EtherIp(_) => local_stats.etherip += 1,
        Header::Erspan(_) => local_stats.erspan += 1,
        Header::Tzsp(_) => local_stats.tzsp += 1,
        Header::HpErm(_) => local_stats.hp_erm += 1,
        Header::Vlan(_) => local_stats.vlan += 1,
        Header::CiscoCmd(_) => local_stats.cisco_cmd += 1,
        Header::VnTag(_) => local_stats.vntag += 1,
        Header::Capwap(_) => local_stats.capwap += 1,
        Header::ArubaWlan(_) => local_stats.aruba_wlan += 1,
        Header::Gue(_) => local_stats.gue += 1,
        Header::Nsh(_) => local_stats.nsh += 1,
        Header::Srv6(_) => local_stats.srv6 += 1,
        Header::Lisp(_) => local_stats.lisp += 1,
        Header::Pbb(_) => local_stats.pbb += 1,
        Header::Stt(_) => local_stats.stt += 1,
        Header::Pptp(_) => local_stats.pptp += 1,
        Header::Pppoe(_) => local_stats.pppoe += 1,
        Header::Ppp(_) => local_stats.ppp += 1,
        Header::Ipip(tunnel) => match tunnel.tunnel_type() {
            IpipType::Ipip => local_stats.ipip += 1,
            IpipType::Sit => local_stats.sit += 1,
            IpipType::Ip4in6 => local_stats.ip4in6 += 1,
            IpipType::Ip6Tnl => local_stats.ip6tnl += 1,
        },

        // Unknown protocols
        Header::Unknown { proto, .. } => {
            use packet_strata::packet::iter::UnknownProto;
            match proto {
                UnknownProto::Ether(_) => local_stats.unknown_ether_proto += 1,
                UnknownProto::Ip(_) => local_stats.unknown_ip_proto += 1,
                UnknownProto::Tunnel(_) => local_stats.unknown_other += 1,
            }
        }
    }
}

#[inline(always)]
fn record_error_stats(e: packet_strata::packet::PacketHeaderError, local_stats: &mut LocalStats) {
    use packet_strata::packet::PacketHeaderError;
    match e {
        PacketHeaderError::TooShort(_) => local_stats.too_small += 1,
        PacketHeaderError::Invalid(_) => local_stats.invalid += 1,
        PacketHeaderError::InsufficientLength(_) => local_stats.insufficient_len += 1,
        PacketHeaderError::Other(_) => local_stats.other_errors += 1,
    }
}

#[cold]
#[inline(never)]
fn process_iterate_headers_dump<'a, Pkt: PacketMetadata>(
    pkt: &'a Pkt,
    iter: PacketIter<'a>,
    local_stats: &mut LocalStats,
) {
    println!(
        "{:>5}   {} ({} bytes)",
        local_stats.total_packets,
        pkt.timestamp(),
        pkt.data().len()
    );
    for result in iter {
        match result {
            Ok(header) => {
                println!("        {header}");
                record_header_stats(header, local_stats);
            }
            Err(e) => {
                record_error_stats(e, local_stats);
                break;
            }
        }
    }
}

#[inline(always)]
pub fn process_iterate_headers<'a, Pkt: PacketMetadata>(
    _pkt_count: u64,
    dlt: Option<u32>,
    pkt: &'a Pkt,
    local_stats: &mut LocalStats,
    stats: &Stats,
    args: &Args,
) {
    local_stats.total_packets += 1;
    local_stats.total_bytes += pkt.wire_len() as u64;

    let lt = LinkType::from_dlt_or_guess(dlt, pkt.data());

    let iter = PacketIter::new(pkt.data(), lt);

    if !args.dump_packet {
        for result in iter {
            match result {
                Ok(header) => record_header_stats(header, local_stats),
                Err(e) => {
                    record_error_stats(e, local_stats);
                    break;
                }
            }
        }
    } else {
        process_iterate_headers_dump(pkt, iter, local_stats);
    }

    // Periodic flush to shared stats
    if local_stats.should_flush(FLUSH_INTERVAL) {
        local_stats.flush(stats);
    }
}

#[cold]
#[inline(never)]
fn dump_full_packet<Meta: PacketMetadata>(total_packets: u64, meta: &Meta, packet: &Packet<'_>) {
    println!(
        "{:>5}   {} ({} bytes)",
        total_packets,
        meta.timestamp(),
        meta.data().len()
    );
    print!("{}", packet);
}

#[inline(always)]
fn record_full_packet_stats(packet: &Packet<'_>, local_stats: &mut LocalStats) {
    // Update stats for link layer
    match packet.link() {
        LinkLayer::Ethernet(eth) => {
            local_stats.ethernet += 1;
            if eth.has_vlan() {
                local_stats.vlan += 1;
            }
        }
        LinkLayer::Sll(_) => local_stats.sll += 1,
        LinkLayer::Sllv2(_) => local_stats.sllv2 += 1,
        LinkLayer::Null(_) => local_stats.null += 1,
    }

    // Update stats for ARP
    if packet.arp().is_some() {
        local_stats.arp += 1;
    }

    // Update stats for network layer
    let has_mpls_tunnel = packet
        .tunnels()
        .iter()
        .any(|t| matches!(t.tunnel, TunnelLayer::Mpls(_)));
    if let Some(network) = packet.network() {
        match network {
            NetworkLayer::Ipv4(_) => local_stats.ipv4 += 1,
            NetworkLayer::Ipv6(_) => local_stats.ipv6 += 1,
            NetworkLayer::Mpls(_) if !has_mpls_tunnel => local_stats.mpls += 1,
            NetworkLayer::Mpls(_) => {}
        }
    }

    // Update stats for transport layer
    if let Some(transport) = packet.transport() {
        match transport {
            TransportLayer::Tcp(_) => local_stats.tcp += 1,
            TransportLayer::Udp(_) => local_stats.udp += 1,
            TransportLayer::Sctp(_) => local_stats.sctp += 1,
            TransportLayer::Icmp(_) => local_stats.icmp += 1,
            TransportLayer::Icmp6(_) => local_stats.icmpv6 += 1,
        }
    }

    // Update stats for tunnel layers
    for ip_tunnel in packet.tunnels() {
        match &ip_tunnel.tunnel {
            TunnelLayer::Vxlan(_) => local_stats.vxlan += 1,
            TunnelLayer::VxlanGpe(_) => local_stats.vxlan_gpe += 1,
            TunnelLayer::Geneve(_) => local_stats.geneve += 1,
            TunnelLayer::Gre(_) => local_stats.gre += 1,
            TunnelLayer::Mpls(_) => local_stats.mpls += 1,
            TunnelLayer::Nvgre(_) => local_stats.nvgre += 1,
            TunnelLayer::Teredo(_) => local_stats.teredo += 1,
            TunnelLayer::Gtpv1(_) => local_stats.gtpv1 += 1,
            TunnelLayer::Gtpv2(_) => local_stats.gtpv2 += 1,
            TunnelLayer::L2tpv2(_) => local_stats.l2tpv2 += 1,
            TunnelLayer::L2tpv3(_) => local_stats.l2tpv3 += 1,
            TunnelLayer::EtherIp(_) => local_stats.etherip += 1,
            TunnelLayer::Erspan(_) => local_stats.erspan += 1,
            TunnelLayer::Tzsp(_) => local_stats.tzsp += 1,
            TunnelLayer::HpErm(_) => local_stats.hp_erm += 1,
            TunnelLayer::Vlan(_) => local_stats.vlan += 1,
            TunnelLayer::CiscoCmd(_) => local_stats.cisco_cmd += 1,
            TunnelLayer::VnTag(_) => local_stats.vntag += 1,
            TunnelLayer::Capwap(_) => local_stats.capwap += 1,
            TunnelLayer::ArubaWlan(_) => local_stats.aruba_wlan += 1,
            TunnelLayer::Gue(_) => local_stats.gue += 1,
            TunnelLayer::Nsh(_) => local_stats.nsh += 1,
            TunnelLayer::Srv6(_) => local_stats.srv6 += 1,
            TunnelLayer::Lisp(_) => local_stats.lisp += 1,
            TunnelLayer::Pbb(_) => local_stats.pbb += 1,
            TunnelLayer::Stt(_) => local_stats.stt += 1,
            TunnelLayer::Pptp(_) => local_stats.pptp += 1,
            TunnelLayer::Pppoe(_) => local_stats.pppoe += 1,
            TunnelLayer::Ppp(_) => local_stats.ppp += 1,
            TunnelLayer::Ipip(tunnel) => match tunnel.tunnel_type() {
                IpipType::Ipip => local_stats.ipip += 1,
                IpipType::Sit => local_stats.sit += 1,
                IpipType::Ip4in6 => local_stats.ip4in6 += 1,
                IpipType::Ip6Tnl => local_stats.ip6tnl += 1,
            },
        }
    }
}

#[inline(always)]
pub fn process_full_packet<'a, Meta: PacketMetadata>(
    _pkt_count: u64,
    dlt: Option<u32>,
    meta: &'a Meta,
    local_stats: &mut LocalStats,
    stats: &Stats,
    flow_tracker: &mut FlowTracker,
    args: &Args,
) {
    local_stats.total_packets += 1;
    local_stats.total_bytes += meta.wire_len() as u64;

    let lt = LinkType::from_dlt_or_guess(dlt, meta.data());

    if !args.flow_tracker && !args.dump_packet {
        match Packet::from_bytes(meta.data(), lt, ParseMode::Innermost) {
            Ok(packet) => record_full_packet_stats(&packet, local_stats),
            Err(e) => record_error_stats(e, local_stats),
        }
    } else {
        match Packet::from_bytes(meta.data(), lt, ParseMode::Innermost) {
            Ok(packet) => {
                if args.dump_packet {
                    dump_full_packet(local_stats.total_packets, meta, &packet);
                }

                record_full_packet_stats(&packet, local_stats);

                if args.flow_tracker {
                    match packet.network() {
                        Some(NetworkLayer::Ipv4(_)) => {
                            flow_tracker.v4.track_packet(
                                meta,
                                &packet,
                                &mut flow_tracker.vni_mapper,
                            );
                        }
                        Some(NetworkLayer::Ipv6(_)) => {
                            flow_tracker.v6.track_packet(
                                meta,
                                &packet,
                                &mut flow_tracker.vni_mapper,
                            );
                        }
                        _ => {}
                    }
                }
            }
            Err(e) => record_error_stats(e, local_stats),
        }
    }

    // Periodic flush to shared stats
    if local_stats.should_flush(FLUSH_INTERVAL) {
        local_stats.flush(stats);
    }
}
