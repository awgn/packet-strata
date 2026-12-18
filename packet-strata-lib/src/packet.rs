use smallvec::SmallVec;
use std::fmt;
use std::mem;
use thiserror::Error;
use zerocopy::{FromBytes, Immutable, KnownLayout, Ref, Unaligned};

use crate::metadata::PacketMetadata;
use crate::packet::{
    arp::{ArpHeader, ArpHeaderFull},
    detect::{
        classify_mpls_inner, detect_gre_variant, detect_udp_tunnel, is_stt_port,
        looks_like_ethernet_frame, NextLayer, TunnelType,
    },
    ether::{Ether8021qHeader, EtherHeader, EtherHeaderVlan},
    header::{LinkLayer, NetworkLayer, NetworkTunnelLayer, TransportLayer, TunnelLayer},
    icmp::IcmpHeader,
    icmp6::Icmp6Header,
    ipv4::Ipv4Header,
    ipv6::Ipv6Header,
    iter::LinkType,
    null::NullHeader,
    protocol::{EtherProto, IpProto},
    sctp::SctpHeader,
    sll::{SllHeader, Sllv2Header},
    tcp::TcpHeader,
    tunnel::{
        aruba::{aruba_wlan_bssid_index, ArubaWlanHeader, ARUBA_GRE_ETHERNET},
        capwap::{parse_ieee80211_llc_snap, CapwapHeader, CAPWAP_WBID_IEEE80211},
        cmd::CiscoCmdHeader,
        erspan::{ErspanHeader, ErspanType3Header},
        etherip::{is_etherip_header, EtherIpHeader},
        geneve::GeneveHeader,
        gre::GreHeader,
        gtpv1::Gtpv1Header,
        gtpv2::Gtpv2Header,
        gue::GueHeader,
        hp_erm::HpErmHeader,
        ipip::IpipTunnel,
        l2tp::{L2tpv2Header, L2tpv3SessionHeader},
        lisp::LispHeader,
        mpls::MplsLabelStack,
        nsh::NshHeader,
        nvgre::NvgreHeader,
        pbb::PbbHeader,
        ppp::PppHeader,
        pppoe::PppoeHeader,
        pptp::PptpGreHeader,
        srv6::{locate_srh_in_packet, Srv6FixedHeader},
        stt::SttPacket,
        teredo::TeredoPacket,
        tzsp::{tzsp_encap, TzspHeader},
        vntag::VnTagHeader,
        vxlan::{VxlanGpeHeader, VxlanHeader},
    },
    udp::UdpHeader,
};

pub mod arp;
pub mod detect;
pub mod dhcp;
pub mod ether;
pub mod header;
pub mod icmp;
pub mod icmp6;
pub mod ipv4;
pub mod ipv6;
pub mod iter;
pub mod null;
pub mod protocol;
pub mod sctp;
pub mod sll;
pub mod tcp;
pub mod tunnel;
pub mod udp;

#[derive(Debug, Clone, Error)]
pub enum PacketHeaderError {
    #[error("buffer too short for {0}")]
    TooShort(&'static str),
    #[error("invalid {0}")]
    Invalid(&'static str),
    #[error("insufficient buffer length for {0}")]
    InsufficientLength(&'static str),
    #[error("{0}")]
    Other(&'static str),
}

pub trait PacketHeader: Sized {
    const FIXED_LEN: usize = mem::size_of::<Self>();
    const NAME: &'static str;
    type InnerType;

    /// return the inner type of the header
    fn inner_type(&self) -> Self::InnerType;

    /// Returns the length of the network layer header
    /// For protocols with variable-length headers (like IPv6 with extensions),
    /// the buffer is needed to calculate the correct length
    fn total_len(&self, buf: &[u8]) -> usize {
        let _ = buf; // Suppress unused warning for implementations that don't need it
        Self::FIXED_LEN
    }

    /// check whether the network layer header is valid
    #[inline]
    fn is_valid(&self) -> bool {
        true
    }
}

pub trait HeaderParser: PacketHeader + FromBytes + KnownLayout + Immutable + Unaligned {
    /// The high-level view returned to the user.
    /// Can be `&'a Self` for fixed headers or a custom wrapper<'a> for variable ones.
    type Output<'a>
    where
        Self: 'a;

    /// Transform the raw struct and the options slice into the Output type.
    fn into_view<'a>(header: &'a Self, options: &'a [u8]) -> Self::Output<'a>;

    /// parse the network layer, ensuring validity and length
    #[inline]
    fn from_bytes<'a>(buf: &'a [u8]) -> Result<(Self::Output<'a>, &'a [u8]), PacketHeaderError> {
        // 1. Parse fixed part
        let (header_ref, rest_buf) = Ref::<_, Self>::from_prefix(buf)
            .map_err(|_| PacketHeaderError::TooShort(Self::NAME))?;

        if !header_ref.is_valid() {
            return Err(PacketHeaderError::Invalid(Self::NAME));
        }

        let header = Ref::into_ref(header_ref);

        // 3. Calculate dynamic length
        // We use the header itself to figure out how big it is
        let total_len = header.total_len(buf);

        let options_len = total_len - Self::FIXED_LEN;

        // 4. Check if we have enough bytes for the options
        if rest_buf.len() < options_len {
            return Err(PacketHeaderError::TooShort(Self::NAME));
        }

        // 5. Split options and payload
        let (options, payload) = rest_buf.split_at(options_len);

        // 6. Construct the specific view using the hook
        let view = Self::into_view(header, options);

        Ok((view, payload))
    }
}

/// Maximum number of tunnel layers stored inline (without heap allocation)
const MAX_INLINE_TUNNELS: usize = 2;

/// Parse mode for packet parsing
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ParseMode {
    /// Keep outermost headers only. Tunnels are ignored and treated as payload.
    /// The tunnel vector will be empty.
    #[default]
    Outermost,
    /// Parse through tunnels and keep innermost headers.
    /// Tunnel headers are accumulated in the tunnel vector.
    /// Network and transport layers are overwritten with inner packet headers.
    Innermost,
}

/// Result from network layer parsing
enum NetworkResult<'a> {
    Network(NetworkLayer<'a>, NextLayer, &'a [u8]),
    Arp(ArpHeaderFull<'a>, &'a [u8]),
    Tunnel(NextLayer, &'a [u8]),
    IpipTunnel(IpipTunnel<'a>, NextLayer, &'a [u8]),
    Mpls(MplsLabelStack<'a>, NextLayer, &'a [u8]),
    Done(&'a [u8]),
}

/// Result from transport layer parsing
enum TransportResult<'a> {
    Transport(TransportLayer<'a>, NextLayer, &'a [u8]),
    Icmp(&'a IcmpHeader, &'a [u8]),
    Icmp6(&'a Icmp6Header, &'a [u8]),
    Tunnel(NextLayer, &'a [u8]),
    Done(&'a [u8]),
}

#[derive(Debug, Clone)]
pub struct Packet<'a> {
    link: LinkLayer<'a>,
    arp: Option<ArpHeaderFull<'a>>,
    network: Option<NetworkLayer<'a>>,
    transport: Option<TransportLayer<'a>>,
    tunnel: SmallVec<[NetworkTunnelLayer<'a>; MAX_INLINE_TUNNELS]>,
    data: &'a [u8],
}

impl<'a> Packet<'a> {
    /// Parse a packet from raw bytes using the specified link type and parse mode.\n    ///
    /// This method directly parses all protocol layers without using an iterator,
    /// collecting them into a structured `Packet`.
    ///
    /// # Arguments
    ///
    /// * `buf` - The raw packet bytes
    /// * `link_type` - The link layer type of the packet
    /// * `mode` - Parse mode: `Outermost` ignores tunnels, `Innermost` parses through them
    #[inline(always)]
    pub fn from_bytes(
        buf: &'a [u8],
        link_type: LinkType,
        mode: ParseMode,
    ) -> Result<Self, PacketHeaderError> {
        let (link, ether_proto, remaining) = Self::parse_link_proto(buf, link_type)?;

        if ether_proto == EtherProto::IPV4 {
            let (ipv4, rest) = Ipv4Header::from_bytes(remaining)?;
            if ipv4.is_fragmenting() {
                let net = NetworkLayer::Ipv4(ipv4);
                let payload = Self::clamp_to_ip_length(&net, rest, rest);
                return Ok(Packet {
                    link,
                    arp: None,
                    network: Some(net),
                    transport: None,
                    tunnel: SmallVec::new(),
                    data: payload,
                });
            }
            let proto = ipv4.protocol();
            if proto != IpProto::IP_ENCAP && proto != IpProto::IPV6 {
                return Self::parse_transport_fast(
                    link,
                    NetworkLayer::Ipv4(ipv4),
                    proto,
                    rest,
                    mode,
                );
            }
            if mode == ParseMode::Outermost {
                return Ok(Packet {
                    link,
                    arp: None,
                    network: None,
                    transport: None,
                    tunnel: SmallVec::new(),
                    data: rest,
                });
            }
            return Self::from_bytes_tunnel(
                link,
                None,
                None,
                NextLayer::Network(EtherProto::IPV4),
                remaining,
                mode,
            );
        }

        Self::from_bytes_non_ipv4(link, ether_proto, remaining, mode)
    }

    /// Bounds a payload slice to the length the IP header declares.
    ///
    /// A capture buffer holds whatever the link layer delivered: Ethernet pads every
    /// frame shorter than 60 bytes, so a bare ACK or SYN/ACK arrives with a few
    /// trailing bytes that belong to no protocol at all. Handing them to the upper
    /// layers as payload makes a 0-byte segment look like a 2-byte one, which is
    /// enough to derail anything that inspects the first bytes: the HTTP classifier
    /// gave up on a SYN/ACK's padding and was already offloaded when the real
    /// request arrived.
    ///
    /// `remaining` is the IP payload the transport header was parsed from and `rest`
    /// the bytes after it, so their difference is the header length already consumed.
    /// A zero or sub-header declared length (segmentation offload, malformed packet)
    /// leaves the slice untouched rather than inventing a length.
    #[inline(always)]
    pub(crate) fn clamp_to_ip_length<'b>(
        net: &NetworkLayer<'_>,
        remaining: &[u8],
        rest: &'b [u8],
    ) -> &'b [u8] {
        let declared = match net {
            NetworkLayer::Ipv4(ipv4) => {
                let header_len = ipv4.header.ihl() as usize * 4;
                let total = ipv4.header.total_length();
                if total < header_len {
                    return rest;
                }
                total - header_len
            }
            NetworkLayer::Ipv6(ipv6) => {
                let payload_len = ipv6.header.payload_length();
                if payload_len == 0 {
                    return rest;
                }
                payload_len.saturating_sub(ipv6.raw_extensions.len())
            }
            _ => return rest,
        };
        let consumed = remaining.len().saturating_sub(rest.len());
        &rest[..rest.len().min(declared.saturating_sub(consumed))]
    }

    #[inline(always)]
    fn parse_transport_fast(
        link: LinkLayer<'a>,
        net: NetworkLayer<'a>,
        ip_proto: IpProto,
        remaining: &'a [u8],
        mode: ParseMode,
    ) -> Result<Self, PacketHeaderError> {
        if ip_proto == IpProto::TCP {
            let (tcp, rest) = TcpHeader::from_bytes(remaining)?;
            if mode != ParseMode::Outermost
                && (is_stt_port(tcp.dst_port()) || is_stt_port(tcp.src_port()))
                && SttPacket::parse(remaining).is_some()
            {
                return Self::from_bytes_tunnel(
                    link,
                    Some(net),
                    Some(TransportLayer::Tcp(tcp)),
                    NextLayer::Tunnel(TunnelType::Stt),
                    remaining,
                    mode,
                );
            }
            let payload = Self::clamp_to_ip_length(&net, remaining, rest);
            return Ok(Packet {
                link,
                arp: None,
                network: Some(net),
                transport: Some(TransportLayer::Tcp(tcp)),
                tunnel: SmallVec::new(),
                data: payload,
            });
        }

        if ip_proto == IpProto::SCTP {
            let (sctp, rest) = SctpHeader::from_bytes(remaining)?;
            let payload = Self::clamp_to_ip_length(&net, remaining, rest);
            return Ok(Packet {
                link,
                arp: None,
                network: Some(net),
                transport: Some(TransportLayer::Sctp(sctp)),
                tunnel: SmallVec::new(),
                data: payload,
            });
        }

        if ip_proto == IpProto::UDP {
            let (udp, rest) = UdpHeader::from_bytes(remaining)?;
            if mode != ParseMode::Outermost {
                if let Some(tunnel_type) = detect_udp_tunnel(udp.src_port(), udp.dst_port(), rest) {
                    return Self::from_bytes_tunnel(
                        link,
                        Some(net),
                        Some(TransportLayer::Udp(udp)),
                        NextLayer::Tunnel(tunnel_type),
                        rest,
                        mode,
                    );
                }
            }
            let payload = Self::clamp_to_ip_length(&net, remaining, rest);
            return Ok(Packet {
                link,
                arp: None,
                network: Some(net),
                transport: Some(TransportLayer::Udp(udp)),
                tunnel: SmallVec::new(),
                data: payload,
            });
        }

        if ip_proto == IpProto::ICMP {
            let (icmp, rest) = IcmpHeader::from_bytes(remaining)?;
            let payload = Self::clamp_to_ip_length(&net, remaining, rest);
            return Ok(Packet {
                link,
                arp: None,
                network: Some(net),
                transport: Some(TransportLayer::Icmp(icmp)),
                tunnel: SmallVec::new(),
                data: payload,
            });
        }

        if ip_proto == IpProto::IPV6_ICMP {
            let (icmp6, rest) = Icmp6Header::from_bytes(remaining)?;
            let payload = Self::clamp_to_ip_length(&net, remaining, rest);
            return Ok(Packet {
                link,
                arp: None,
                network: Some(net),
                transport: Some(TransportLayer::Icmp6(icmp6)),
                tunnel: SmallVec::new(),
                data: payload,
            });
        }

        if mode != ParseMode::Outermost {
            if ip_proto == IpProto::GRE {
                let tunnel_type = detect_gre_variant(remaining);
                return Self::from_bytes_tunnel(
                    link,
                    Some(net),
                    None,
                    NextLayer::Tunnel(tunnel_type),
                    remaining,
                    mode,
                );
            }
            if ip_proto == IpProto::L2TP {
                return Self::from_bytes_tunnel(
                    link,
                    Some(net),
                    None,
                    NextLayer::Tunnel(TunnelType::L2tpv3),
                    remaining,
                    mode,
                );
            }
            if ip_proto == IpProto::MPLS_IN_IP {
                return Self::from_bytes_tunnel(
                    link,
                    Some(net),
                    None,
                    NextLayer::Tunnel(TunnelType::Mpls),
                    remaining,
                    mode,
                );
            }
            if ip_proto == IpProto::ETHERNET && remaining.len() >= 14 {
                return Self::from_bytes_tunnel(
                    link,
                    Some(net),
                    None,
                    NextLayer::Tunnel(TunnelType::Srv6Red),
                    remaining,
                    mode,
                );
            }
            if ip_proto == IpProto::ETHERIP && is_etherip_header(remaining) {
                return Self::from_bytes_tunnel(
                    link,
                    Some(net),
                    None,
                    NextLayer::Tunnel(TunnelType::EtherIp),
                    remaining,
                    mode,
                );
            }
        }

        let payload = Self::clamp_to_ip_length(&net, remaining, remaining);
        Ok(Packet {
            link,
            arp: None,
            network: Some(net),
            transport: None,
            tunnel: SmallVec::new(),
            data: payload,
        })
    }

    #[inline(always)]
    fn from_bytes_non_ipv4(
        link: LinkLayer<'a>,
        ether_proto: EtherProto,
        remaining: &'a [u8],
        mode: ParseMode,
    ) -> Result<Self, PacketHeaderError> {
        match ether_proto {
            EtherProto::IPV6 => {
                let (ipv6, rest) = Ipv6Header::from_bytes(remaining)?;
                if ipv6.is_fragmenting() {
                    let net = NetworkLayer::Ipv6(ipv6);
                    let payload = Self::clamp_to_ip_length(&net, rest, rest);
                    return Ok(Packet {
                        link,
                        arp: None,
                        network: Some(net),
                        transport: None,
                        tunnel: SmallVec::new(),
                        data: payload,
                    });
                }
                let next_proto = ipv6.upper_protocol();
                let has_srh = locate_srh_in_packet(remaining, &ipv6).is_some();
                if !has_srh
                    && next_proto != IpProto::IP_ENCAP
                    && next_proto != IpProto::IPV6
                    && next_proto != IpProto::ETHERNET
                {
                    return Self::parse_transport_fast(
                        link,
                        NetworkLayer::Ipv6(ipv6),
                        next_proto,
                        rest,
                        mode,
                    );
                }
                if mode == ParseMode::Outermost {
                    return Ok(Packet {
                        link,
                        arp: None,
                        network: if has_srh || next_proto == IpProto::ETHERNET {
                            Some(NetworkLayer::Ipv6(ipv6))
                        } else {
                            None
                        },
                        transport: None,
                        tunnel: SmallVec::new(),
                        data: rest,
                    });
                }
                Self::from_bytes_tunnel(
                    link,
                    None,
                    None,
                    NextLayer::Network(EtherProto::IPV6),
                    remaining,
                    mode,
                )
            }
            EtherProto::ARP => {
                let (arp, rest) = ArpHeader::from_bytes(remaining)?;
                Ok(Packet {
                    link,
                    arp: Some(arp),
                    network: None,
                    transport: None,
                    tunnel: SmallVec::new(),
                    data: rest,
                })
            }
            EtherProto::MPLS_UC
            | EtherProto::MPLS_MC
            | EtherProto::TEB
            | EtherProto::VLAN_8021Q
            | EtherProto::VLAN_8021AH
            | EtherProto::VLAN_8021AD
            | EtherProto::QINQ1
            | EtherProto::QINQ2
            | EtherProto::QINQ3
            | EtherProto::CISCO_CMD
            | EtherProto::VNTAG
            | EtherProto::NSH
            | EtherProto::PPP_DISC
            | EtherProto::PPP_SES
            | EtherProto::PPP
            | EtherProto::WAN_PPP
            | EtherProto::PPP_MP => Self::from_bytes_tunnel(
                link,
                None,
                None,
                NextLayer::Network(ether_proto),
                remaining,
                mode,
            ),
            _ => Ok(Packet {
                link,
                arp: None,
                network: None,
                transport: None,
                tunnel: SmallVec::new(),
                data: remaining,
            }),
        }
    }

    #[cold]
    #[inline(never)]
    fn from_bytes_tunnel(
        mut link: LinkLayer<'a>,
        mut network: Option<NetworkLayer<'a>>,
        mut transport: Option<TransportLayer<'a>>,
        mut next_layer: NextLayer,
        mut remaining: &'a [u8],
        mode: ParseMode,
    ) -> Result<Self, PacketHeaderError> {
        let mut arp: Option<ArpHeaderFull<'a>> = None;
        let mut tunnel: SmallVec<[NetworkTunnelLayer<'a>; MAX_INLINE_TUNNELS]> = SmallVec::new();
        let mut outer_ip_for_tunnel: Option<NetworkLayer<'a>> = network.clone();

        loop {
            match next_layer {
                NextLayer::Link(lt) => {
                    let (link_layer, next_proto, rest) = Self::parse_link_proto(remaining, lt)?;
                    link = link_layer;
                    next_layer = NextLayer::Network(next_proto);
                    remaining = rest;
                }
                NextLayer::Network(ether_proto) => {
                    match Self::parse_network(remaining, ether_proto)? {
                        NetworkResult::Network(net, next, rest) => {
                            network = Some(net.clone());
                            transport = None;
                            outer_ip_for_tunnel = Some(net);
                            next_layer = next;
                            remaining = rest;
                        }
                        NetworkResult::Arp(a, rest) => {
                            arp = Some(a);
                            next_layer = NextLayer::Done;
                            remaining = rest;
                        }
                        NetworkResult::Tunnel(next, rest) => {
                            // In Outermost mode, treat tunnel as end of parsing
                            if mode == ParseMode::Outermost {
                                next_layer = NextLayer::Done;
                                remaining = rest;
                            } else {
                                next_layer = next;
                                remaining = rest;
                            }
                        }
                        NetworkResult::IpipTunnel(tun, next, rest) => {
                            // In Outermost mode, don't enter the tunnel
                            if mode == ParseMode::Outermost {
                                // Store the outer IP header as network layer
                                // The tunnel's outer header is the network layer
                                next_layer = NextLayer::Done;
                                remaining = rest;
                            } else {
                                // IPIP tunnel already contains outer IP, wrap in IpTunnelLayer
                                tunnel.push(NetworkTunnelLayer::new_l2(TunnelLayer::Ipip(tun)));
                                // Reset outer IP since we consumed it
                                outer_ip_for_tunnel = None;
                                next_layer = next;
                                remaining = rest;
                            }
                        }
                        NetworkResult::Mpls(mpls, next, rest) => {
                            // In Outermost mode, stop after MPLS and keep it as network layer
                            if mode == ParseMode::Outermost {
                                network = Some(NetworkLayer::Mpls(mpls));
                                next_layer = NextLayer::Done;
                            } else {
                                let mpls_tunnel = if let Some(outer) = outer_ip_for_tunnel.take() {
                                    NetworkTunnelLayer::new(outer, TunnelLayer::Mpls(mpls.clone()))
                                } else {
                                    NetworkTunnelLayer::new_l2(TunnelLayer::Mpls(mpls.clone()))
                                };
                                tunnel.push(mpls_tunnel);
                                if matches!(next, NextLayer::Done) {
                                    network = Some(NetworkLayer::Mpls(mpls));
                                } else {
                                    network = None;
                                    transport = None;
                                }
                                next_layer = next;
                            }
                            remaining = rest;
                        }
                        NetworkResult::Done(rest) => {
                            next_layer = NextLayer::Done;
                            remaining = rest;
                        }
                    }
                }
                NextLayer::Transport(ip_proto) => {
                    match Self::parse_transport(remaining, ip_proto, mode)? {
                        TransportResult::Transport(t, next, rest) => {
                            let clamped = match (&network, &next) {
                                (Some(net), NextLayer::Done) => {
                                    Self::clamp_to_ip_length(net, remaining, rest)
                                }
                                _ => rest,
                            };
                            transport = Some(t);
                            next_layer = next;
                            remaining = clamped;
                        }
                        TransportResult::Icmp(icmp, rest) => {
                            let clamped = match &network {
                                Some(net) => Self::clamp_to_ip_length(net, remaining, rest),
                                None => rest,
                            };
                            transport = Some(TransportLayer::Icmp(icmp));
                            next_layer = NextLayer::Done;
                            remaining = clamped;
                        }
                        TransportResult::Icmp6(icmp6, rest) => {
                            let clamped = match &network {
                                Some(net) => Self::clamp_to_ip_length(net, remaining, rest),
                                None => rest,
                            };
                            transport = Some(TransportLayer::Icmp6(icmp6));
                            next_layer = NextLayer::Done;
                            remaining = clamped;
                        }
                        TransportResult::Tunnel(next, rest) => {
                            // Keep outer_ip_for_tunnel for the upcoming tunnel parsing
                            next_layer = next;
                            remaining = rest;
                        }
                        TransportResult::Done(rest) => {
                            let clamped = match &network {
                                Some(net) => Self::clamp_to_ip_length(net, remaining, rest),
                                None => rest,
                            };
                            next_layer = NextLayer::Done;
                            remaining = clamped;
                        }
                    }
                }
                NextLayer::Tunnel(tunnel_type) => {
                    let (tun, next, rest) = Self::parse_tunnel(remaining, tunnel_type)?;

                    // Wrap tunnel with outer IP (if available). Keep `outer_ip_for_tunnel`
                    // alive when chaining directly into another tunnel header under the same
                    // outer IP (e.g., GRE -> ERSPAN).
                    let ip_tunnel = if matches!(next, NextLayer::Tunnel(_)) {
                        if let Some(ref outer) = outer_ip_for_tunnel {
                            NetworkTunnelLayer::new(outer.clone(), tun)
                        } else {
                            NetworkTunnelLayer::new_l2(tun)
                        }
                    } else if let Some(outer) = outer_ip_for_tunnel.take() {
                        NetworkTunnelLayer::new(outer, tun)
                    } else {
                        // Layer 2 tunnel (e.g., PBB) without IP encapsulation
                        NetworkTunnelLayer::new_l2(tun)
                    };

                    tunnel.push(ip_tunnel);

                    // If we're continuing to parse an inner packet, reset network/transport tracking
                    // (keep outer network when inline SRv6 H.Insert transitions to L4 Transport).
                    if !matches!(next, NextLayer::Transport(_)) {
                        network = None;
                        transport = None;
                    }

                    next_layer = next;
                    remaining = rest;
                }
                NextLayer::Done => break,
            }
        }

        Ok(Packet {
            link,
            arp,
            network,
            transport,
            tunnel,
            data: remaining,
        })
    }

    /// Parse link layer
    #[inline(always)]
    fn parse_link_proto(
        buf: &'a [u8],
        link_type: LinkType,
    ) -> Result<(LinkLayer<'a>, EtherProto, &'a [u8]), PacketHeaderError> {
        if link_type == LinkType::Ethernet {
            let (eth, rest) = EtherHeader::from_bytes(buf)?;
            let next_proto = eth.inner_type();
            return Ok((LinkLayer::Ethernet(eth), next_proto, rest));
        }

        match link_type {
            LinkType::Ethernet => unreachable!(),
            LinkType::Sll => {
                let (sll, rest) = SllHeader::from_bytes(buf)?;
                let next_proto = sll.protocol();
                Ok((LinkLayer::Sll(sll), next_proto, rest))
            }
            LinkType::Sllv2 => {
                let (sll, rest) = Sllv2Header::from_bytes(buf)?;
                let next_proto = sll.protocol();
                Ok((LinkLayer::Sllv2(sll), next_proto, rest))
            }
            LinkType::Null => {
                let (null, rest) = NullHeader::from_bytes(buf)?;
                let next_proto = null.protocol();
                Ok((LinkLayer::Null(null), next_proto, rest))
            }
            LinkType::RawIpv4 => {
                if buf.first().is_some_and(|b| (b >> 4) == 6) {
                    Ok((
                        LinkLayer::Ethernet(EtherHeaderVlan::Standard(&EtherHeader::RAW_IPV6)),
                        EtherProto::IPV6,
                        buf,
                    ))
                } else {
                    Ok((
                        LinkLayer::Ethernet(EtherHeaderVlan::Standard(&EtherHeader::RAW_IPV4)),
                        EtherProto::IPV4,
                        buf,
                    ))
                }
            }
            LinkType::RawIpv6 => {
                if buf.first().is_some_and(|b| (b >> 4) == 4) {
                    Ok((
                        LinkLayer::Ethernet(EtherHeaderVlan::Standard(&EtherHeader::RAW_IPV4)),
                        EtherProto::IPV4,
                        buf,
                    ))
                } else {
                    Ok((
                        LinkLayer::Ethernet(EtherHeaderVlan::Standard(&EtherHeader::RAW_IPV6)),
                        EtherProto::IPV6,
                        buf,
                    ))
                }
            }
        }
    }

    /// Parse network layer
    #[inline]
    fn parse_network(
        buf: &'a [u8],
        ether_proto: EtherProto,
    ) -> Result<NetworkResult<'a>, PacketHeaderError> {
        match ether_proto {
            EtherProto::IPV4 => {
                let (ipv4, rest) = Ipv4Header::from_bytes(buf)?;
                if ipv4.is_fragmenting() {
                    let net = NetworkLayer::Ipv4(ipv4);
                    let clamped = Self::clamp_to_ip_length(&net, rest, rest);
                    return Ok(NetworkResult::Network(net, NextLayer::Done, clamped));
                }
                let proto = ipv4.protocol();

                if proto == IpProto::IP_ENCAP {
                    // IPv4-in-IPv4 tunnel
                    Ok(NetworkResult::IpipTunnel(
                        IpipTunnel::ipip(ipv4),
                        NextLayer::Network(EtherProto::IPV4),
                        rest,
                    ))
                } else if proto == IpProto::IPV6 {
                    // IPv6-in-IPv4 (SIT) tunnel
                    Ok(NetworkResult::IpipTunnel(
                        IpipTunnel::sit(ipv4),
                        NextLayer::Network(EtherProto::IPV6),
                        rest,
                    ))
                } else {
                    Ok(NetworkResult::Network(
                        NetworkLayer::Ipv4(ipv4),
                        NextLayer::Transport(proto),
                        rest,
                    ))
                }
            }
            EtherProto::IPV6 => {
                let (ipv6, rest) = Ipv6Header::from_bytes(buf)?;
                if ipv6.is_fragmenting() {
                    let net = NetworkLayer::Ipv6(ipv6);
                    let clamped = Self::clamp_to_ip_length(&net, rest, rest);
                    return Ok(NetworkResult::Network(net, NextLayer::Done, clamped));
                }
                let next_proto = ipv6.upper_protocol();
                if let Some((srh_buf, skip_after_srh)) = locate_srh_in_packet(buf, &ipv6) {
                    return Ok(NetworkResult::Network(
                        NetworkLayer::Ipv6(ipv6),
                        NextLayer::Tunnel(TunnelType::Srv6 {
                            skip_after_srh,
                            upper_proto: next_proto,
                        }),
                        srh_buf,
                    ));
                }

                if next_proto == IpProto::IP_ENCAP {
                    // IPv4-in-IPv6 (IP4in6) tunnel
                    Ok(NetworkResult::IpipTunnel(
                        IpipTunnel::ip4in6(ipv6),
                        NextLayer::Network(EtherProto::IPV4),
                        rest,
                    ))
                } else if next_proto == IpProto::IPV6 {
                    // IPv6-in-IPv6 (IP6Tnl) tunnel
                    Ok(NetworkResult::IpipTunnel(
                        IpipTunnel::ip6tnl(ipv6),
                        NextLayer::Network(EtherProto::IPV6),
                        rest,
                    ))
                } else {
                    Ok(NetworkResult::Network(
                        NetworkLayer::Ipv6(ipv6),
                        NextLayer::Transport(next_proto),
                        rest,
                    ))
                }
            }
            EtherProto::ARP => {
                let (arp, rest) = ArpHeader::from_bytes(buf)?;
                Ok(NetworkResult::Arp(arp, rest))
            }
            EtherProto::MPLS_UC | EtherProto::MPLS_MC => {
                // Parse MPLS directly here since it goes into NetworkLayer
                match MplsLabelStack::parse(buf) {
                    Some((mpls_stack, payload)) => {
                        let (kind, resolved) =
                            classify_mpls_inner(mpls_stack.bottom_label_value(), payload);
                        let mpls_stack = mpls_stack.with_payload_kind(kind);
                        let (next, inner) = resolved.unwrap_or((NextLayer::Done, payload));
                        Ok(NetworkResult::Mpls(mpls_stack, next, inner))
                    }
                    None => Err(PacketHeaderError::TooShort("MPLS")),
                }
            }
            EtherProto::TEB => {
                // Transparent Ethernet Bridging - inner Ethernet frame
                Ok(NetworkResult::Tunnel(
                    NextLayer::Link(LinkType::Ethernet),
                    buf,
                ))
            }
            EtherProto::VLAN_8021AH => Ok(NetworkResult::Tunnel(
                NextLayer::Tunnel(TunnelType::Pbb(ether_proto)),
                buf,
            )),
            EtherProto::VLAN_8021AD if buf.get(2..4) == Some(&[0x88, 0xE7]) => {
                Ok(NetworkResult::Tunnel(
                    NextLayer::Tunnel(TunnelType::Pbb(ether_proto)),
                    buf,
                ))
            }
            EtherProto::VLAN_8021Q
            | EtherProto::VLAN_8021AD
            | EtherProto::QINQ1
            | EtherProto::QINQ2
            | EtherProto::QINQ3 => Ok(NetworkResult::Tunnel(
                NextLayer::Tunnel(TunnelType::Vlan),
                buf,
            )),
            EtherProto::CISCO_CMD => Ok(NetworkResult::Tunnel(
                NextLayer::Tunnel(TunnelType::CiscoCmd),
                buf,
            )),
            EtherProto::VNTAG => Ok(NetworkResult::Tunnel(
                NextLayer::Tunnel(TunnelType::VnTag),
                buf,
            )),
            EtherProto::NSH => Ok(NetworkResult::Tunnel(
                NextLayer::Tunnel(TunnelType::Nsh),
                buf,
            )),
            EtherProto::PPP_DISC | EtherProto::PPP_SES => {
                // PPPoE Discovery (0x8863) or Session (0x8864)
                Ok(NetworkResult::Tunnel(
                    NextLayer::Tunnel(TunnelType::Pppoe),
                    buf,
                ))
            }
            EtherProto::PPP | EtherProto::WAN_PPP | EtherProto::PPP_MP => {
                // PPP encapsulation (0x880B, 0x0007, 0x0008)
                Ok(NetworkResult::Tunnel(
                    NextLayer::Tunnel(TunnelType::Ppp),
                    buf,
                ))
            }
            EtherProto::ERSPAN => {
                let tt = if buf.first().is_some_and(|b| (b >> 4) == 1) {
                    TunnelType::ErspanII
                } else {
                    TunnelType::ErspanI
                };
                Ok(NetworkResult::Tunnel(NextLayer::Tunnel(tt), buf))
            }
            EtherProto::ERSPAN_III => Ok(NetworkResult::Tunnel(
                NextLayer::Tunnel(TunnelType::ErspanIII),
                buf,
            )),
            _ => {
                // Unknown network protocol - stop parsing
                Ok(NetworkResult::Done(buf))
            }
        }
    }

    /// Parse transport layer
    #[inline]
    fn parse_transport(
        buf: &'a [u8],
        ip_proto: IpProto,
        mode: ParseMode,
    ) -> Result<TransportResult<'a>, PacketHeaderError> {
        match ip_proto {
            IpProto::TCP => {
                let (tcp, rest) = TcpHeader::from_bytes(buf)?;

                // In Outermost mode, don't detect tunnels
                if mode == ParseMode::Outermost {
                    return Ok(TransportResult::Transport(
                        TransportLayer::Tcp(tcp),
                        NextLayer::Done,
                        rest,
                    ));
                }

                let src_port = tcp.src_port();
                let dst_port = tcp.dst_port();

                // Check for STT tunnel (TCP port 7471)
                if (is_stt_port(dst_port) || is_stt_port(src_port))
                    && SttPacket::parse(buf).is_some()
                {
                    Ok(TransportResult::Transport(
                        TransportLayer::Tcp(tcp),
                        NextLayer::Tunnel(TunnelType::Stt),
                        buf,
                    ))
                } else {
                    Ok(TransportResult::Transport(
                        TransportLayer::Tcp(tcp),
                        NextLayer::Done,
                        rest,
                    ))
                }
            }
            IpProto::UDP => {
                let (udp, rest) = UdpHeader::from_bytes(buf)?;

                // In Outermost mode, don't detect tunnels
                if mode == ParseMode::Outermost {
                    return Ok(TransportResult::Transport(
                        TransportLayer::Udp(udp),
                        NextLayer::Done,
                        rest,
                    ));
                }

                let src_port = udp.src_port();
                let dst_port = udp.dst_port();

                // Check for tunnel protocols based on UDP ports
                if let Some(tunnel_type) = detect_udp_tunnel(src_port, dst_port, rest) {
                    Ok(TransportResult::Transport(
                        TransportLayer::Udp(udp),
                        NextLayer::Tunnel(tunnel_type),
                        rest,
                    ))
                } else {
                    Ok(TransportResult::Transport(
                        TransportLayer::Udp(udp),
                        NextLayer::Done,
                        rest,
                    ))
                }
            }
            IpProto::SCTP => {
                let (sctp, rest) = SctpHeader::from_bytes(buf)?;
                Ok(TransportResult::Transport(
                    TransportLayer::Sctp(sctp),
                    NextLayer::Done,
                    rest,
                ))
            }
            IpProto::ICMP => {
                let (icmp, rest) = IcmpHeader::from_bytes(buf)?;
                Ok(TransportResult::Icmp(icmp, rest))
            }
            IpProto::IPV6_ICMP => {
                let (icmp6, rest) = Icmp6Header::from_bytes(buf)?;
                Ok(TransportResult::Icmp6(icmp6, rest))
            }
            IpProto::GRE => {
                // In Outermost mode, treat GRE as end of parsing
                if mode == ParseMode::Outermost {
                    return Ok(TransportResult::Done(buf));
                }
                let tunnel_type = detect_gre_variant(buf);
                Ok(TransportResult::Tunnel(NextLayer::Tunnel(tunnel_type), buf))
            }
            IpProto::L2TP => {
                // In Outermost mode, treat L2TP as end of parsing
                if mode == ParseMode::Outermost {
                    return Ok(TransportResult::Done(buf));
                }
                // L2TPv3 over IP (protocol 115)
                Ok(TransportResult::Tunnel(
                    NextLayer::Tunnel(TunnelType::L2tpv3),
                    buf,
                ))
            }
            IpProto::MPLS_IN_IP => {
                // MPLS-in-IP (RFC 4023, protocol 137)
                if mode == ParseMode::Outermost {
                    return Ok(TransportResult::Done(buf));
                }
                Ok(TransportResult::Tunnel(
                    NextLayer::Tunnel(TunnelType::Mpls),
                    buf,
                ))
            }
            IpProto::ETHERIP => {
                // In Outermost mode, treat EtherIP as end of parsing
                if mode == ParseMode::Outermost {
                    return Ok(TransportResult::Done(buf));
                }
                // EtherIP (protocol 97): an Ethernet frame follows a 2-byte header.
                // Any other header value is left as payload of the outer IP layer.
                if !is_etherip_header(buf) {
                    return Ok(TransportResult::Done(buf));
                }
                Ok(TransportResult::Tunnel(
                    NextLayer::Tunnel(TunnelType::EtherIp),
                    buf,
                ))
            }
            IpProto::ETHERNET => {
                if mode == ParseMode::Outermost || buf.len() < 14 {
                    return Ok(TransportResult::Done(buf));
                }
                Ok(TransportResult::Tunnel(
                    NextLayer::Tunnel(TunnelType::Srv6Red),
                    buf,
                ))
            }
            IpProto::IPV6_NONXT => {
                // No next header - we're done
                Ok(TransportResult::Done(buf))
            }
            _ => {
                // Unknown transport protocol - stop parsing
                Ok(TransportResult::Done(buf))
            }
        }
    }

    /// Parse tunnel layer
    #[inline]
    fn parse_tunnel(
        buf: &'a [u8],
        tunnel_type: TunnelType,
    ) -> Result<(TunnelLayer<'a>, NextLayer, &'a [u8]), PacketHeaderError> {
        match tunnel_type {
            TunnelType::Vxlan => {
                let (vxlan, rest) = VxlanHeader::from_bytes(buf)?;
                Ok((
                    TunnelLayer::Vxlan(vxlan),
                    NextLayer::Link(LinkType::Ethernet),
                    rest,
                ))
            }
            TunnelType::VxlanGpe => {
                let (gpe, rest) = VxlanGpeHeader::from_bytes(buf)?;
                let next = if gpe.is_oam() || rest.is_empty() {
                    NextLayer::Done
                } else {
                    match gpe.inner_ether_proto() {
                        Some(EtherProto::TEB) => NextLayer::Link(LinkType::Ethernet),
                        Some(proto) => NextLayer::Network(proto),
                        None => NextLayer::Done,
                    }
                };
                Ok((TunnelLayer::VxlanGpe(gpe), next, rest))
            }
            TunnelType::Geneve => {
                let (geneve, rest) = GeneveHeader::from_bytes(buf)?;
                let inner_proto = geneve.protocol_type();
                Ok((
                    TunnelLayer::Geneve(geneve),
                    NextLayer::Network(inner_proto),
                    rest,
                ))
            }
            TunnelType::Gre => {
                let (gre, rest) = GreHeader::from_bytes(buf)?;
                let inner_proto = gre.protocol_type();
                let next = if rest.is_empty() {
                    NextLayer::Done
                } else if inner_proto == EtherProto::TEB {
                    NextLayer::Link(LinkType::Ethernet)
                } else if inner_proto == EtherProto::ERSPAN {
                    if gre.has_sequence() {
                        NextLayer::Tunnel(TunnelType::ErspanII)
                    } else {
                        NextLayer::Tunnel(TunnelType::ErspanI)
                    }
                } else if inner_proto == EtherProto::ERSPAN_III {
                    NextLayer::Tunnel(TunnelType::ErspanIII)
                } else if let Some(bssid_idx) = aruba_wlan_bssid_index(inner_proto) {
                    NextLayer::Tunnel(TunnelType::ArubaWlan(bssid_idx))
                } else if inner_proto.0.get() == ARUBA_GRE_ETHERNET
                    && looks_like_ethernet_frame(rest)
                {
                    NextLayer::Link(LinkType::Ethernet)
                } else {
                    NextLayer::Network(inner_proto)
                };
                Ok((TunnelLayer::Gre(gre), next, rest))
            }
            TunnelType::Mpls => {
                // MPLS over UDP (RFC 7510, UDP port 6635) or MPLS-in-IP (RFC 4023, IP proto 137)
                let (mpls_stack, payload) = MplsLabelStack::parse(buf)
                    .ok_or(PacketHeaderError::TooShort("MPLS"))?;
                let (kind, resolved) =
                    classify_mpls_inner(mpls_stack.bottom_label_value(), payload);
                let mpls_stack = mpls_stack.with_payload_kind(kind);
                let (next, inner) = resolved.unwrap_or((NextLayer::Done, payload));
                Ok((TunnelLayer::Mpls(mpls_stack), next, inner))
            }
            TunnelType::Teredo => {
                let teredo = TeredoPacket::parse(buf)?;
                let payload = teredo.ipv6_payload();
                Ok((
                    TunnelLayer::Teredo(Box::new(teredo)),
                    NextLayer::Network(EtherProto::IPV6),
                    payload,
                ))
            }
            TunnelType::Gtpv1 => {
                let (gtpv1, rest) = Gtpv1Header::from_bytes(buf)?;
                let next = if gtpv1.is_gpdu() && !rest.is_empty() {
                    let version = (rest[0] & 0xF0) >> 4;
                    match version {
                        4 => NextLayer::Network(EtherProto::IPV4),
                        6 => NextLayer::Network(EtherProto::IPV6),
                        _ => NextLayer::Done,
                    }
                } else {
                    NextLayer::Done
                };
                Ok((TunnelLayer::Gtpv1(gtpv1), next, rest))
            }
            TunnelType::Gtpv2 => {
                let (gtpv2, rest) = Gtpv2Header::from_bytes(buf)?;
                Ok((TunnelLayer::Gtpv2(gtpv2), NextLayer::Done, rest))
            }
            TunnelType::L2tpv2 => {
                let (l2tpv2, rest) = L2tpv2Header::from_bytes(buf)?;
                let (next, inner) = if l2tpv2.is_data() {
                    let ppp_buf = match l2tpv2.offset_size() {
                        Some(off) if rest.len() >= off as usize => &rest[off as usize..],
                        Some(_) => &[],
                        None => rest,
                    };
                    let next_layer = if ppp_buf.is_empty() {
                        NextLayer::Done
                    } else {
                        NextLayer::Tunnel(TunnelType::Ppp)
                    };
                    (next_layer, ppp_buf)
                } else {
                    (NextLayer::Done, rest)
                };
                Ok((TunnelLayer::L2tpv2(l2tpv2), next, inner))
            }
            TunnelType::L2tpv3 => {
                let (l2tpv3, rest) = L2tpv3SessionHeader::parse_with_cookie_len(buf, 0)?;
                let next = if l2tpv3.session_id() != 0 && rest.len() >= 14 {
                    NextLayer::Link(LinkType::Ethernet)
                } else {
                    NextLayer::Done
                };
                Ok((TunnelLayer::L2tpv3(l2tpv3), next, rest))
            }
            TunnelType::EtherIp => {
                let (etherip, rest) = EtherIpHeader::from_bytes(buf)?;
                let next = if rest.is_empty() {
                    NextLayer::Done
                } else {
                    NextLayer::Link(LinkType::Ethernet)
                };
                Ok((TunnelLayer::EtherIp(etherip), next, rest))
            }
            TunnelType::ErspanI => {
                let (erspan, rest) = ErspanHeader::parse_type1(buf);
                let next = if rest.is_empty() {
                    NextLayer::Done
                } else {
                    NextLayer::Link(LinkType::Ethernet)
                };
                Ok((TunnelLayer::Erspan(erspan), next, rest))
            }
            TunnelType::ErspanII => {
                let (erspan, rest) = ErspanHeader::parse_type2(buf)?;
                let next = if rest.is_empty() {
                    NextLayer::Done
                } else {
                    NextLayer::Link(LinkType::Ethernet)
                };
                Ok((TunnelLayer::Erspan(erspan), next, rest))
            }
            TunnelType::ErspanIII => {
                let (erspan, rest) = ErspanHeader::parse_type3(buf)?;
                let ft = match &erspan {
                    ErspanHeader::TypeIII(v) => v.frame_type(),
                    _ => ErspanType3Header::FRAME_TYPE_ETHERNET,
                };
                let next = if rest.is_empty() {
                    NextLayer::Done
                } else if ft == ErspanType3Header::FRAME_TYPE_ETHERNET {
                    NextLayer::Link(LinkType::Ethernet)
                } else if ft == ErspanType3Header::FRAME_TYPE_IP {
                    match rest[0] >> 4 {
                        4 => NextLayer::Network(EtherProto::IPV4),
                        6 => NextLayer::Network(EtherProto::IPV6),
                        _ => NextLayer::Done,
                    }
                } else {
                    NextLayer::Done
                };
                Ok((TunnelLayer::Erspan(erspan), next, rest))
            }
            TunnelType::Tzsp => {
                let (tzsp, rest) = TzspHeader::from_bytes(buf)?;
                let (next, inner) = if !tzsp.has_payload() || rest.is_empty() {
                    (NextLayer::Done, rest)
                } else {
                    match tzsp.encap_protocol() {
                        tzsp_encap::ETHERNET => (NextLayer::Link(LinkType::Ethernet), rest),
                        tzsp_encap::PPP => (NextLayer::Tunnel(TunnelType::Ppp), rest),
                        tzsp_encap::RAW_UO | tzsp_encap::RAW_IP => match rest[0] >> 4 {
                            4 => (NextLayer::Network(EtherProto::IPV4), rest),
                            6 => (NextLayer::Network(EtherProto::IPV6), rest),
                            _ => (NextLayer::Done, rest),
                        },
                        tzsp_encap::IEEE_802_11 => {
                            if let Some((proto, l3)) = parse_ieee80211_llc_snap(rest, false) {
                                (NextLayer::Network(proto), l3)
                            } else {
                                (NextLayer::Done, rest)
                            }
                        }
                        _ => (NextLayer::Done, rest),
                    }
                };
                Ok((TunnelLayer::Tzsp(tzsp), next, inner))
            }
            TunnelType::HpErm => {
                let (erm, rest) = HpErmHeader::from_bytes(buf)?;
                let next = if rest.is_empty() {
                    NextLayer::Done
                } else {
                    NextLayer::Link(LinkType::Ethernet)
                };
                Ok((TunnelLayer::HpErm(erm), next, rest))
            }
            TunnelType::Vlan => {
                let (vlan, rest) = Ether8021qHeader::from_bytes(buf)?;
                Ok((
                    TunnelLayer::Vlan(vlan),
                    NextLayer::Network(vlan.protocol()),
                    rest,
                ))
            }
            TunnelType::CiscoCmd => {
                let (cmd, rest) = CiscoCmdHeader::from_bytes(buf)?;
                Ok((
                    TunnelLayer::CiscoCmd(cmd),
                    NextLayer::Network(cmd.protocol()),
                    rest,
                ))
            }
            TunnelType::VnTag => {
                let (vntag, rest) = VnTagHeader::from_bytes(buf)?;
                Ok((
                    TunnelLayer::VnTag(vntag),
                    NextLayer::Network(vntag.protocol()),
                    rest,
                ))
            }
            TunnelType::Capwap => {
                let (capwap, rest) = CapwapHeader::from_bytes(buf)?;
                let (next, inner) = if capwap.is_keepalive()
                    || (capwap.is_fragment() && capwap.fragment_offset() > 0)
                    || rest.is_empty()
                {
                    (NextLayer::Done, rest)
                } else if !capwap.is_native_wireless() {
                    (NextLayer::Link(LinkType::Ethernet), rest)
                } else if capwap.wbid() == CAPWAP_WBID_IEEE80211 {
                    if let Some((proto, l3)) = parse_ieee80211_llc_snap(rest, true) {
                        (NextLayer::Network(proto), l3)
                    } else {
                        (NextLayer::Done, rest)
                    }
                } else {
                    (NextLayer::Done, rest)
                };
                Ok((TunnelLayer::Capwap(capwap), next, inner))
            }
            TunnelType::ArubaWlan(bssid_idx) => {
                let (aruba, rest) = ArubaWlanHeader::parse(bssid_idx, buf)?;
                let next = match aruba.inner_proto {
                    Some(proto) if !rest.is_empty() => NextLayer::Network(proto),
                    _ => NextLayer::Done,
                };
                Ok((TunnelLayer::ArubaWlan(aruba), next, rest))
            }
            TunnelType::Gue => {
                let (gue, rest) = GueHeader::parse(buf)?;
                let next = match &gue {
                    GueHeader::Variant0(v0) if v0.is_control() || rest.is_empty() => {
                        NextLayer::Done
                    }
                    GueHeader::Variant0(v0) => match v0.protocol() {
                        IpProto::IP_ENCAP => NextLayer::Network(EtherProto::IPV4),
                        IpProto::IPV6 => NextLayer::Network(EtherProto::IPV6),
                        IpProto::ETHERNET => NextLayer::Link(LinkType::Ethernet),
                        IpProto::MPLS_IN_IP => NextLayer::Tunnel(TunnelType::Mpls),
                        other => NextLayer::Transport(other),
                    },
                    GueHeader::Variant1 { ip_version: 4 } => NextLayer::Network(EtherProto::IPV4),
                    GueHeader::Variant1 { ip_version: 6 } => NextLayer::Network(EtherProto::IPV6),
                    GueHeader::Variant1 { .. } => NextLayer::Done,
                };
                Ok((TunnelLayer::Gue(gue), next, rest))
            }
            TunnelType::Nsh => {
                let (nsh, rest) = NshHeader::from_bytes(buf)?;
                let next = if nsh.is_oam() || rest.is_empty() {
                    NextLayer::Done
                } else {
                    match nsh.inner_ether_proto() {
                        Some(EtherProto::TEB) => NextLayer::Link(LinkType::Ethernet),
                        Some(proto) => NextLayer::Network(proto),
                        None => NextLayer::Done,
                    }
                };
                Ok((TunnelLayer::Nsh(nsh), next, rest))
            }
            TunnelType::Srv6 {
                skip_after_srh,
                upper_proto,
            } => {
                let (srh, after_srh) = Srv6FixedHeader::from_bytes(buf)?;
                let payload = after_srh.get(skip_after_srh..).unwrap_or(&[]);
                let next = if payload.is_empty() {
                    NextLayer::Done
                } else {
                    match upper_proto {
                        IpProto::IP_ENCAP => NextLayer::Network(EtherProto::IPV4),
                        IpProto::IPV6 => NextLayer::Network(EtherProto::IPV6),
                        IpProto::ETHERNET => NextLayer::Link(LinkType::Ethernet),
                        IpProto::MPLS_IN_IP => NextLayer::Tunnel(TunnelType::Mpls),
                        other => NextLayer::Transport(other),
                    }
                };
                Ok((TunnelLayer::Srv6(Some(srh)), next, payload))
            }
            TunnelType::Srv6Red => {
                let next = if buf.len() >= 14 {
                    NextLayer::Link(LinkType::Ethernet)
                } else {
                    NextLayer::Done
                };
                Ok((TunnelLayer::Srv6(None), next, buf))
            }
            TunnelType::Lisp => {
                let (lisp, rest) = LispHeader::from_bytes(buf)?;
                let next = match rest.first().map(|b| b >> 4) {
                    Some(4) => NextLayer::Network(EtherProto::IPV4),
                    Some(6) => NextLayer::Network(EtherProto::IPV6),
                    _ if looks_like_ethernet_frame(rest) => NextLayer::Link(LinkType::Ethernet),
                    _ => NextLayer::Done,
                };
                Ok((TunnelLayer::Lisp(lisp), next, rest))
            }
            TunnelType::Nvgre => {
                let (nvgre, rest) = NvgreHeader::from_bytes(buf)?;
                Ok((
                    TunnelLayer::Nvgre(nvgre),
                    NextLayer::Link(LinkType::Ethernet),
                    rest,
                ))
            }
            TunnelType::Pbb(ether_proto) => {
                let (pbb, rest) = PbbHeader::parse_after_ethertype(ether_proto, buf)?;
                Ok((
                    TunnelLayer::Pbb(pbb),
                    NextLayer::Link(LinkType::Ethernet),
                    rest,
                ))
            }
            TunnelType::Stt => match SttPacket::parse(buf) {
                Some(stt) => {
                    let payload = stt.payload;
                    Ok((
                        TunnelLayer::Stt(stt),
                        NextLayer::Link(LinkType::Ethernet),
                        payload,
                    ))
                }
                None => Err(PacketHeaderError::TooShort("STT")),
            },
            TunnelType::Pptp => {
                let (pptp, rest) = PptpGreHeader::from_bytes(buf)?;
                let next = if pptp.payload_length() > 0 && !rest.is_empty() {
                    NextLayer::Network(pptp.protocol_type())
                } else {
                    NextLayer::Done
                };
                Ok((TunnelLayer::Pptp(pptp), next, rest))
            }
            TunnelType::Pppoe => {
                let (pppoe, rest) = PppoeHeader::from_bytes(buf)?;
                let next = if pppoe.is_session_data() && !rest.is_empty() {
                    NextLayer::Tunnel(TunnelType::Ppp)
                } else {
                    NextLayer::Done
                };
                Ok((TunnelLayer::Pppoe(pppoe), next, rest))
            }
            TunnelType::Ppp => {
                let (ppp, rest) = PppHeader::from_bytes(buf)?;
                let next = if !rest.is_empty() {
                    ppp.inner_ether_proto()
                        .map_or(NextLayer::Done, NextLayer::Network)
                } else {
                    NextLayer::Done
                };
                Ok((TunnelLayer::Ppp(ppp), next, rest))
            }
        }
    }

    /// Returns a reference to the link layer header.
    #[inline(always)]
    pub fn link(&self) -> &LinkLayer<'a> {
        &self.link
    }

    /// Returns a reference to the ARP header, if present.
    #[inline(always)]
    pub fn arp(&self) -> Option<&ArpHeaderFull<'a>> {
        self.arp.as_ref()
    }

    /// Returns a reference to the network layer header, if present.
    #[inline(always)]
    pub fn network(&self) -> Option<&NetworkLayer<'a>> {
        self.network.as_ref()
    }

    /// Returns a reference to the transport layer header, if present.
    #[inline(always)]
    pub fn transport(&self) -> Option<&TransportLayer<'a>> {
        self.transport.as_ref()
    }

    /// Returns a slice of IP tunnel layer headers.
    #[inline(always)]
    pub fn tunnels(&self) -> &[NetworkTunnelLayer<'a>] {
        if self.tunnel.is_empty() {
            &[]
        } else {
            &self.tunnel
        }
    }

    /// Returns the remaining payload data after all parsed headers.
    #[inline(always)]
    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    /// Computes the true L4 (or innermost) payload byte length on the wire, accounting
    /// for capture `snaplen` truncation (`meta.caplen() < meta.origlen()`) while stripping
    /// L2 Ethernet trailer padding, bounding forged IP/UDP header lengths to physical wire
    /// bytes, and preserving TSO/GSO super-frame lengths (`total_length == 0`).
    #[inline(always)]
    pub fn wire_payload_len<M: PacketMetadata>(&self, meta: &M) -> usize {
        let wire_len = meta.wire_len() as usize;
        let raw = meta.data();
        let actual_cap = raw.len().min(meta.caplen() as usize);
        let trunc_bytes = wire_len.saturating_sub(actual_cap);

        // Fast path: untruncated packet — `self.data` already strips L2 trailer padding
        // and clamps forged IP lengths to captured bytes.
        if trunc_bytes == 0 {
            return self.data.len();
        }

        // Physical wire payload upper bound: prefer exact byte offset of `self.data`
        // within `meta.data()` when `self` was zero-copy parsed from `meta.data()`.
        let base_start = raw.as_ptr() as usize;
        let base_end = base_start.saturating_add(raw.len());
        let data_start = self.data.as_ptr() as usize;
        let mut max_payload = if data_start >= base_start && data_start <= base_end {
            wire_len.saturating_sub(data_start - base_start)
        } else {
            self.data.len().saturating_add(trunc_bytes)
        };

        let l4_hdr_len = match &self.transport {
            Some(TransportLayer::Tcp(tcp)) => (tcp.data_offset() as usize) * 4,
            Some(TransportLayer::Udp(udp)) => udp.header_len(),
            Some(TransportLayer::Sctp(sctp)) => sctp.header_len(),
            Some(TransportLayer::Icmp(_)) => IcmpHeader::FIXED_LEN,
            Some(TransportLayer::Icmp6(_)) => Icmp6Header::FIXED_LEN,
            None => 0,
        };

        match &self.network {
            Some(NetworkLayer::Ipv4(ipv4)) => {
                let total = ipv4.header.total_length();
                let ip_hdr_len = (ipv4.header.ihl() as usize) * 4;
                if total >= ip_hdr_len {
                    let nominal = total.saturating_sub(ip_hdr_len + l4_hdr_len);
                    max_payload = max_payload.min(nominal);
                }
            }
            Some(NetworkLayer::Ipv6(ipv6)) => {
                let plen = ipv6.header.payload_length();
                if plen > 0 {
                    let nominal = plen.saturating_sub(ipv6.raw_extensions.len() + l4_hdr_len);
                    max_payload = max_payload.min(nominal);
                }
            }
            _ => {}
        }

        if let Some(TransportLayer::Udp(udp)) = &self.transport {
            let ulen = udp.length() as usize;
            if ulen >= UdpHeader::FIXED_LEN {
                max_payload = max_payload.min(ulen - UdpHeader::FIXED_LEN);
            }
        }

        max_payload
    }

    /// Computes a fast, bidirectional (symmetric) 64-bit flow steering hash from this
    /// already-parsed packet so both directions (`A -> B` and `B -> A`) hash identically.
    ///
    /// - For IPv4 and IPv6 packets, hashes the canonical 5-tuple `(src_ip, dst_ip, upper_proto, src_port, dst_port)`
    ///   (reflecting innermost headers when parsed with [`ParseMode::Innermost`], and resolving
    ///   IPv6 extension headers via [`Ipv6HeaderExt::upper_protocol`](ipv6::Ipv6HeaderExt::upper_protocol)).
    /// - For non-IP Ethernet frames (e.g. ARP, LLDP, PROFINET), hashes the canonical L2 3-tuple
    ///   `(src_mac, dst_mac, ether_type)`.
    #[inline(always)]
    pub fn symmetric_hash(&self) -> u64 {
        match &self.network {
            Some(NetworkLayer::Ipv4(ipv4)) => {
                let (sp, dp) = self.transport.as_ref().map(|t| t.ports()).unwrap_or((0, 0));
                hash_ipv4_5tuple(
                    ipv4.src_ip().octets(),
                    ipv4.dst_ip().octets(),
                    ipv4.protocol(),
                    sp,
                    dp,
                )
            }
            Some(NetworkLayer::Ipv6(ipv6)) => {
                let (sp, dp) = self.transport.as_ref().map(|t| t.ports()).unwrap_or((0, 0));
                hash_ipv6_5tuple(
                    ipv6.src_ip().octets(),
                    ipv6.dst_ip().octets(),
                    ipv6.upper_protocol(),
                    sp,
                    dp,
                )
            }
            _ => match &self.link {
                LinkLayer::Ethernet(eth) => hash_eth_3tuple(
                    &eth.source().octets(),
                    &eth.dest().octets(),
                    eth.inner_type(),
                ),
                _ => fmix64(self.data.len() as u64),
            },
        }
    }

    /// Computes a fast, bidirectional 64-bit flow steering hash directly from raw packet bytes
    /// using the exact same [`LinkType`] and [`ParseMode`] semantics as [`Packet::from_bytes`].
    ///
    /// Guarantees steering consistency across all supported link layers, VLAN tags, IPv6
    /// extension headers, and tunnels (VXLAN, Geneve, GRE, MPLS, GTP, Teredo, L2TP, EtherIP, PPPoE, IPIP).
    /// Also handles snaplen-truncated packets where the L4 header is shorter than a full TCP/UDP
    /// header but still contains the 4-byte port pair.
    #[inline(always)]
    pub fn steering_hash(buf: &[u8], link_type: LinkType, mode: ParseMode) -> u64 {
        if let Ok(pkt) = Packet::from_bytes(buf, link_type, mode) {
            return pkt.symmetric_hash();
        }
        Packet::steering_hash_truncated(buf, link_type, mode)
    }

    /// Convenience wrapper around [`Packet::steering_hash`] that resolves [`LinkType`] from an
    /// optional libpcap/PCAPNG DLT via [`LinkType::from_dlt_or_guess`].
    #[inline(always)]
    pub fn steering_hash_with_dlt(buf: &[u8], dlt: Option<u32>, mode: ParseMode) -> u64 {
        let lt = LinkType::from_dlt_or_guess(dlt, buf);
        Packet::steering_hash(buf, lt, mode)
    }

    #[cold]
    #[inline(never)]
    fn steering_hash_truncated(buf: &[u8], link_type: LinkType, mode: ParseMode) -> u64 {
        use crate::packet::iter::{Header, PacketIter};

        enum LastNet {
            None,
            V4([u8; 4], [u8; 4], IpProto, bool),
            V6([u8; 16], [u8; 16], IpProto, bool),
        }

        let mut iter = PacketIter::new(buf, link_type);
        let mut last_eth: Option<([u8; 6], [u8; 6], EtherProto)> = None;
        let mut last_net = LastNet::None;
        let mut last_ports: Option<(u16, u16)> = None;

        while let Some(res) = iter.next() {
            match res {
                Ok(Header::Ethernet(eth)) => {
                    last_eth = Some((eth.source().octets(), eth.dest().octets(), eth.inner_type()));
                }
                Ok(Header::Ipv4(ipv4)) => {
                    last_net = LastNet::V4(
                        ipv4.src_ip().octets(),
                        ipv4.dst_ip().octets(),
                        ipv4.protocol(),
                        ipv4.is_fragmenting(),
                    );
                    last_ports = None;
                }
                Ok(Header::Ipv6(ipv6)) => {
                    last_net = LastNet::V6(
                        ipv6.src_ip().octets(),
                        ipv6.dst_ip().octets(),
                        ipv6.upper_protocol(),
                        ipv6.is_fragmenting(),
                    );
                    last_ports = None;
                }
                Ok(Header::Tcp(tcp)) => {
                    last_ports = Some((tcp.src_port(), tcp.dst_port()));
                    if mode == ParseMode::Outermost {
                        break;
                    }
                }
                Ok(Header::Udp(udp)) => {
                    last_ports = Some((udp.src_port(), udp.dst_port()));
                    if mode == ParseMode::Outermost {
                        break;
                    }
                }
                Ok(Header::Sctp(sctp)) => {
                    last_ports = Some((sctp.src_port(), sctp.dst_port()));
                    if mode == ParseMode::Outermost {
                        break;
                    }
                }
                Ok(h) if mode == ParseMode::Outermost && h.is_tunnel() => break,
                Ok(_) => {}
                Err(_) => break,
            }
        }

        let extract_truncated_ports = |proto: IpProto, rem: &[u8]| -> (u16, u16) {
            if matches!(proto, IpProto::TCP | IpProto::UDP | IpProto::SCTP) && rem.len() >= 4 {
                (
                    u16::from_be_bytes([rem[0], rem[1]]),
                    u16::from_be_bytes([rem[2], rem[3]]),
                )
            } else {
                (0, 0)
            }
        };

        match last_net {
            LastNet::V4(src, dst, proto, is_frag) => {
                let (sp, dp) = if is_frag {
                    (0, 0)
                } else {
                    last_ports.unwrap_or_else(|| extract_truncated_ports(proto, iter.remaining()))
                };
                hash_ipv4_5tuple(src, dst, proto, sp, dp)
            }
            LastNet::V6(src, dst, proto, is_frag) => {
                let (sp, dp) = if is_frag {
                    (0, 0)
                } else {
                    last_ports.unwrap_or_else(|| extract_truncated_ports(proto, iter.remaining()))
                };
                hash_ipv6_5tuple(src, dst, proto, sp, dp)
            }
            LastNet::None => {
                if let Some((src, dst, proto)) = last_eth {
                    hash_eth_3tuple(&src, &dst, proto)
                } else {
                    fmix64(buf.len() as u64)
                }
            }
        }
    }
}

#[inline(always)]
fn fmix64(mut k: u64) -> u64 {
    k ^= k >> 33;
    k = k.wrapping_mul(0xff51_afd7_ed55_8ccd);
    k ^= k >> 33;
    k = k.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    k ^ (k >> 33)
}

#[inline(always)]
fn hash_ipv4_5tuple(src_ip: [u8; 4], dst_ip: [u8; 4], proto: IpProto, sp: u16, dp: u16) -> u64 {
    let ep1 = ((u32::from_be_bytes(src_ip) as u64) << 16) | (sp as u64);
    let ep2 = ((u32::from_be_bytes(dst_ip) as u64) << 16) | (dp as u64);
    let (lo, hi) = if ep1 <= ep2 { (ep1, ep2) } else { (ep2, ep1) };
    let h = fmix64(lo ^ ((u8::from(proto) as u64) << 48));
    fmix64(h ^ hi.rotate_left(17))
}

#[inline(always)]
fn hash_ipv6_5tuple(src_ip: [u8; 16], dst_ip: [u8; 16], proto: IpProto, sp: u16, dp: u16) -> u64 {
    let s = u128::from_be_bytes(src_ip);
    let d = u128::from_be_bytes(dst_ip);
    let ((lo_ip, lo_p), (hi_ip, hi_p)) = if (s, sp) <= (d, dp) {
        ((s, sp), (d, dp))
    } else {
        ((d, dp), (s, sp))
    };
    let h = fmix64((lo_ip as u64) ^ ((lo_ip >> 64) as u64).rotate_left(13));
    let h = fmix64(h ^ (hi_ip as u64) ^ ((hi_ip >> 64) as u64).rotate_left(29));
    let meta = ((lo_p as u64) << 16) | (hi_p as u64) | ((u8::from(proto) as u64) << 48);
    fmix64(h ^ meta)
}

#[inline(always)]
fn hash_eth_3tuple(src: &[u8; 6], dst: &[u8; 6], proto: EtherProto) -> u64 {
    let s = ((u32::from_be_bytes([src[0], src[1], src[2], src[3]]) as u64) << 16)
        | (u16::from_be_bytes([src[4], src[5]]) as u64);
    let d = ((u32::from_be_bytes([dst[0], dst[1], dst[2], dst[3]]) as u64) << 16)
        | (u16::from_be_bytes([dst[4], dst[5]]) as u64);
    let (lo, hi) = if s <= d { (s, d) } else { (d, s) };
    let h = fmix64(lo ^ ((u16::from(proto) as u64) << 48));
    fmix64(h ^ hi.rotate_left(17))
}

impl<'a> fmt::Display for Packet<'a> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Link layer
        writeln!(f, "        {}", self.link)?;

        // ARP (if present)
        if let Some(ref arp) = self.arp {
            writeln!(f, "        {}", arp)?;
        }

        // Tunnel layers
        for tunnel in &self.tunnel {
            writeln!(f, "        {}", tunnel)?;
        }

        // Network layer (if present)
        if let Some(ref network) = self.network {
            writeln!(f, "        {}", network)?;
        }

        // Transport layer (if present)
        if let Some(ref transport) = self.transport {
            writeln!(f, "        {}", transport)?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::iter::LinkType;

    /// Create Ethernet + IPv4 + UDP + VXLAN + inner Ethernet + inner IPv4 packet
    fn create_vxlan_packet() -> Vec<u8> {
        let mut packet = Vec::new();

        // Outer Ethernet header (14 bytes)
        packet.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]); // Dest MAC
        packet.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]); // Src MAC
        packet.extend_from_slice(&[0x08, 0x00]); // EtherType: IPv4

        // Outer IPv4 header (20 bytes)
        packet.push(0x45); // Version 4, IHL 5
        packet.push(0x00); // DSCP, ECN
        packet.extend_from_slice(&72u16.to_be_bytes()); // Total length
        packet.extend_from_slice(&[0x00, 0x00]); // ID
        packet.extend_from_slice(&[0x00, 0x00]); // Flags, Fragment offset
        packet.push(64); // TTL
        packet.push(17); // Protocol: UDP
        packet.extend_from_slice(&[0x00, 0x00]); // Checksum
        packet.extend_from_slice(&[10, 0, 0, 1]); // Src IP
        packet.extend_from_slice(&[10, 0, 0, 2]); // Dst IP

        // Outer UDP header (8 bytes)
        packet.extend_from_slice(&12345u16.to_be_bytes()); // Src port
        packet.extend_from_slice(&4789u16.to_be_bytes()); // Dst port (VXLAN)
        packet.extend_from_slice(&52u16.to_be_bytes()); // Length
        packet.extend_from_slice(&[0x00, 0x00]); // Checksum

        // VXLAN header (8 bytes)
        packet.extend_from_slice(&[0x08, 0x00, 0x00, 0x00]); // Flags (I=1)
        packet.extend_from_slice(&[0x00, 0x00, 0x64, 0x00]); // VNI = 100

        // Inner Ethernet header (14 bytes)
        packet.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]); // Dest MAC
        packet.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]); // Src MAC
        packet.extend_from_slice(&[0x08, 0x00]); // EtherType: IPv4

        // Inner IPv4 header (20 bytes)
        packet.push(0x45); // Version 4, IHL 5
        packet.push(0x00); // DSCP, ECN
        packet.extend_from_slice(&28u16.to_be_bytes()); // Total length (20 + 8 ICMP)
        packet.extend_from_slice(&[0x00, 0x00]); // ID
        packet.extend_from_slice(&[0x00, 0x00]); // Flags, Fragment offset
        packet.push(64); // TTL
        packet.push(1); // Protocol: ICMP
        packet.extend_from_slice(&[0x00, 0x00]); // Checksum
        packet.extend_from_slice(&[192, 168, 1, 1]); // Src IP
        packet.extend_from_slice(&[192, 168, 1, 2]); // Dst IP

        // ICMP Echo Request (8 bytes)
        packet.push(8); // Type: Echo Request
        packet.push(0); // Code
        packet.extend_from_slice(&[0x00, 0x00]); // Checksum
        packet.extend_from_slice(&[0x00, 0x01]); // Identifier
        packet.extend_from_slice(&[0x00, 0x01]); // Sequence number

        packet
    }

    #[test]
    fn test_vxlan_tunnel_parsing_innermost() {
        let packet_bytes = create_vxlan_packet();
        let packet = Packet::from_bytes(&packet_bytes, LinkType::Ethernet, ParseMode::Innermost)
            .expect("Should parse VXLAN packet");

        // Should have exactly one tunnel (VXLAN)
        assert_eq!(
            packet.tunnels().len(),
            1,
            "Expected 1 tunnel, got {}",
            packet.tunnels().len()
        );

        // The tunnel should be VXLAN
        assert!(
            matches!(packet.tunnels()[0].tunnel(), TunnelLayer::Vxlan(_)),
            "Expected VXLAN tunnel, got {:?}",
            packet.tunnels()[0].tunnel()
        );

        // The outer IP should be present
        assert!(
            packet.tunnels()[0].outer().is_some(),
            "Expected outer IP header"
        );
        assert!(
            matches!(packet.tunnels()[0].outer().unwrap(), NetworkLayer::Ipv4(_)),
            "Expected outer IPv4"
        );

        // Network should be the inner IPv4
        assert!(packet.network().is_some(), "Expected network layer");
        assert!(matches!(packet.network().unwrap(), NetworkLayer::Ipv4(_)));
    }

    #[test]
    fn test_vxlan_tunnel_parsing_outermost() {
        let packet_bytes = create_vxlan_packet();
        let packet = Packet::from_bytes(&packet_bytes, LinkType::Ethernet, ParseMode::Outermost)
            .expect("Should parse VXLAN packet");

        // Outermost mode should NOT parse tunnels
        assert_eq!(
            packet.tunnels().len(),
            0,
            "Outermost mode should have 0 tunnels"
        );

        // Network should be the outer IPv4
        assert!(packet.network().is_some(), "Expected network layer");
    }

    #[test]
    fn test_ip_tunnel_layer_structure() {
        let packet_bytes = create_vxlan_packet();
        let packet = Packet::from_bytes(&packet_bytes, LinkType::Ethernet, ParseMode::Innermost)
            .expect("Should parse VXLAN packet");

        // Verify IpTunnelLayer structure
        assert_eq!(packet.tunnels().len(), 1);
        let ip_tunnel = &packet.tunnels()[0];

        // Check outer IP header exists and is IPv4
        assert!(
            ip_tunnel.outer().is_some(),
            "Outer IP should be present for VXLAN"
        );
        match ip_tunnel.outer().unwrap() {
            NetworkLayer::Ipv4(ipv4) => {
                // Verify outer IPs match what we created
                assert_eq!(ipv4.src_ip().to_string(), "10.0.0.1");
                assert_eq!(ipv4.dst_ip().to_string(), "10.0.0.2");
            }
            _ => panic!("Expected IPv4 outer header"),
        }

        // Check tunnel layer is VXLAN
        match ip_tunnel.tunnel() {
            TunnelLayer::Vxlan(vxlan) => {
                assert_eq!(vxlan.vni(), 100, "Expected VNI 100");
            }
            _ => panic!("Expected VXLAN tunnel"),
        }

        // Verify Display format includes both outer and tunnel
        let display = format!("{}", ip_tunnel);
        assert!(display.contains("IPv4"), "Display should show outer IPv4");
        assert!(
            display.contains("VXLAN"),
            "Display should show VXLAN tunnel"
        );
    }

    #[test]
    fn test_raw_ipv4_packet_from_bytes() {
        let raw_ipv4_udp: [u8; 40] = [
            0x45, 0x00, 0x00, 0x28, 0x76, 0xc4, 0x40, 0x00, 0x3f, 0x11, 0xa8, 0xca, 0x0a, 0x0b,
            0x02, 0x04, 0x08, 0x08, 0x08, 0x08, // IPv4 10.11.2.4 -> 8.8.8.8
            0xf4, 0x4d, 0x00, 0x35, 0x00, 0x14, 0x00, 0x00, // UDP 62541 -> 53, len 20
            0x93, 0xef, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 12B payload
        ];

        let lt = crate::packet::iter::PacketIter::guess_link_type(&raw_ipv4_udp);
        assert_eq!(lt, LinkType::RawIpv4);

        let pkt = Packet::from_bytes(&raw_ipv4_udp, lt, ParseMode::Innermost)
            .expect("Should parse RawIpv4 packet");

        assert_eq!(pkt.link().source().to_string(), "00:00:00:00:00:00");
        assert_eq!(pkt.link().dest().to_string(), "00:00:00:00:00:00");
        assert_eq!(pkt.link().protocol(), EtherProto::IPV4);

        match pkt.network() {
            Some(NetworkLayer::Ipv4(ipv4)) => {
                assert_eq!(ipv4.src_ip().to_string(), "10.11.2.4");
                assert_eq!(ipv4.dst_ip().to_string(), "8.8.8.8");
            }
            other => panic!("Expected IPv4 network layer, got {:?}", other),
        }

        match pkt.transport() {
            Some(TransportLayer::Udp(udp)) => {
                assert_eq!(udp.src_port(), 0xf44d);
                assert_eq!(udp.dst_port(), 53);
            }
            other => panic!("Expected UDP transport layer, got {:?}", other),
        }

        assert_eq!(pkt.data().len(), 12);
    }

    #[test]
    fn test_raw_ipv6_packet_from_bytes() {
        let mut raw_ipv6_udp = Vec::new();
        // IPv6 header (40 bytes): version 6, payload len 8 (UDP header), next header 17 (UDP), hop limit 64
        raw_ipv6_udp.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
        raw_ipv6_udp.extend_from_slice(&8u16.to_be_bytes());
        raw_ipv6_udp.push(17);
        raw_ipv6_udp.push(64);
        raw_ipv6_udp.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        raw_ipv6_udp.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        // UDP header (8 bytes)
        raw_ipv6_udp.extend_from_slice(&1234u16.to_be_bytes());
        raw_ipv6_udp.extend_from_slice(&5678u16.to_be_bytes());
        raw_ipv6_udp.extend_from_slice(&8u16.to_be_bytes());
        raw_ipv6_udp.extend_from_slice(&0u16.to_be_bytes());

        let lt = crate::packet::iter::PacketIter::guess_link_type(&raw_ipv6_udp);
        assert_eq!(lt, LinkType::RawIpv6);

        let pkt = Packet::from_bytes(&raw_ipv6_udp, lt, ParseMode::Innermost)
            .expect("Should parse RawIpv6 packet");

        assert_eq!(pkt.link().source().to_string(), "00:00:00:00:00:00");
        assert_eq!(pkt.link().dest().to_string(), "00:00:00:00:00:00");
        assert_eq!(pkt.link().protocol(), EtherProto::IPV6);
        assert!(matches!(pkt.network(), Some(NetworkLayer::Ipv6(_))));
        assert!(matches!(pkt.transport(), Some(TransportLayer::Udp(_))));
        assert!(pkt.data().is_empty());
    }

    #[test]
    fn test_steering_hash_symmetry_dlts_tunnels_ipv6_ext_and_truncated() {
        // 1. DLT_RAW IPv4 whose src_ip bytes 12..15 mimic EtherType 0x0800 + 0x45
        let raw_fwd: [u8; 28] = [
            0x45, 0x00, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 64, 17, 0x00, 0x00, // IPv4 hdr
            0x08, 0x00, 0x45, 0x01, // src = 8.0.69.1
            10, 0, 0, 2, // dst = 10.0.0.2
            0x13, 0x88, 0x00, 0x35, 0x00, 0x08, 0x00, 0x00, // UDP 5000 -> 53
        ];
        let raw_rev: [u8; 28] = [
            0x45, 0x00, 0x00, 0x1c, 0x00, 0x02, 0x00, 0x00, 64, 17, 0x00, 0x00, // IPv4 hdr
            10, 0, 0, 2, // src = 10.0.0.2
            0x08, 0x00, 0x45, 0x01, // dst = 8.0.69.1
            0x00, 0x35, 0x13, 0x88, 0x00, 0x08, 0x00, 0x00, // UDP 53 -> 5000
        ];
        let h_raw = Packet::steering_hash_with_dlt(&raw_fwd, Some(101), ParseMode::Innermost);
        assert_eq!(
            Packet::steering_hash_with_dlt(&raw_rev, Some(101), ParseMode::Innermost),
            h_raw
        );
        assert_eq!(
            Packet::steering_hash_with_dlt(&raw_fwd, Some(12), ParseMode::Innermost),
            h_raw
        );

        // Equivalent Ethernet, Null, SLL, SLLv2, and truncated 4B-port frames all match
        let mut eth = vec![0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 1, 2, 3, 4, 5, 6, 0x08, 0x00];
        eth.extend_from_slice(&raw_fwd);
        assert_eq!(
            Packet::steering_hash_with_dlt(&eth, Some(1), ParseMode::Innermost),
            h_raw
        );

        let mut null = vec![2u8, 0, 0, 0];
        null.extend_from_slice(&raw_fwd);
        assert_eq!(
            Packet::steering_hash_with_dlt(&null, Some(0), ParseMode::Innermost),
            h_raw
        );

        let mut sll = vec![0u8; 16];
        sll[14..16].copy_from_slice(&0x0800u16.to_be_bytes());
        sll.extend_from_slice(&raw_fwd);
        assert_eq!(
            Packet::steering_hash_with_dlt(&sll, Some(113), ParseMode::Innermost),
            h_raw
        );

        let mut sll2 = vec![0u8; 20];
        sll2[0..2].copy_from_slice(&0x0800u16.to_be_bytes());
        sll2.extend_from_slice(&raw_fwd);
        assert_eq!(
            Packet::steering_hash_with_dlt(&sll2, Some(276), ParseMode::Innermost),
            h_raw
        );

        // Snaplen-truncated packet (20B IPv4 + only 4B UDP ports) must still match!
        assert_eq!(
            Packet::steering_hash_with_dlt(&raw_fwd[..24], Some(101), ParseMode::Innermost),
            h_raw
        );

        // 2. VXLAN tunnel with asymmetric outer UDP source ports hashes identically in Innermost mode
        let build_vxlan = |outer_sp: u16, inner_ip: &[u8]| -> Vec<u8> {
            let mut p = vec![
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00,
            ];
            let udp_len = (8 + 8 + 14 + inner_ip.len()) as u16;
            let ip_len = 20 + udp_len;
            p.extend_from_slice(&[0x45, 0x00]);
            p.extend_from_slice(&ip_len.to_be_bytes());
            p.extend_from_slice(&[0, 1, 0, 0, 64, 17, 0, 0, 192, 168, 1, 1, 192, 168, 1, 2]);
            p.extend_from_slice(&outer_sp.to_be_bytes());
            p.extend_from_slice(&4789u16.to_be_bytes());
            p.extend_from_slice(&udp_len.to_be_bytes());
            p.extend_from_slice(&[0, 0]);
            p.extend_from_slice(&[0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64, 0x00]); // VXLAN VNI=100
            p.extend_from_slice(&[1, 2, 3, 4, 5, 6, 6, 5, 4, 3, 2, 1, 0x08, 0x00]); // Inner Eth
            p.extend_from_slice(inner_ip);
            p
        };
        let vxlan_fwd = build_vxlan(51234, &raw_fwd);
        let vxlan_rev = build_vxlan(60987, &raw_rev);
        assert_eq!(
            Packet::steering_hash(&vxlan_fwd, LinkType::Ethernet, ParseMode::Innermost),
            h_raw
        );
        assert_eq!(
            Packet::steering_hash(&vxlan_rev, LinkType::Ethernet, ParseMode::Innermost),
            h_raw
        );

        // 3. IPv6 with asymmetric Hop-by-Hop extension header hashes identically in both directions
        let a = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let b = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let mut v6_fwd = vec![0x60, 0x00, 0x00, 0x00, 0x00, 0x1c, 0, 64];
        v6_fwd.extend_from_slice(&a);
        v6_fwd.extend_from_slice(&b);
        v6_fwd.extend_from_slice(&[6, 0, 0, 0, 0, 0, 0, 0]); // Hop-by-Hop -> TCP
        v6_fwd.extend_from_slice(&50000u16.to_be_bytes());
        v6_fwd.extend_from_slice(&443u16.to_be_bytes());
        v6_fwd.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0x20, 0x00, 0, 0, 0, 0]);

        let mut v6_rev = vec![0x60, 0x00, 0x00, 0x00, 0x00, 0x14, 6, 64];
        v6_rev.extend_from_slice(&b);
        v6_rev.extend_from_slice(&a);
        v6_rev.extend_from_slice(&443u16.to_be_bytes());
        v6_rev.extend_from_slice(&50000u16.to_be_bytes());
        v6_rev.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, 0x50, 0x12, 0x20, 0x00, 0, 0, 0, 0]);

        assert_eq!(
            Packet::steering_hash_with_dlt(&v6_fwd, Some(101), ParseMode::Innermost),
            Packet::steering_hash_with_dlt(&v6_rev, Some(229), ParseMode::Innermost)
        );

        // 4. Empty / short frames never panic
        for dlt in [None, Some(0), Some(1), Some(101), Some(113), Some(276), Some(9999)] {
            for sample in [&[][..], &[0x45][..], &[0u8; 10][..]] {
                let _ = Packet::steering_hash_with_dlt(sample, dlt, ParseMode::Innermost);
            }
        }
    }

    #[test]
    fn test_ipv4_and_ipv6_8byte_fragments_atomic_and_steering_parity() {
        use crate::packet::iter::{Header, PacketIter};

        // 1. 8-byte IPv4 first fragment (offset=0, MF=1), middle fragment (offset=1, MF=1),
        //    and reverse terminal fragment (offset=2, MF=0), all padded to 60B Ethernet minimum.
        let build_ipv4_frag = |flags_off: u16, payload8: &[u8; 8], swap_dir: bool| -> Vec<u8> {
            let mut f = Vec::with_capacity(60);
            let (smac, dmac, sip, dip) = if !swap_dir {
                (
                    [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
                    [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb],
                    [10, 1, 2, 3],
                    [10, 1, 2, 4],
                )
            } else {
                (
                    [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb],
                    [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
                    [10, 1, 2, 4],
                    [10, 1, 2, 3],
                )
            };
            f.extend_from_slice(&dmac);
            f.extend_from_slice(&smac);
            f.extend_from_slice(&0x0800u16.to_be_bytes());
            f.extend_from_slice(&[0x45, 0x00]);
            f.extend_from_slice(&28u16.to_be_bytes()); // 20B IPv4 + 8B fragment payload
            f.extend_from_slice(&0x4242u16.to_be_bytes());
            f.extend_from_slice(&flags_off.to_be_bytes());
            f.extend_from_slice(&[64, 6, 0x00, 0x00]); // TCP
            f.extend_from_slice(&sip);
            f.extend_from_slice(&dip);
            f.extend_from_slice(payload8);
            f.resize(60, 0xEE); // non-zero Ethernet trailer padding
            f
        };

        // First 8 bytes of TCP header (ports 54321 -> 80 + seq) with MF=1, offset=0
        let v4_frag0 = build_ipv4_frag(0x2000, &[0xd4, 0x31, 0x00, 0x50, 0, 0, 0, 1], false);
        // Second 8 bytes of TCP header (ack + flags) with MF=1, offset=1 (8 bytes)
        let v4_frag1 = build_ipv4_frag(0x2001, &[0, 0, 0, 2, 0x50, 0x18, 0x20, 0x00], false);
        // Reverse-direction fragment (for symmetric hash parity)
        let v4_frag_rev = build_ipv4_frag(0x0002, b"GET / HT", true);

        for (raw, expected) in [
            (&v4_frag0, &[0xd4, 0x31, 0x00, 0x50, 0, 0, 0, 1][..]),
            (&v4_frag1, &[0, 0, 0, 2, 0x50, 0x18, 0x20, 0x00][..]),
            (&v4_frag_rev, &b"GET / HT"[..]),
        ] {
            let pkt = Packet::from_bytes(raw, LinkType::Ethernet, ParseMode::Innermost)
                .expect("8-byte IPv4 fragment must not fail with TCPHeader TooShort");
            assert!(matches!(pkt.network(), Some(NetworkLayer::Ipv4(ip)) if ip.is_fragmenting()));
            assert!(pkt.transport().is_none());
            assert_eq!(pkt.data(), expected); // 18B Ethernet trailer padding stripped!

            let mut iter = PacketIter::new(raw, LinkType::Ethernet);
            let headers: Vec<_> = iter
                .by_ref()
                .collect::<Result<Vec<_>, _>>()
                .expect("PacketIter must not fail on 8-byte IPv4 fragment");
            assert_eq!(headers.len(), 2); // Ethernet + Ipv4 only
            assert!(matches!(headers[1], Header::Ipv4(_)));
            assert_eq!(iter.remaining(), expected); // PacketIter::remaining() also strips L2 padding!

            // symmetric_hash, steering_hash, and steering_hash_truncated all agree (ports = 0,0)
            assert_eq!(
                pkt.symmetric_hash(),
                Packet::steering_hash(raw, LinkType::Ethernet, ParseMode::Innermost)
            );
            assert_eq!(
                pkt.symmetric_hash(),
                Packet::steering_hash_truncated(raw, LinkType::Ethernet, ParseMode::Innermost)
            );
        }
        // All fragments of both directions share the same L3 symmetric hash (no payload bytes scraped as ports)
        let h_v4_0 = Packet::steering_hash(&v4_frag0, LinkType::Ethernet, ParseMode::Innermost);
        let h_v4_1 = Packet::steering_hash(&v4_frag1, LinkType::Ethernet, ParseMode::Innermost);
        let h_v4_r = Packet::steering_hash(&v4_frag_rev, LinkType::Ethernet, ParseMode::Innermost);
        assert_eq!(h_v4_0, h_v4_1);
        assert_eq!(h_v4_0, h_v4_r);

        // 2. IPv6 8-byte non-atomic fragments (incl. trailing padding & reverse direction) vs RFC 6946 atomic fragment
        let build_ipv6_frag = |off_flags: u16, payload: &[u8], swap_dir: bool| -> Vec<u8> {
            let (dmac, smac, sip, dip) = if !swap_dir {
                (
                    [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
                    [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb],
                    [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                    [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
                )
            } else {
                (
                    [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb],
                    [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
                    [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
                    [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                )
            };
            let mut f = Vec::with_capacity(62 + payload.len());
            f.extend_from_slice(&dmac);
            f.extend_from_slice(&smac);
            f.extend_from_slice(&0x86ddu16.to_be_bytes());
            f.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
            let plen = (8 + payload.len()) as u16;
            f.extend_from_slice(&plen.to_be_bytes());
            f.extend_from_slice(&[44, 64]); // Next Header = Fragment (44)
            f.extend_from_slice(&sip);
            f.extend_from_slice(&dip);
            f.extend_from_slice(&[6, 0]); // Next Header = TCP (6), Reserved = 0
            f.extend_from_slice(&off_flags.to_be_bytes());
            f.extend_from_slice(&0x0102_0304u32.to_be_bytes());
            f.extend_from_slice(payload);
            f
        };

        let v6_frag0 = build_ipv6_frag(0x0001, &[0xd4, 0x31, 0x00, 0x50, 0, 0, 0, 1], false); // off=0, M=1
        let mut v6_frag1 = build_ipv6_frag(0x0008, b"GET /v6 ", false); // off=1 (8B), M=0
        v6_frag1.extend_from_slice(&[0xEE; 6]); // trailing padding beyond IPv6 payload_length
        let v6_frag_rev = build_ipv6_frag(0x0009, b"HTTP/1.1", true); // reverse direction, off=1, M=1
        for (raw, expected) in [
            (&v6_frag0, &[0xd4, 0x31, 0x00, 0x50, 0, 0, 0, 1][..]),
            (&v6_frag1, &b"GET /v6 "[..]),
            (&v6_frag_rev, &b"HTTP/1.1"[..]),
        ] {
            let pkt = Packet::from_bytes(raw, LinkType::Ethernet, ParseMode::Innermost)
                .expect("8-byte IPv6 fragment must stop cleanly at IPv6 layer");
            assert!(matches!(pkt.network(), Some(NetworkLayer::Ipv6(ip)) if ip.is_fragmenting()));
            assert!(pkt.transport().is_none());
            assert_eq!(pkt.data(), expected);

            let mut iter = PacketIter::new(raw, LinkType::Ethernet);
            let headers: Vec<_> = iter
                .by_ref()
                .collect::<Result<Vec<_>, _>>()
                .expect("PacketIter must stop cleanly on IPv6 fragment");
            assert_eq!(headers.len(), 2);
            assert!(matches!(headers[1], Header::Ipv6(_)));
            assert_eq!(iter.remaining(), expected);
            assert_eq!(
                pkt.symmetric_hash(),
                Packet::steering_hash_truncated(raw, LinkType::Ethernet, ParseMode::Innermost)
            );
        }
        let h_v6_0 = Packet::steering_hash(&v6_frag0, LinkType::Ethernet, ParseMode::Innermost);
        assert_eq!(
            h_v6_0,
            Packet::steering_hash(&v6_frag1, LinkType::Ethernet, ParseMode::Innermost)
        );
        assert_eq!(
            h_v6_0,
            Packet::steering_hash(&v6_frag_rev, LinkType::Ethernet, ParseMode::Innermost)
        );

        // Crafted double IPv6 Fragment header (atomic off=0 M=0 -> non-atomic off=1 M=0) MUST NOT bypass fragment guard!
        let mut v6_double_frag = Vec::new();
        v6_double_frag.extend_from_slice(&v6_frag0[..54]); // Eth (14B) + IPv6 base (40B)
        v6_double_frag[18..20].copy_from_slice(&24u16.to_be_bytes()); // 8B Frag1 + 8B Frag2 + 8B payload
        v6_double_frag.extend_from_slice(&[44, 0, 0x00, 0x00, 0, 0, 0, 1]); // atomic Fragment -> Next=Fragment(44)
        v6_double_frag.extend_from_slice(&[6, 0, 0x00, 0x08, 0, 0, 0, 2]); // non-atomic Fragment off=1 M=0 -> Next=TCP(6)
        v6_double_frag.extend_from_slice(b"NO-PORTS");
        let double_pkt =
            Packet::from_bytes(&v6_double_frag, LinkType::Ethernet, ParseMode::Innermost).unwrap();
        assert!(
            matches!(double_pkt.network(), Some(NetworkLayer::Ipv6(ip)) if ip.is_fragmenting())
        );
        assert!(double_pkt.transport().is_none());
        assert_eq!(double_pkt.data(), b"NO-PORTS");
        assert_eq!(
            Packet::steering_hash(&v6_double_frag, LinkType::Ethernet, ParseMode::Innermost),
            h_v6_0
        );

        // RFC 6946 atomic fragment (off=0, M=0) with full 20B TCP header MUST parse TransportLayer::Tcp!
        let mut tcp20 = Vec::with_capacity(24);
        tcp20.extend_from_slice(&54321u16.to_be_bytes());
        tcp20.extend_from_slice(&80u16.to_be_bytes());
        tcp20.extend_from_slice(&1u32.to_be_bytes());
        tcp20.extend_from_slice(&2u32.to_be_bytes());
        tcp20.extend_from_slice(&[0x50, 0x18, 0x20, 0x00, 0, 0, 0, 0]);
        tcp20.extend_from_slice(b"OK");
        let v6_atomic = build_ipv6_frag(0x0000, &tcp20, false);
        let atomic_pkt = Packet::from_bytes(&v6_atomic, LinkType::Ethernet, ParseMode::Innermost)
            .expect("RFC 6946 atomic fragment must parse through to TCP");
        match atomic_pkt.transport() {
            Some(TransportLayer::Tcp(tcp)) => {
                assert_eq!(tcp.src_port(), 54321);
                assert_eq!(tcp.dst_port(), 80);
            }
            other => panic!("expected TCP transport on RFC 6946 atomic fragment, got {other:?}"),
        }
        assert_eq!(atomic_pkt.data(), b"OK");

        // 3. Outer-fragmented VXLAN stops at outer IPv4; inner-fragmented VXLAN (IPv4 and IPv6)
        //    records VXLAN tunnel and stops cleanly at inner IP
        let mut outer_frag_vxlan = create_vxlan_packet();
        outer_frag_vxlan[20..22].copy_from_slice(&0x2000u16.to_be_bytes()); // outer MF=1
        let outer_parsed =
            Packet::from_bytes(&outer_frag_vxlan, LinkType::Ethernet, ParseMode::Innermost)
                .unwrap();
        assert!(outer_parsed.tunnels().is_empty());
        assert!(outer_parsed.transport().is_none());

        let mut inner_frag_vxlan = create_vxlan_packet();
        // Inner IPv4 starts at 14 (Eth) + 20 (IPv4) + 8 (UDP) + 8 (VXLAN) + 14 (Inner Eth) = 64
        inner_frag_vxlan[64 + 6..64 + 8].copy_from_slice(&0x2000u16.to_be_bytes()); // inner MF=1
        let inner_parsed =
            Packet::from_bytes(&inner_frag_vxlan, LinkType::Ethernet, ParseMode::Innermost)
                .unwrap();
        assert_eq!(inner_parsed.tunnels().len(), 1);
        assert!(matches!(
            inner_parsed.network(),
            Some(NetworkLayer::Ipv4(ip)) if ip.is_fragmenting()
        ));
        assert!(inner_parsed.transport().is_none());

        let mut inner_v6_frag_vxlan = Vec::new();
        inner_v6_frag_vxlan.extend_from_slice(&create_vxlan_packet()[..50]); // Eth(14) + IPv4(20) + UDP(8) + VXLAN(8)
        inner_v6_frag_vxlan.extend_from_slice(&v6_frag1); // Inner Eth(14) + fragmented IPv6 + 8B payload + 6B padding
        let outer_udp_len = (8 + 8 + v6_frag1.len()) as u16;
        let outer_ip_len = 20 + outer_udp_len;
        inner_v6_frag_vxlan[16..18].copy_from_slice(&outer_ip_len.to_be_bytes());
        inner_v6_frag_vxlan[38..40].copy_from_slice(&outer_udp_len.to_be_bytes());

        let inner_v6_parsed = Packet::from_bytes(
            &inner_v6_frag_vxlan,
            LinkType::Ethernet,
            ParseMode::Innermost,
        )
        .unwrap();
        assert_eq!(inner_v6_parsed.tunnels().len(), 1);
        assert!(matches!(
            inner_v6_parsed.network(),
            Some(NetworkLayer::Ipv6(ip)) if ip.is_fragmenting()
        ));
        assert!(inner_v6_parsed.transport().is_none());
        assert_eq!(inner_v6_parsed.data(), b"GET /v6 ");

        let mut inner_v6_iter = PacketIter::new(&inner_v6_frag_vxlan, LinkType::Ethernet);
        let inner_v6_hdrs: Vec<_> = inner_v6_iter
            .by_ref()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(inner_v6_hdrs.len(), 6); // Eth, IPv4, UDP, VXLAN, Inner Eth, Inner IPv6
        assert_eq!(inner_v6_iter.remaining(), b"GET /v6 ");
    }
}
