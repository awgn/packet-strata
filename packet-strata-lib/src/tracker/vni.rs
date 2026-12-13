//! Virtual Network Identifier (VNI) management
//!
//! This module handles VNI layer information, including VLAN, MPLS, GRE, VXLAN,
//! Geneve, and various IP tunneling protocols.
//!
//! # Overview
//!
//! Instead of the traditional "tunnel" concept, this module uses a layer-based
//! approach where each VNI represents a specific network encapsulation layer.
//! Multiple layers can be stacked to represent complex network topologies.
//!
//! # Design Philosophy
//!
//! Each VNI layer type is represented as an enum variant with exactly the fields
//! it needs - no more, no less. This makes invalid states unrepresentable and
//! provides excellent type safety.
//!
//! # Example
//!
//! ```ignore
//! use packet_strata::tracker::vni::{VniLayer, VniMapper};
//!
//! let mut mapper = VniMapper::new();
//!
//! // Create a VLAN VNI
//! let vlan = VniLayer::vlan(100);
//!
//! // Get or create a VNI ID
//! let vni_id = mapper.get_or_create_vni_id(&[vlan]);
//!
//! // Look up the VNI stack later
//! if let Some(stack) = mapper.lookup_vni(&vni_id) {
//!     println!("VNI stack: {:?}", stack);
//! }
//! ```

use serde::{Deserialize, Serialize};
use smallvec::SmallVec;
use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::packet::ether::EtherHeaderVlan;
use crate::packet::header::{LinkLayer, NetworkLayer, NetworkTunnelLayer, TunnelLayer};
use crate::packet::Packet;

/// Error types for VNI operations
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VniError {
    /// Invalid IP header length
    InvalidHeaderLength,
    /// Invalid IP version
    InvalidIpVersion,
}

impl fmt::Display for VniError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHeaderLength => write!(f, "Invalid IP header length"),
            Self::InvalidIpVersion => write!(f, "Invalid IP version"),
        }
    }
}

impl std::error::Error for VniError {}

/// Network layer types for VNI encapsulation
///
/// Each variant contains exactly the fields required for that specific layer type.
/// This makes invalid states unrepresentable at compile time.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum VniLayer {
    /// IEEE 802.1Q VLAN
    ///
    /// Contains only the VLAN ID (12-bit value, 0-4095)
    Vlan { vid: u16 },

    /// Multiprotocol Label Switching
    ///
    /// Contains only the MPLS label (20-bit value)
    Mpls { label: u32 },

    /// Generic Routing Encapsulation (RFC 2784, RFC 2890)
    ///
    /// Contains protocol type, optional key, and tunnel endpoints
    Gre {
        protocol_type: u16,
        key: Option<u32>,
        endpoints: [IpAddr; 2],
    },

    /// Network Virtualization using Generic Routing Encapsulation (NVGRE)
    ///
    /// Contains protocol type, VSID/FlowID (24-bit VSID + 8-bit FlowID), and tunnel endpoints
    NvGre {
        protocol_type: u16,
        vsid_flowid: u32,
        endpoints: [IpAddr; 2],
    },

    /// Virtual Extensible LAN (RFC 7348)
    ///
    /// Contains VNI (24-bit), optional Group Policy ID, and tunnel endpoints
    Vxlan {
        vni: u32,
        group_id: u16,
        endpoints: [IpAddr; 2],
    },

    /// VXLAN Generic Protocol Extension (`draft-ietf-nvo3-vxlan-gpe`, UDP port 4790)
    ///
    /// Contains VNI (24-bit), Next Protocol code, and tunnel endpoints
    VxlanGpe {
        vni: u32,
        next_protocol: u8,
        endpoints: [IpAddr; 2],
    },

    /// Generic Network Virtualization Encapsulation (RFC 8926)
    ///
    /// Contains VNI (24-bit), protocol type, and tunnel endpoints
    Geneve {
        vni: u32,
        protocol_type: u16,
        endpoints: [IpAddr; 2],
    },

    /// IP-in-IP Encapsulation (RFC 2003) - IPv4-in-IPv4
    ///
    /// Also known as IPIP. Contains only tunnel endpoints.
    Ipip { endpoints: [IpAddr; 2] },

    /// IPv4-in-IPv6 Tunnel (RFC 2473)
    ///
    /// Used for DS-Lite (RFC 6333) and other 4in6 tunneling scenarios.
    Ip4in6 { endpoints: [IpAddr; 2] },

    /// IPv6-in-IPv4 Tunnel (RFC 4213)
    ///
    /// Also known as 6in4, SIT (Simple Internet Transition), or configured tunnels.
    Sit { endpoints: [IpAddr; 2] },

    /// IPv6-in-IPv6 Tunnel (RFC 2473)
    ///
    /// Generic IPv6 packet tunneling in IPv6.
    Ip6Tnl { endpoints: [IpAddr; 2] },

    /// GPRS Tunneling Protocol User Plane (GTP-U, 3GPP TS 29.281)
    ///
    /// Contains TEID (32-bit Tunnel Endpoint Identifier) and endpoints.
    /// Note: GTP-C (Control Plane) messages are signaling, not tunnels.
    GtpU { teid: u32, endpoints: [IpAddr; 2] },

    /// Teredo Tunneling (RFC 4380)
    ///
    /// IPv6 over UDP/IPv4 NAT traversal. Contains tunnel endpoints.
    Teredo { endpoints: [IpAddr; 2] },

    /// L2TPv2 - Layer 2 Tunneling Protocol version 2 (RFC 2661)
    ///
    /// Contains Tunnel ID (16-bit), Session ID (16-bit), and endpoints.
    L2tpV2 {
        tunnel_id: u16,
        session_id: u16,
        endpoints: [IpAddr; 2],
    },

    /// L2TPv3 - Layer 2 Tunneling Protocol version 3 (RFC 3931)
    ///
    /// Contains Control Connection ID or Session ID (32-bit) and endpoints.
    L2tpV3 {
        session_id: u32,
        endpoints: [IpAddr; 2],
    },

    /// Provider Backbone Bridge (IEEE 802.1ah) - MAC-in-MAC
    ///
    /// Contains I-SID (24-bit Service Instance Identifier) and optional B-VID.
    Pbb { isid: u32, bvid: Option<u16> },

    /// Stateless Transport Tunneling (STT)
    ///
    /// VMware's tunneling protocol. Contains Context ID (64-bit) and endpoints.
    Stt {
        context_id: u64,
        endpoints: [IpAddr; 2],
    },

    /// Point-to-Point Tunneling Protocol (RFC 2637)
    ///
    /// Uses enhanced GRE. Contains Call ID (16-bit) and endpoints.
    Pptp {
        call_id: u16,
        endpoints: [IpAddr; 2],
    },

    /// Point-to-Point Protocol over Ethernet (RFC 2516)
    ///
    /// Layer 2 access tunnel. Contains 16-bit Session ID.
    Pppoe { session_id: u16 },

    /// Ethernet within IP (RFC 3378) - IP protocol 97
    ///
    /// Point-to-point Ethernet tunnel with no identifier of its own. Contains only
    /// the tunnel endpoints, sorted so that both directions map to the same layer.
    EtherIp { endpoints: [IpAddr; 2] },

    /// Cisco ERSPAN (Encapsulated Remote Switch Port Analyzer) Type I, II, or III
    ///
    /// Contains ERSPAN wire version (`0` for Type I, `1` for Type II, `2` for Type III)
    /// and 10-bit Span/Session ID (`0` for Type I).
    Erspan { version: u8, session_id: u16 },

    /// TZSP (TaZmen Sniffer Protocol) packet mirroring (`UDP 37008`)
    ///
    /// Contains TZSP encapsulated protocol code and tunnel endpoints.
    Tzsp {
        encap_protocol: u16,
        endpoints: [IpAddr; 2],
    },

    /// HP ProCurve / ArubaOS-Switch Encapsulated Remote Mirroring (`UDP 7932`)
    ///
    /// Contains mirrored VLAN ID, `is_tagged` indicator, and tunnel endpoints.
    HpErm {
        vlan: u16,
        is_tagged: bool,
        endpoints: [IpAddr; 2],
    },

    /// Cisco TrustSec MetaData (`EtherType 0x8909`) carrying a 16-bit Security Group Tag (`SGT`).
    CiscoCmd { sgt: u16 },

    /// Cisco VN-Tag / IEEE 802.1BR (`EtherType 0x8926`) carrying Destination and Source VIF IDs.
    VnTag { dvif: u16, svif: u16 },

    /// CAPWAP Data tunnel (RFC 5415, `UDP 5247`)
    ///
    /// Contains Radio ID (`RID`), Wireless Binding ID (`WBID`), and sorted tunnel endpoints.
    Capwap {
        rid: u8,
        wbid: u8,
        endpoints: [IpAddr; 2],
    },

    /// Aruba WLAN IEEE 802.11 over GRE (`GRE 0x8200..=0x8370`)
    ///
    /// Contains the Aruba BSSID index (`0..=23`); outer endpoints are recorded by the preceding [`VniLayer::Gre`].
    ArubaWlan { bssid_index: u8 },

    /// Generic UDP Encapsulation (`UDP 6080`)
    ///
    /// Contains optional 32-bit Virtual Network ID (`VNID`) and tunnel endpoints.
    Gue {
        vnid: Option<u32>,
        endpoints: [IpAddr; 2],
    },

    /// Network Service Header (RFC 8300, `EtherType 0x894F`)
    ///
    /// Contains 24-bit Service Path Identifier (`SPI`) and 8-bit Service Index (`SI`).
    Nsh { spi: u32, si: u8 },

    /// Segment Routing over IPv6 (SRv6, RFC 8754 & RFC 8986)
    ///
    /// Contains the target 128-bit SRv6 SID (`Segment List[0]`, or outer `dst_ip` for Reduced SRH)
    /// and outer tunnel endpoints.
    Srv6 {
        sid: Ipv6Addr,
        endpoints: [IpAddr; 2],
    },

    /// Locator/ID Separation Protocol (LISP) Data Plane (RFC 6830, `UDP 4341`)
    ///
    /// Contains optional 24-bit Instance ID (`I = 1`) and RLOC tunnel endpoints.
    Lisp {
        instance_id: Option<u32>,
        endpoints: [IpAddr; 2],
    },
}

impl fmt::Display for VniLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vlan { vid } => write!(f, "vlan({})", vid),
            Self::Mpls { label } => write!(f, "mpls({})", label),
            Self::Gre {
                protocol_type,
                key,
                endpoints,
            } => {
                write!(f, "gre(ptype:0x{:04x}", protocol_type)?;
                if let Some(k) = key {
                    write!(f, " key:{}", k)?;
                }
                write!(f, " {}↔{})", endpoints[0], endpoints[1])
            }
            Self::NvGre {
                protocol_type,
                vsid_flowid,
                endpoints,
            } => {
                write!(
                    f,
                    "nvgre(ptype:0x{:04x} vsid:{} {}↔{})",
                    protocol_type, vsid_flowid, endpoints[0], endpoints[1]
                )
            }
            Self::Vxlan {
                vni,
                group_id,
                endpoints,
            } => {
                write!(f, "vxlan(vni:{}", vni)?;
                if *group_id != 0 {
                    write!(f, " gid:{}", group_id)?;
                }
                write!(f, " {}↔{})", endpoints[0], endpoints[1])
            }
            Self::VxlanGpe {
                vni,
                next_protocol,
                endpoints,
            } => {
                write!(
                    f,
                    "vxlan-gpe(vni:{} proto:0x{:02x} {}↔{})",
                    vni, next_protocol, endpoints[0], endpoints[1]
                )
            }
            Self::Geneve {
                vni,
                protocol_type,
                endpoints,
            } => {
                write!(
                    f,
                    "geneve(vni:{} ptype:0x{:04x} {}↔{})",
                    vni, protocol_type, endpoints[0], endpoints[1]
                )
            }
            Self::Ipip { endpoints } => {
                write!(f, "ipip({}↔{})", endpoints[0], endpoints[1])
            }
            Self::Ip4in6 { endpoints } => {
                write!(f, "ip4in6({}↔{})", endpoints[0], endpoints[1])
            }
            Self::Sit { endpoints } => {
                write!(f, "sit({}↔{})", endpoints[0], endpoints[1])
            }
            Self::Ip6Tnl { endpoints } => {
                write!(f, "ip6tnl({}↔{})", endpoints[0], endpoints[1])
            }
            Self::GtpU { teid, endpoints } => {
                write!(
                    f,
                    "gtp-u(teid:0x{:08x} {}↔{})",
                    teid, endpoints[0], endpoints[1]
                )
            }
            Self::Teredo { endpoints } => {
                write!(f, "teredo({}↔{})", endpoints[0], endpoints[1])
            }
            Self::L2tpV2 {
                tunnel_id,
                session_id,
                endpoints,
            } => {
                write!(
                    f,
                    "l2tpv2(tid:{} sid:{} {}↔{})",
                    tunnel_id, session_id, endpoints[0], endpoints[1]
                )
            }
            Self::L2tpV3 {
                session_id,
                endpoints,
            } => {
                write!(
                    f,
                    "l2tpv3(sid:{} {}↔{})",
                    session_id, endpoints[0], endpoints[1]
                )
            }
            Self::Pbb { isid, bvid } => {
                write!(f, "pbb(isid:{}", isid)?;
                if let Some(b) = bvid {
                    write!(f, " bvid:{}", b)?;
                }
                write!(f, ")")
            }
            Self::Stt {
                context_id,
                endpoints,
            } => {
                write!(
                    f,
                    "stt(ctx:0x{:016x} {}↔{})",
                    context_id, endpoints[0], endpoints[1]
                )
            }
            Self::Pptp { call_id, endpoints } => {
                write!(
                    f,
                    "pptp(call:{} {}↔{})",
                    call_id, endpoints[0], endpoints[1]
                )
            }
            Self::Pppoe { session_id } => {
                write!(f, "pppoe(sid:0x{:04x})", session_id)
            }
            Self::EtherIp { endpoints } => {
                write!(f, "etherip({}↔{})", endpoints[0], endpoints[1])
            }
            Self::Erspan {
                version,
                session_id,
            } => {
                write!(f, "erspan(v:{} sid:{})", version, session_id)
            }
            Self::Tzsp {
                encap_protocol,
                endpoints,
            } => {
                write!(
                    f,
                    "tzsp(encap:{} {}↔{})",
                    encap_protocol, endpoints[0], endpoints[1]
                )
            }
            Self::HpErm {
                vlan,
                is_tagged,
                endpoints,
            } => {
                write!(
                    f,
                    "hp-erm(vlan:{} tagged:{} {}↔{})",
                    vlan, is_tagged, endpoints[0], endpoints[1]
                )
            }
            Self::CiscoCmd { sgt } => write!(f, "cisco-cmd(sgt:{})", sgt),
            Self::VnTag { dvif, svif } => write!(f, "vntag(dvif:{} svif:{})", dvif, svif),
            Self::Capwap {
                rid,
                wbid,
                endpoints,
            } => write!(
                f,
                "capwap(rid:{} wbid:{} {}↔{})",
                rid, wbid, endpoints[0], endpoints[1]
            ),
            Self::ArubaWlan { bssid_index } => write!(f, "aruba-wlan(idx:{})", bssid_index),
            Self::Gue { vnid, endpoints } => {
                write!(f, "gue(")?;
                if let Some(id) = vnid {
                    write!(f, "vnid:0x{:x} ", id)?;
                }
                write!(f, "{}↔{})", endpoints[0], endpoints[1])
            }
            Self::Nsh { spi, si } => write!(f, "nsh(spi:{} si:{})", spi, si),
            Self::Srv6 { sid, endpoints } => {
                write!(f, "srv6(sid:{} {}↔{})", sid, endpoints[0], endpoints[1])
            }
            Self::Lisp {
                instance_id,
                endpoints,
            } => {
                write!(f, "lisp(")?;
                if let Some(iid) = instance_id {
                    write!(f, "iid:{} ", iid)?;
                }
                write!(f, "{}↔{})", endpoints[0], endpoints[1])
            }
        }
    }
}

impl From<&LinkLayer<'_>> for SmallVec<[VniLayer; 2]> {
    fn from(value: &LinkLayer<'_>) -> Self {
        match value {
            LinkLayer::Ethernet(EtherHeaderVlan::VLAN8021Q(_, eth8021q)) => {
                let mut sv = SmallVec::<[VniLayer; 2]>::new();
                sv.push(VniLayer::Vlan {
                    vid: eth8021q.vlan_id(),
                });
                sv
            }
            LinkLayer::Ethernet(EtherHeaderVlan::VLAN8021QNested(_, eth8021q, eth8021q_n)) => {
                let mut sv = SmallVec::<[VniLayer; 2]>::new();
                sv.push(VniLayer::Vlan {
                    vid: eth8021q.vlan_id(),
                });
                sv.push(VniLayer::Vlan {
                    vid: eth8021q_n.vlan_id(),
                });
                sv
            }
            LinkLayer::Ethernet(EtherHeaderVlan::VLAN8021QTriple(_, vlans)) => {
                let mut sv = SmallVec::<[VniLayer; 2]>::new();
                for v in *vlans {
                    sv.push(VniLayer::Vlan { vid: v.vlan_id() });
                }
                sv
            }
            _ => SmallVec::<[VniLayer; 2]>::new(),
        }
    }
}

impl TryFrom<&NetworkTunnelLayer<'_>> for VniLayer {
    type Error = ();
    fn try_from(ip_tunnel: &NetworkTunnelLayer<'_>) -> Result<Self, Self::Error> {
        // Extract endpoints from outer IP header if present
        let endpoints: Option<[IpAddr; 2]> = ip_tunnel.outer().and_then(|outer| {
            match outer {
                NetworkLayer::Ipv4(ipv4) => Some([ipv4.src_ip().into(), ipv4.dst_ip().into()]),
                NetworkLayer::Ipv6(ipv6) => Some([ipv6.src_ip().into(), ipv6.dst_ip().into()]),
                NetworkLayer::Mpls(_) => None, // MPLS doesn't have IP endpoints
            }
        });

        // Process the tunnel based on type
        match ip_tunnel.tunnel() {
            TunnelLayer::Vxlan(vxlan) => endpoints.ok_or(()).map(|endpoints| VniLayer::Vxlan {
                vni: vxlan.vni(),
                group_id: vxlan.group_policy_id().unwrap_or(0),
                endpoints,
            }),
            TunnelLayer::VxlanGpe(gpe) => endpoints.ok_or(()).map(|endpoints| VniLayer::VxlanGpe {
                vni: gpe.vni(),
                next_protocol: gpe.next_protocol(),
                endpoints,
            }),
            TunnelLayer::Geneve(geneve) => endpoints.ok_or(()).map(|endpoints| VniLayer::Geneve {
                vni: geneve.header.vni(),
                protocol_type: geneve.header.protocol_type_raw(),
                endpoints,
            }),
            TunnelLayer::Gre(gre) => endpoints.ok_or(()).map(|endpoints| VniLayer::Gre {
                protocol_type: gre.header.protocol_type().into(),
                key: gre.key(),
                endpoints,
            }),
            TunnelLayer::Mpls(stack) => stack
                .iter()
                .next()
                .map(|lbl| VniLayer::Mpls { label: lbl.label() })
                .ok_or(()),
            TunnelLayer::Teredo(_teredo) => endpoints
                .ok_or(())
                .map(|endpoints| VniLayer::Teredo { endpoints }),
            TunnelLayer::Gtpv1(gtp) => endpoints.ok_or(()).map(|endpoints| VniLayer::GtpU {
                teid: gtp.header.teid(),
                endpoints,
            }),
            TunnelLayer::Gtpv2(_gtp) => {
                // GTPv2 is control plane, not a tunnel for VNI purposes
                Err(())
            }
            TunnelLayer::L2tpv2(l2tp) => endpoints.ok_or(()).map(|endpoints| VniLayer::L2tpV2 {
                tunnel_id: l2tp.tunnel_id(),
                session_id: l2tp.session_id(),
                endpoints,
            }),
            TunnelLayer::L2tpv3(l2tp) => endpoints.ok_or(()).map(|endpoints| VniLayer::L2tpV3 {
                session_id: l2tp.session_id(),
                endpoints,
            }),
            TunnelLayer::Nvgre(nvgre) => endpoints.ok_or(()).map(|endpoints| VniLayer::NvGre {
                protocol_type: nvgre.protocol_type_raw(),
                vsid_flowid: nvgre.vsid() << 8 | nvgre.flow_id() as u32,
                endpoints,
            }),
            TunnelLayer::Pbb(pbb) => {
                // PBB (Provider Backbone Bridge) is MAC-in-MAC, doesn't need IP endpoints
                Ok(VniLayer::Pbb {
                    isid: pbb.isid(),
                    bvid: pbb.bvid(),
                })
            }
            TunnelLayer::Stt(stt) => endpoints.ok_or(()).map(|endpoints| VniLayer::Stt {
                context_id: stt.context_id(),
                endpoints,
            }),
            TunnelLayer::Pptp(pptp) => endpoints.ok_or(()).map(|endpoints| VniLayer::Pptp {
                call_id: pptp.header.call_id(),
                endpoints,
            }),
            TunnelLayer::Pppoe(pppoe) => {
                // PPPoE is a Layer 2 tunnel (no outer IP endpoints)
                if pppoe.is_session_data() {
                    Ok(VniLayer::Pppoe {
                        session_id: pppoe.session_id(),
                    })
                } else {
                    Err(())
                }
            }
            TunnelLayer::Ppp(_) => {
                // PPP framing has no session/tunnel identifier of its own
                Err(())
            }
            TunnelLayer::EtherIp(_) => endpoints.ok_or(()).map(|mut endpoints| {
                // No identifier in the header: sort the endpoints so that both
                // directions of the tunnel produce the same layer
                endpoints.sort();
                VniLayer::EtherIp { endpoints }
            }),
            TunnelLayer::Erspan(erspan) => Ok(VniLayer::Erspan {
                version: erspan.version(),
                session_id: erspan.session_id(),
            }),
            TunnelLayer::Tzsp(tzsp) => endpoints.ok_or(()).map(|endpoints| VniLayer::Tzsp {
                encap_protocol: tzsp.encap_protocol(),
                endpoints,
            }),
            TunnelLayer::HpErm(erm) => endpoints.ok_or(()).map(|endpoints| VniLayer::HpErm {
                vlan: erm.vlan(),
                is_tagged: erm.is_tagged(),
                endpoints,
            }),
            TunnelLayer::Vlan(vlan) => Ok(VniLayer::Vlan {
                vid: vlan.vlan_id(),
            }),
            TunnelLayer::CiscoCmd(cmd) => Ok(VniLayer::CiscoCmd {
                sgt: cmd.sgt().unwrap_or(0),
            }),
            TunnelLayer::VnTag(vntag) => Ok(VniLayer::VnTag {
                dvif: vntag.dvif(),
                svif: vntag.svif(),
            }),
            TunnelLayer::Capwap(capwap) => endpoints.ok_or(()).map(|mut endpoints| {
                endpoints.sort();
                VniLayer::Capwap {
                    rid: capwap.rid(),
                    wbid: capwap.wbid(),
                    endpoints,
                }
            }),
            TunnelLayer::ArubaWlan(aruba) => Ok(VniLayer::ArubaWlan {
                bssid_index: aruba.bssid_index,
            }),
            TunnelLayer::Gue(gue) => endpoints.ok_or(()).map(|mut endpoints| {
                let vnid = gue.vnid();
                if vnid.is_none() {
                    endpoints.sort();
                }
                VniLayer::Gue { vnid, endpoints }
            }),
            TunnelLayer::Nsh(nsh) => Ok(VniLayer::Nsh {
                spi: nsh.service_path_id(),
                si: nsh.service_index(),
            }),
            TunnelLayer::Srv6(opt_srh) => {
                let endpoints = endpoints.ok_or(())?;
                let sid = match (opt_srh.and_then(|s| s.final_segment()), ip_tunnel.outer()) {
                    (Some(final_sid), _) => final_sid,
                    (None, Some(NetworkLayer::Ipv6(ipv6))) => ipv6.dst_ip(),
                    _ => {
                        let mut sorted = endpoints;
                        sorted.sort();
                        return Ok(VniLayer::EtherIp { endpoints: sorted });
                    }
                };
                Ok(VniLayer::Srv6 { sid, endpoints })
            }
            TunnelLayer::Lisp(lisp) => endpoints.ok_or(()).map(|mut endpoints| {
                let instance_id = lisp.instance_id();
                if instance_id.is_none() {
                    endpoints.sort();
                }
                VniLayer::Lisp {
                    instance_id,
                    endpoints,
                }
            }),
            TunnelLayer::Ipip(ipip) => {
                // IPIP tunnels have access to outer IP headers embedded in the tunnel
                match ipip.outer_header() {
                    crate::packet::tunnel::ipip::OuterIpHeader::V4(ipv4) => {
                        let src = ipv4.header.src_ip_raw();
                        let dst = ipv4.header.dst_ip_raw();
                        let mut endpoints = [
                            IpAddr::V4(Ipv4Addr::from(src)),
                            IpAddr::V4(Ipv4Addr::from(dst)),
                        ];
                        endpoints.sort();

                        match ipip.tunnel_type() {
                            crate::packet::tunnel::ipip::IpipType::Ipip => {
                                Ok(VniLayer::Ipip { endpoints })
                            }
                            crate::packet::tunnel::ipip::IpipType::Sit => {
                                Ok(VniLayer::Sit { endpoints })
                            }
                            _ => Err(()),
                        }
                    }
                    crate::packet::tunnel::ipip::OuterIpHeader::V6(ipv6) => {
                        let src = ipv6.header.src_ip_raw();
                        let dst = ipv6.header.dst_ip_raw();
                        let mut endpoints = [
                            IpAddr::V6(Ipv6Addr::from(dst)),
                            IpAddr::V6(Ipv6Addr::from(src)),
                        ];
                        endpoints.sort();

                        match ipip.tunnel_type() {
                            crate::packet::tunnel::ipip::IpipType::Ip4in6 => {
                                Ok(VniLayer::Ip4in6 { endpoints })
                            }
                            crate::packet::tunnel::ipip::IpipType::Ip6Tnl => {
                                Ok(VniLayer::Ip6Tnl { endpoints })
                            }
                            _ => Err(()),
                        }
                    }
                }
            }
        }
    }
}

/// Convert a Packet to a VNI layer stack
///
/// This efficiently extracts VNI information from:
/// 1. Link layer (VLAN tags) - produces SmallVec<[VniLayer; 2]>
/// 2. Tunnel layers - each NetworkTunnelLayer converted to VniLayer
///
/// The result is the concatenation of link VNI layers followed by tunnel VNI layers.
/// This operation may fail (returning Err(())) if any tunnel layer cannot be converted.
impl TryFrom<&Packet<'_>> for SmallVec<[VniLayer; 4]> {
    type Error = ();

    fn try_from(packet: &Packet<'_>) -> Result<Self, Self::Error> {
        let mut vni_stack: SmallVec<[VniLayer; 4]> = SmallVec::new();

        // Extract VLAN information from link layer directly into vni_stack
        // This avoids creating a temporary SmallVec
        match packet.link() {
            LinkLayer::Ethernet(EtherHeaderVlan::VLAN8021Q(_, eth8021q)) => {
                vni_stack.push(VniLayer::Vlan {
                    vid: eth8021q.vlan_id(),
                });
            }
            LinkLayer::Ethernet(EtherHeaderVlan::VLAN8021QNested(_, eth8021q, eth8021q_n)) => {
                vni_stack.push(VniLayer::Vlan {
                    vid: eth8021q.vlan_id(),
                });
                vni_stack.push(VniLayer::Vlan {
                    vid: eth8021q_n.vlan_id(),
                });
            }
            LinkLayer::Ethernet(EtherHeaderVlan::VLAN8021QTriple(_, vlans)) => {
                for v in *vlans {
                    vni_stack.push(VniLayer::Vlan { vid: v.vlan_id() });
                }
            }
            _ => {
                // No VLAN, nothing to add
            }
        }

        // Process each tunnel layer
        for network_tunnel in packet.tunnels() {
            if let TunnelLayer::Mpls(stack) = network_tunnel.tunnel() {
                for lbl in stack.iter() {
                    vni_stack.push(VniLayer::Mpls { label: lbl.label() });
                }
                continue;
            }
            // Try to convert NetworkTunnelLayer to VniLayer
            match VniLayer::try_from(network_tunnel) {
                Ok(vni_layer) => vni_stack.push(vni_layer),
                Err(_) => {
                    // Skip tunnels that don't have VNI semantics (like GTPv2 control plane)
                    continue;
                }
            }
        }

        Ok(vni_stack)
    }
}

/// VNI identifier (opaque handle)
///
/// This is an opaque identifier used to reference a specific VNI layer stack
/// in the mapper. The actual value has no semantic meaning outside of the mapper.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct VniId(u32);

impl VniId {
    /// Get the raw u32 value (primarily for debugging/serialization)
    #[inline]
    pub const fn as_u32(&self) -> u32 {
        self.0
    }

    /// Create a VniId from a u32 (primarily for deserialization)
    #[inline]
    pub const fn from_u32(value: u32) -> Self {
        Self(value)
    }
}

impl fmt::Display for VniId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VniId({})", self.0)
    }
}

/// Maps VNI layer stacks to unique identifiers
///
/// This structure maintains bidirectional mappings between VNI layer stacks
/// and unique identifiers using `BTreeMap` instead of `HashMap`.
///
/// # Why BTreeMap instead of HashMap?
///
/// 1. **Avoids expensive hashing**: Computing the hash of `SmallVec<[VniLayer; 4]>`
///    requires hashing each `VniLayer` variant, which contains nested enums, arrays
///    of `IpAddr`, and optional fields. This is computationally expensive.
///
/// 2. **Better cache locality**: BTreeMap stores data in nodes that fit in cache lines,
///    resulting in fewer cache misses than HashMap's scattered buckets.
///
/// 3. **Predictable performance**: O(log n) is consistent and predictable, while
///    HashMap can have worst-case O(n) on hash collisions or resizing.
///
/// 4. **Ordered iteration**: BTreeMap naturally provides ordered iteration, useful
///    for debugging and consistent output.
///
/// 5. **Practical performance**: For typical workloads with thousands of VNI stacks,
///    O(log n) ≈ 10-20 comparisons is faster than computing expensive hashes.
///
/// # Performance Characteristics
///
/// - **Lookup**: O(log n) comparisons using `Ord` implementation
/// - **Insert**: O(log n) with potential node splits
/// - **Memory**: ~60 bytes overhead per node, better locality than HashMap
/// - **No rehashing**: Unlike HashMap, never needs to rehash on growth
///
/// # Thread Safety
///
/// This structure is not thread-safe. If you need concurrent access, wrap it
/// in an appropriate synchronization primitive (e.g., `Mutex`, `RwLock`, `Arc<DashMap>`).
///
/// # Example
///
/// ```ignore
/// use packet_strata::tracker::vni::{VniLayer, VniMapper};
///
/// let mut mapper = VniMapper::new();
///
/// // Create some VNI layers
/// let vlan = VniLayer::vlan(100);
/// let vlan2 = VniLayer::vlan(200);
///
/// // Map a single-layer stack
/// let id1 = mapper.get_or_create_vni_id(&[vlan.clone()]);
///
/// // Map a multi-layer stack (e.g., VLAN + IP tunnel)
/// let id2 = mapper.get_or_create_vni_id(&[vlan, vlan2]);
///
/// // The same stack always gets the same ID
/// let vlan_again = VniLayer::vlan(100);
/// let id3 = mapper.get_or_create_vni_id(&[vlan_again]);
/// assert_eq!(id1, id3);
/// ```
pub struct VniMapper {
    /// Forward mapping: layer stack -> ID (using BTreeMap for efficient ordering)
    forward: BTreeMap<SmallVec<[VniLayer; 4]>, VniId>,
    /// Reverse mapping: ID -> layer stack (using BTreeMap for cache efficiency)
    reverse: BTreeMap<VniId, SmallVec<[VniLayer; 4]>>,
    /// Counter for generating new IDs
    counter: u32,
}

impl VniMapper {
    /// Create a new VNI mapper
    pub fn new() -> Self {
        Self {
            forward: BTreeMap::new(),
            reverse: BTreeMap::new(),
            counter: 0,
        }
    }

    /// Get or create a VNI ID for the given layer stack
    ///
    /// If the exact layer stack already exists, returns its existing ID.
    /// Otherwise, creates a new ID and stores the mapping.
    ///
    /// # Arguments
    ///
    /// * `vni_stack` - Slice of VNI layers (ordered from outermost to innermost)
    ///
    /// # Returns
    ///
    /// A `VniId` that uniquely identifies this layer stack
    #[inline]
    pub fn get_or_create_vni_id(&mut self, vni_stack: &[VniLayer]) -> VniId {
        if let Some(&id) = self.forward.get(vni_stack) {
            return id;
        }

        let stack_vec: SmallVec<[VniLayer; 4]> = vni_stack.iter().cloned().collect();
        self.counter += 1;
        let id = VniId(self.counter);

        self.forward.insert(stack_vec.clone(), id);
        self.reverse.insert(id, stack_vec);

        id
    }

    /// Look up the VNI layer stack for a given ID
    ///
    /// # Arguments
    ///
    /// * `id` - The VNI ID to look up
    ///
    /// # Returns
    ///
    /// `Some(&[VniLayer])` if the ID exists, `None` otherwise
    pub fn lookup_vni(&self, id: VniId) -> Option<&[VniLayer]> {
        self.reverse.get(&id).map(|v| v.as_slice())
    }

    /// Get the number of unique VNI stacks
    pub fn len(&self) -> usize {
        self.reverse.len()
    }

    /// Check if the mapper is empty
    pub fn is_empty(&self) -> bool {
        self.reverse.is_empty()
    }

    /// Clear all mappings and reset the counter
    pub fn clear(&mut self) {
        self.forward.clear();
        self.reverse.clear();
        self.counter = 0;
    }

    /// Get an iterator over all VNI IDs and their layer stacks
    pub fn iter(&self) -> impl Iterator<Item = (VniId, &[VniLayer])> {
        self.reverse
            .iter()
            .map(|(&id, stack)| (id, stack.as_slice()))
    }
}

impl Default for VniMapper {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    // ========================================================================
    // VniError Tests
    // ========================================================================

    #[test]
    fn test_vni_error_display() {
        let err1 = VniError::InvalidHeaderLength;
        assert_eq!(err1.to_string(), "Invalid IP header length");

        let err2 = VniError::InvalidIpVersion;
        assert_eq!(err2.to_string(), "Invalid IP version");
    }

    #[test]
    fn test_vni_error_clone_eq() {
        let err1 = VniError::InvalidHeaderLength;
        let err2 = err1.clone();
        assert_eq!(err1, err2);

        let err3 = VniError::InvalidIpVersion;
        assert_ne!(err1, err3);
    }

    // ========================================================================
    // VniLayer Tests - Construction and Display
    // ========================================================================

    // ========================================================================
    // VniLayer Equality and Ordering Tests
    // ========================================================================

    #[test]
    fn test_vni_layer_equality() {
        let vlan1 = VniLayer::Vlan { vid: 100 };
        let vlan2 = VniLayer::Vlan { vid: 100 };
        let vlan3 = VniLayer::Vlan { vid: 200 };

        assert_eq!(vlan1, vlan2);
        assert_ne!(vlan1, vlan3);

        let mpls1 = VniLayer::Mpls { label: 100 };
        assert_ne!(vlan1, mpls1); // Different variants
    }

    #[test]
    fn test_vni_layer_ordering() {
        let vlan1 = VniLayer::Vlan { vid: 100 };
        let vlan2 = VniLayer::Vlan { vid: 200 };
        let _mpls = VniLayer::Mpls { label: 100 };

        assert!(vlan1 < vlan2);
        // Ordering between different variants depends on enum declaration order
    }

    #[test]
    fn test_vni_layer_clone_hash() {
        let endpoints = [
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        ];

        let vxlan1 = VniLayer::Vxlan {
            vni: 100,
            group_id: 0,
            endpoints,
        };
        let vxlan2 = vxlan1.clone();

        assert_eq!(vxlan1, vxlan2);

        // Test that it can be used in hash-based collections
        use std::collections::HashSet;
        let mut set = HashSet::new();
        set.insert(vxlan1.clone());
        assert!(set.contains(&vxlan2));
    }

    // ========================================================================
    // VniId Tests
    // ========================================================================

    #[test]
    fn test_vni_id_creation() {
        let id = VniId::from_u32(42);
        assert_eq!(id.as_u32(), 42);
    }

    #[test]
    fn test_vni_id_display() {
        let id = VniId::from_u32(100);
        assert_eq!(format!("{}", id), "VniId(100)");
    }

    #[test]
    fn test_vni_id_equality() {
        let id1 = VniId::from_u32(42);
        let id2 = VniId::from_u32(42);
        let id3 = VniId::from_u32(43);

        assert_eq!(id1, id2);
        assert_ne!(id1, id3);
    }

    // ========================================================================
    // VniMapper Tests
    // ========================================================================

    #[test]
    fn test_vni_mapper_new() {
        let mapper = VniMapper::new();
        assert_eq!(mapper.len(), 0);
        assert!(mapper.is_empty());
    }

    #[test]
    fn test_vni_mapper_default() {
        let mapper = VniMapper::default();
        assert_eq!(mapper.len(), 0);
        assert!(mapper.is_empty());
    }

    #[test]
    fn test_vni_mapper_single_layer() {
        let mut mapper = VniMapper::new();
        let vlan = VniLayer::Vlan { vid: 100 };

        let id = mapper.get_or_create_vni_id(std::slice::from_ref(&vlan));
        assert_eq!(mapper.len(), 1);
        assert!(!mapper.is_empty());

        // Same stack should return same ID
        let id2 = mapper.get_or_create_vni_id(std::slice::from_ref(&vlan));
        assert_eq!(id, id2);
        assert_eq!(mapper.len(), 1); // No new entry created

        // Lookup should work
        let stack = mapper.lookup_vni(id).unwrap();
        assert_eq!(stack.len(), 1);
        assert_eq!(stack[0], vlan);
    }

    #[test]
    fn test_vni_mapper_multi_layer() {
        let mut mapper = VniMapper::new();
        let vlan1 = VniLayer::Vlan { vid: 100 };
        let vlan2 = VniLayer::Vlan { vid: 200 };

        let id = mapper.get_or_create_vni_id(&[vlan1.clone(), vlan2.clone()]);
        assert_eq!(mapper.len(), 1);

        let stack = mapper.lookup_vni(id).unwrap();
        assert_eq!(stack.len(), 2);
        assert_eq!(stack[0], vlan1);
        assert_eq!(stack[1], vlan2);
    }

    #[test]
    fn test_vni_mapper_different_stacks() {
        let mut mapper = VniMapper::new();
        let vlan100 = VniLayer::Vlan { vid: 100 };
        let vlan200 = VniLayer::Vlan { vid: 200 };
        let mpls = VniLayer::Mpls { label: 1000 };

        let id1 = mapper.get_or_create_vni_id(std::slice::from_ref(&vlan100));
        let id2 = mapper.get_or_create_vni_id(std::slice::from_ref(&vlan200));
        let id3 = mapper.get_or_create_vni_id(&[vlan100.clone(), mpls.clone()]);

        assert_ne!(id1, id2);
        assert_ne!(id1, id3);
        assert_ne!(id2, id3);
        assert_eq!(mapper.len(), 3);
    }

    #[test]
    fn test_vni_mapper_order_matters() {
        let mut mapper = VniMapper::new();
        let vlan = VniLayer::Vlan { vid: 100 };
        let mpls = VniLayer::Mpls { label: 1000 };

        let id1 = mapper.get_or_create_vni_id(&[vlan.clone(), mpls.clone()]);
        let id2 = mapper.get_or_create_vni_id(&[mpls.clone(), vlan.clone()]);

        // Order matters - these should be different
        assert_ne!(id1, id2);
        assert_eq!(mapper.len(), 2);
    }

    #[test]
    fn test_vni_mapper_lookup_nonexistent() {
        let mapper = VniMapper::new();
        let id = VniId::from_u32(999);

        assert!(mapper.lookup_vni(id).is_none());
    }

    #[test]
    fn test_vni_mapper_clear() {
        let mut mapper = VniMapper::new();
        let vlan = VniLayer::Vlan { vid: 100 };

        let id1 = mapper.get_or_create_vni_id(std::slice::from_ref(&vlan));
        assert_eq!(mapper.len(), 1);

        mapper.clear();
        assert_eq!(mapper.len(), 0);
        assert!(mapper.is_empty());

        // After clear, lookup should fail
        assert!(mapper.lookup_vni(id1).is_none());

        // New ID should start from 1 again
        let id2 = mapper.get_or_create_vni_id(&[vlan]);
        assert_eq!(id2.as_u32(), 1);
    }

    #[test]
    fn test_vni_mapper_iter() {
        let mut mapper = VniMapper::new();
        let vlan1 = VniLayer::Vlan { vid: 100 };
        let vlan2 = VniLayer::Vlan { vid: 200 };
        let mpls = VniLayer::Mpls { label: 1000 };

        mapper.get_or_create_vni_id(std::slice::from_ref(&vlan1));
        mapper.get_or_create_vni_id(std::slice::from_ref(&vlan2));
        mapper.get_or_create_vni_id(std::slice::from_ref(&mpls));

        let entries: Vec<_> = mapper.iter().collect();
        assert_eq!(entries.len(), 3);

        // Check that all stacks are present
        let stacks: Vec<_> = entries.iter().map(|(_, stack)| stack).collect();
        assert!(stacks.iter().any(|s| s.len() == 1 && s[0] == vlan1));
        assert!(stacks.iter().any(|s| s.len() == 1 && s[0] == vlan2));
        assert!(stacks.iter().any(|s| s.len() == 1 && s[0] == mpls));
    }

    #[test]
    fn test_vni_mapper_counter_increment() {
        let mut mapper = VniMapper::new();
        let vlan1 = VniLayer::Vlan { vid: 100 };
        let vlan2 = VniLayer::Vlan { vid: 200 };
        let vlan3 = VniLayer::Vlan { vid: 300 };

        let id1 = mapper.get_or_create_vni_id(&[vlan1]);
        let id2 = mapper.get_or_create_vni_id(&[vlan2]);
        let id3 = mapper.get_or_create_vni_id(&[vlan3]);

        assert_eq!(id1.as_u32(), 1);
        assert_eq!(id2.as_u32(), 2);
        assert_eq!(id3.as_u32(), 3);
    }

    // ========================================================================
    // Complex Scenario Tests
    // ========================================================================

    #[test]
    fn test_complex_tunnel_stack() {
        let mut mapper = VniMapper::new();
        let endpoints = [
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        ];

        // Complex stack: VLAN + VXLAN + VLAN (nested virtualization)
        let outer_vlan = VniLayer::Vlan { vid: 100 };
        let vxlan = VniLayer::Vxlan {
            vni: 5000,
            group_id: 0,
            endpoints,
        };
        let inner_vlan = VniLayer::Vlan { vid: 200 };

        let id =
            mapper.get_or_create_vni_id(&[outer_vlan.clone(), vxlan.clone(), inner_vlan.clone()]);

        let stack = mapper.lookup_vni(id).unwrap();
        assert_eq!(stack.len(), 3);
        assert_eq!(stack[0], outer_vlan);
        assert_eq!(stack[1], vxlan);
        assert_eq!(stack[2], inner_vlan);
    }

    #[test]
    fn test_multiple_tunnel_types() {
        let mut mapper = VniMapper::new();
        let endpoints_v4 = [
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)),
        ];
        let endpoints_v6 = [
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
        ];

        let vxlan = VniLayer::Vxlan {
            vni: 100,
            group_id: 0,
            endpoints: endpoints_v4,
        };
        let geneve = VniLayer::Geneve {
            vni: 200,
            protocol_type: 0x6558,
            endpoints: endpoints_v6,
        };
        let gre = VniLayer::Gre {
            protocol_type: 0x0800,
            key: Some(300),
            endpoints: endpoints_v4,
        };

        let id1 = mapper.get_or_create_vni_id(&[vxlan]);
        let id2 = mapper.get_or_create_vni_id(&[geneve]);
        let id3 = mapper.get_or_create_vni_id(&[gre]);

        assert_eq!(mapper.len(), 3);
        assert_ne!(id1, id2);
        assert_ne!(id2, id3);
        assert_ne!(id1, id3);
    }

    #[test]
    fn test_empty_stack() {
        let mut mapper = VniMapper::new();
        let id = mapper.get_or_create_vni_id(&[]);

        assert_eq!(mapper.len(), 1);
        let stack = mapper.lookup_vni(id).unwrap();
        assert_eq!(stack.len(), 0);
    }

    #[test]
    fn test_vni_mapper_reuse_after_partial_clear() {
        let mut mapper = VniMapper::new();
        let vlan = VniLayer::Vlan { vid: 100 };

        let id1 = mapper.get_or_create_vni_id(std::slice::from_ref(&vlan));
        assert_eq!(id1.as_u32(), 1);

        mapper.clear();

        let id2 = mapper.get_or_create_vni_id(&[vlan]);
        assert_eq!(id2.as_u32(), 1); // Counter resets
    }

    // ========================================================================
    // Edge Cases and Boundary Tests
    // ========================================================================

    #[test]
    fn test_max_vlan_id() {
        let vlan = VniLayer::Vlan { vid: 4095 }; // Max 12-bit value
        assert_eq!(format!("{}", vlan), "vlan(4095)");
    }

    #[test]
    fn test_max_mpls_label() {
        let mpls = VniLayer::Mpls { label: 0xFFFFF }; // Max 20-bit value
        assert_eq!(format!("{}", mpls), "mpls(1048575)");
    }

    #[test]
    fn test_vxlan_24bit_vni() {
        let endpoints = [
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        ];

        let vxlan = VniLayer::Vxlan {
            vni: 0xFFFFFF, // Max 24-bit value
            group_id: 0,
            endpoints,
        };
        assert!(format!("{}", vxlan).contains("vni:16777215"));
    }

    #[test]
    fn test_mixed_ipv4_ipv6_endpoints() {
        // While unusual, the type system allows mixed IP versions in comparisons
        let endpoints1 = [
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        ];
        let endpoints2 = [
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
        ];

        let ipip_v4 = VniLayer::Ipip {
            endpoints: endpoints1,
        };
        let ipip_v6 = VniLayer::Ip6Tnl {
            endpoints: endpoints2,
        };

        assert_ne!(ipip_v4, ipip_v6);
    }

    #[test]
    fn test_vni_layer_size() {
        // Ensure VniLayer variants don't grow unexpectedly
        use std::mem::size_of;

        // This is a regression test - if size increases significantly, investigate
        let size = size_of::<VniLayer>();

        // VniLayer should be reasonably sized (less than 64 bytes on 64-bit systems)
        // The largest variant is likely Stt or one with [IpAddr; 2] which is 2*32=64 bytes for IPv6
        assert!(
            size <= 128,
            "VniLayer size is {}, expected <= 128 bytes",
            size
        );
    }

    #[test]
    fn test_smallvec_inline_capacity() {
        // Verify that SmallVec doesn't allocate for common cases
        let vlan1 = VniLayer::Vlan { vid: 100 };
        let vlan2 = VniLayer::Vlan { vid: 200 };

        let mut sv = SmallVec::<[VniLayer; 4]>::new();
        sv.push(vlan1);
        sv.push(vlan2);

        // With capacity 4, this should not spill to heap
        assert!(!sv.spilled());
    }

    #[test]
    fn test_btreemap_ordering() {
        let mut mapper = VniMapper::new();

        // Insert in non-sequential order
        let vlan200 = VniLayer::Vlan { vid: 200 };
        let vlan100 = VniLayer::Vlan { vid: 100 };
        let vlan300 = VniLayer::Vlan { vid: 300 };

        mapper.get_or_create_vni_id(&[vlan200]);
        mapper.get_or_create_vni_id(&[vlan100]);
        mapper.get_or_create_vni_id(&[vlan300]);

        // BTreeMap should maintain some order
        let entries: Vec<_> = mapper.iter().collect();
        assert_eq!(entries.len(), 3);
    }

    // ========================================================================
    // From<LinkLayer> Conversion Tests
    // ========================================================================
    // Note: Testing From<LinkLayer> requires constructing actual packet bytes
    // which is complex. The implementation is straightforward pattern matching,
    // so we rely on integration tests for full coverage.

    // ========================================================================
    // From<IpTunnel> Conversion Tests
    // ========================================================================
    // Note: Testing From<IpTunnel> requires constructing actual tunnel packets
    // which is complex. The implementation is tested through integration tests.

    #[test]
    fn test_vni_layer_debug_format() {
        // Verify Debug trait works for all variants
        let vlan = VniLayer::Vlan { vid: 100 };
        let debug_str = format!("{:?}", vlan);
        assert!(debug_str.contains("Vlan"));
        assert!(debug_str.contains("100"));
    }

    #[test]
    fn test_multiple_identical_stacks() {
        let mut mapper = VniMapper::new();
        let endpoints = [
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        ];

        let vxlan1 = VniLayer::Vxlan {
            vni: 100,
            group_id: 0,
            endpoints,
        };
        let vxlan2 = VniLayer::Vxlan {
            vni: 100,
            group_id: 0,
            endpoints,
        };

        let id1 = mapper.get_or_create_vni_id(&[vxlan1]);
        let id2 = mapper.get_or_create_vni_id(&[vxlan2]);

        // Should get same ID for identical stacks
        assert_eq!(id1, id2);
        assert_eq!(mapper.len(), 1);
    }

    #[test]
    fn test_endpoint_ordering_consistency() {
        let endpoints1 = [
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        ];
        let endpoints2 = [
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        ];

        let ipip1 = VniLayer::Ipip {
            endpoints: endpoints1,
        };
        let ipip2 = VniLayer::Ipip {
            endpoints: endpoints2,
        };

        // Different endpoint order should be different
        assert_ne!(ipip1, ipip2);
    }

    #[test]
    fn test_gre_with_and_without_key() {
        let mut mapper = VniMapper::new();
        let endpoints = [
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        ];

        let gre_no_key = VniLayer::Gre {
            protocol_type: 0x0800,
            key: None,
            endpoints,
        };
        let gre_with_key = VniLayer::Gre {
            protocol_type: 0x0800,
            key: Some(100),
            endpoints,
        };

        let id1 = mapper.get_or_create_vni_id(&[gre_no_key]);
        let id2 = mapper.get_or_create_vni_id(&[gre_with_key]);

        assert_ne!(id1, id2);
        assert_eq!(mapper.len(), 2);
    }

    #[test]
    fn test_vni_mapper_with_all_layer_types() {
        let mut mapper = VniMapper::new();
        let endpoints_v4 = [
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        ];
        let endpoints_v6 = [
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
        ];

        // Create one of each layer type
        let layers = vec![
            VniLayer::Vlan { vid: 100 },
            VniLayer::Mpls { label: 1000 },
            VniLayer::Gre {
                protocol_type: 0x0800,
                key: None,
                endpoints: endpoints_v4,
            },
            VniLayer::NvGre {
                protocol_type: 0x6558,
                vsid_flowid: 100,
                endpoints: endpoints_v4,
            },
            VniLayer::Vxlan {
                vni: 5000,
                group_id: 0,
                endpoints: endpoints_v4,
            },
            VniLayer::Geneve {
                vni: 1000,
                protocol_type: 0x6558,
                endpoints: endpoints_v6,
            },
            VniLayer::Ipip {
                endpoints: endpoints_v4,
            },
            VniLayer::Ip4in6 {
                endpoints: endpoints_v6,
            },
            VniLayer::Sit {
                endpoints: endpoints_v4,
            },
            VniLayer::Ip6Tnl {
                endpoints: endpoints_v6,
            },
            VniLayer::GtpU {
                teid: 0x12345678,
                endpoints: endpoints_v4,
            },
            VniLayer::Teredo {
                endpoints: endpoints_v4,
            },
            VniLayer::L2tpV2 {
                tunnel_id: 100,
                session_id: 200,
                endpoints: endpoints_v4,
            },
            VniLayer::L2tpV3 {
                session_id: 0xabcdef,
                endpoints: endpoints_v6,
            },
            VniLayer::Pbb {
                isid: 0x123456,
                bvid: Some(100),
            },
            VniLayer::Stt {
                context_id: 0x123456789abcdef0,
                endpoints: endpoints_v4,
            },
            VniLayer::Pptp {
                call_id: 1234,
                endpoints: endpoints_v4,
            },
            VniLayer::EtherIp {
                endpoints: endpoints_v4,
            },
        ];

        // Each should get a unique ID
        let mut ids = Vec::new();
        for layer in &layers {
            let id = mapper.get_or_create_vni_id(std::slice::from_ref(layer));
            ids.push(id);
        }

        assert_eq!(mapper.len(), layers.len());

        // All IDs should be unique
        for i in 0..ids.len() {
            for j in (i + 1)..ids.len() {
                assert_ne!(
                    ids[i], ids[j],
                    "IDs at positions {} and {} should be different",
                    i, j
                );
            }
        }
    }

    #[test]
    fn test_vni_id_ordering() {
        let id1 = VniId::from_u32(1);
        let id2 = VniId::from_u32(2);
        let id3 = VniId::from_u32(2);

        assert!(id1 < id2);
        assert_eq!(id2, id3);
        assert!(id1 != id2);
    }

    #[test]
    fn test_smallvec_spill_behavior() {
        // Test that we can handle more than inline capacity
        let vlan1 = VniLayer::Vlan { vid: 100 };
        let vlan2 = VniLayer::Vlan { vid: 200 };
        let vlan3 = VniLayer::Vlan { vid: 300 };
        let vlan4 = VniLayer::Vlan { vid: 400 };
        let vlan5 = VniLayer::Vlan { vid: 500 };

        let mut sv = SmallVec::<[VniLayer; 4]>::new();
        sv.push(vlan1);
        sv.push(vlan2);
        sv.push(vlan3);
        sv.push(vlan4);

        assert!(!sv.spilled()); // Should still be inline with capacity 4

        sv.push(vlan5);
        assert!(sv.spilled()); // Should spill to heap now
        assert_eq!(sv.len(), 5);
    }

    #[test]
    fn test_vni_mapper_consistency_after_many_insertions() {
        let mut mapper = VniMapper::new();

        // Insert many unique stacks
        for i in 0..100 {
            let vlan = VniLayer::Vlan { vid: i };
            mapper.get_or_create_vni_id(&[vlan]);
        }

        assert_eq!(mapper.len(), 100);

        // Verify all can be looked up
        for i in 1..=100 {
            let id = VniId::from_u32(i);
            assert!(mapper.lookup_vni(id).is_some());
        }
    }

    #[test]
    fn test_vni_error_is_error_trait() {
        use std::error::Error;

        let err = VniError::InvalidHeaderLength;
        let _: &dyn Error = &err; // Should compile

        // Test error source (should be None for these simple errors)
        assert!(err.source().is_none());
    }

    // ========================================================================
    // Regression Tests - Complex Scenarios
    // ========================================================================

    #[test]
    fn test_regression_vni_mapper_id_stability() {
        // Regression: VNI IDs should be stable across multiple gets
        let mut mapper = VniMapper::new();
        let endpoints = [
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        ];

        let vxlan = VniLayer::Vxlan {
            vni: 5000,
            group_id: 0,
            endpoints,
        };

        let id1 = mapper.get_or_create_vni_id(std::slice::from_ref(&vxlan));
        let id2 = mapper.get_or_create_vni_id(std::slice::from_ref(&vxlan));
        let id3 = mapper.get_or_create_vni_id(std::slice::from_ref(&vxlan));

        assert_eq!(id1, id2);
        assert_eq!(id2, id3);
        assert_eq!(mapper.len(), 1);
    }

    #[test]
    fn test_regression_vni_layer_protocol_type_variations() {
        // Regression: Different protocol types should create different VNI layers
        let endpoints = [
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)),
        ];

        let gre_ipv4 = VniLayer::Gre {
            protocol_type: 0x0800, // IPv4
            key: None,
            endpoints,
        };

        let gre_ipv6 = VniLayer::Gre {
            protocol_type: 0x86DD, // IPv6
            key: None,
            endpoints,
        };

        assert_ne!(gre_ipv4, gre_ipv6);
    }

    #[test]
    fn test_regression_vxlan_group_id_zero_vs_nonzero() {
        // Regression: group_id=0 and group_id!=0 should be different
        let endpoints = [
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        ];

        let vxlan1 = VniLayer::Vxlan {
            vni: 100,
            group_id: 0,
            endpoints,
        };

        let vxlan2 = VniLayer::Vxlan {
            vni: 100,
            group_id: 1,
            endpoints,
        };

        assert_ne!(vxlan1, vxlan2);
    }

    #[test]
    fn test_regression_nvgre_vsid_flowid_encoding() {
        // Regression: VSID and FlowID should be properly encoded in 32-bit field
        let endpoints = [
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        ];

        // VSID is 24 bits, FlowID is 8 bits
        let vsid: u32 = 0x123456;
        let flow_id: u8 = 0xAB;
        let combined = (vsid << 8) | flow_id as u32;

        let _nvgre = VniLayer::NvGre {
            protocol_type: 0x6558,
            vsid_flowid: combined,
            endpoints,
        };
    }

    #[test]
    fn test_regression_pbb_with_optional_bvid() {
        // Regression: PBB with and without bvid should be different
        let pbb1 = VniLayer::Pbb {
            isid: 0x123456,
            bvid: None,
        };

        let pbb2 = VniLayer::Pbb {
            isid: 0x123456,
            bvid: Some(0),
        };

        let pbb3 = VniLayer::Pbb {
            isid: 0x123456,
            bvid: Some(100),
        };

        assert_ne!(pbb1, pbb2);
        assert_ne!(pbb2, pbb3);
    }

    #[test]
    fn test_regression_l2tp_versions_distinct() {
        // Regression: L2TPv2 and L2TPv3 should be distinct even with similar IDs
        let endpoints = [
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        ];

        let l2tpv2 = VniLayer::L2tpV2 {
            tunnel_id: 100,
            session_id: 200,
            endpoints,
        };

        let l2tpv3 = VniLayer::L2tpV3 {
            session_id: 200,
            endpoints,
        };

        // Different variants, should not be equal
        assert_ne!(format!("{:?}", l2tpv2), format!("{:?}", l2tpv3));
    }

    #[test]
    fn test_regression_endpoint_ipv4_vs_ipv6() {
        // Regression: IPv4 and IPv6 endpoints should create different layers
        let endpoints_v4 = [
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        ];

        let endpoints_v6 = [
            IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0x0a00, 0x0001)),
            IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0x0a00, 0x0002)),
        ];

        let ipip_v4 = VniLayer::Ipip {
            endpoints: endpoints_v4,
        };
        let ipip_v6_as_ip6tnl = VniLayer::Ip6Tnl {
            endpoints: endpoints_v6,
        };

        // Different types and IP versions
        assert_ne!(format!("{:?}", ipip_v4), format!("{:?}", ipip_v6_as_ip6tnl));
    }

    #[test]
    fn test_regression_vni_mapper_large_scale() {
        // Regression: Mapper should handle many unique stacks efficiently
        let mut mapper = VniMapper::new();
        let mut all_ids = Vec::new();

        // Create 1000 unique VNI stacks
        for i in 0..1000 {
            let vlan = VniLayer::Vlan { vid: i };
            let id = mapper.get_or_create_vni_id(&[vlan]);
            all_ids.push(id);
        }

        assert_eq!(mapper.len(), 1000);

        // All IDs should be unique
        for i in 0..all_ids.len() {
            for j in (i + 1)..all_ids.len() {
                assert_ne!(all_ids[i], all_ids[j]);
            }
        }

        // All should be retrievable
        for (idx, id) in all_ids.iter().enumerate() {
            let stack = mapper.lookup_vni(*id).unwrap();
            assert_eq!(stack.len(), 1);
            match &stack[0] {
                VniLayer::Vlan { vid } => {
                    assert_eq!(*vid, idx as u16);
                }
                _ => panic!("Expected Vlan variant"),
            }
        }
    }

    #[test]
    fn test_regression_deep_vni_stack() {
        // Regression: Test deeply nested VNI stacks (beyond SmallVec inline capacity)
        let mut mapper = VniMapper::new();
        let endpoints = [
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        ];

        let layers = vec![
            VniLayer::Vlan { vid: 100 },
            VniLayer::Mpls { label: 1000 },
            VniLayer::Vlan { vid: 200 },
            VniLayer::Vxlan {
                vni: 5000,
                group_id: 0,
                endpoints,
            },
            VniLayer::Vlan { vid: 300 },
            VniLayer::Mpls { label: 2000 },
        ];

        let id = mapper.get_or_create_vni_id(&layers);
        let retrieved = mapper.lookup_vni(id).unwrap();

        assert_eq!(retrieved.len(), layers.len());
        for (i, layer) in layers.iter().enumerate() {
            assert_eq!(&retrieved[i], layer);
        }
    }

    // ========================================================================
    // TryFrom<&Packet> Conversion Tests
    // ========================================================================

    #[test]
    fn test_packet_to_vni_empty() {
        use crate::packet::iter::LinkType;
        use crate::packet::{Packet, ParseMode};

        // Simple Ethernet + IPv4 packet (no VLAN, no tunnel)
        let packet_bytes = vec![
            // Ethernet header
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // dst MAC
            0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, // src MAC
            0x08, 0x00, // EtherType: IPv4
            // IPv4 header (minimal, 20 bytes)
            0x45, 0x00, 0x00, 0x1c, // version, IHL, DSCP, total length (28)
            0x00, 0x00, 0x00, 0x00, // ID, flags
            0x40, 0x01, 0x00, 0x00, // TTL, protocol (ICMP), checksum
            0x0a, 0x00, 0x00, 0x01, // src IP
            0x0a, 0x00, 0x00, 0x02, // dst IP
            // ICMP Echo Request
            0x08, 0x00, 0x00, 0x00, // type, code, checksum
            0x00, 0x01, 0x00, 0x01, // ID, sequence
        ];

        let packet = Packet::from_bytes(&packet_bytes, LinkType::Ethernet, ParseMode::Outermost)
            .expect("Should parse packet");

        let vni_stack: SmallVec<[VniLayer; 4]> =
            (&packet).try_into().expect("Should convert to VNI stack");

        // No VLAN, no tunnel = empty VNI stack
        assert_eq!(vni_stack.len(), 0);
    }

    #[test]
    fn test_packet_to_vni_vlan_only() {
        use crate::packet::iter::LinkType;
        use crate::packet::{Packet, ParseMode};

        // Ethernet + 802.1Q VLAN + IPv4
        let packet_bytes = vec![
            // Ethernet header
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // dst MAC
            0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, // src MAC
            0x81, 0x00, // EtherType: 802.1Q
            // VLAN tag
            0x00, 0x64, // PCP=0, DEI=0, VID=100
            0x08, 0x00, // EtherType: IPv4
            // IPv4 header
            0x45, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x00, 0x00, 0x40, 0x01, 0x00, 0x00, 0x0a, 0x00,
            0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, // ICMP
            0x08, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01,
        ];

        let packet = Packet::from_bytes(&packet_bytes, LinkType::Ethernet, ParseMode::Outermost)
            .expect("Should parse packet");

        let vni_stack: SmallVec<[VniLayer; 4]> =
            (&packet).try_into().expect("Should convert to VNI stack");

        // Should have 1 VLAN layer
        assert_eq!(vni_stack.len(), 1);
        assert!(matches!(vni_stack[0], VniLayer::Vlan { vid: 100 }));
    }

    #[test]
    fn test_packet_to_vni_vxlan_tunnel() {
        use crate::packet::iter::LinkType;
        use crate::packet::{Packet, ParseMode};

        // Create a VXLAN packet: Ethernet + IPv4 + UDP + VXLAN + inner Ethernet
        let mut packet_bytes = Vec::new();

        // Outer Ethernet
        packet_bytes.extend_from_slice(&[
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // dst MAC
            0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, // src MAC
            0x08, 0x00, // EtherType: IPv4
        ]);

        // Outer IPv4
        packet_bytes.extend_from_slice(&[
            0x45, 0x00, 0x00, 0x3c, // version, IHL, total length (60 bytes)
            0x00, 0x00, 0x00, 0x00, // ID, flags
            0x40, 0x11, 0x00, 0x00, // TTL=64, protocol=UDP, checksum
            10, 0, 0, 1, // src IP: 10.0.0.1
            10, 0, 0, 2, // dst IP: 10.0.0.2
        ]);

        // UDP header
        packet_bytes.extend_from_slice(&[
            0x30, 0x39, // src port: 12345
            0x12, 0xb5, // dst port: 4789 (VXLAN)
            0x00, 0x28, // length: 40 bytes
            0x00, 0x00, // checksum
        ]);

        // VXLAN header
        packet_bytes.extend_from_slice(&[
            0x08, 0x00, 0x00, 0x00, // flags (I=1)
            0x00, 0x01, 0xf4, 0x00, // VNI=500 (0x1f4)
        ]);

        // Inner Ethernet
        packet_bytes.extend_from_slice(&[
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x08,
            0x00, // EtherType: IPv4
        ]);

        // Inner IPv4 (with ICMP)
        packet_bytes.extend_from_slice(&[
            0x45, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x00, 0x00, 0x40, 0x01, 0x00, 0x00, 192, 168, 1, 1,
            192, 168, 1, 2, // ICMP
            0x08, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01,
        ]);

        let packet = Packet::from_bytes(&packet_bytes, LinkType::Ethernet, ParseMode::Innermost)
            .expect("Should parse VXLAN packet");

        let vni_stack: SmallVec<[VniLayer; 4]> =
            (&packet).try_into().expect("Should convert to VNI stack");

        // Should have 1 VXLAN tunnel layer
        assert_eq!(vni_stack.len(), 1);
        match &vni_stack[0] {
            VniLayer::Vxlan { vni, endpoints, .. } => {
                assert_eq!(*vni, 500);
                // Check endpoints are the outer IPs
                assert!(endpoints.contains(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
                assert!(endpoints.contains(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))));
            }
            _ => panic!("Expected VXLAN layer"),
        }
    }

    #[test]
    fn test_packet_to_vni_vlan_plus_vxlan() {
        use crate::packet::iter::LinkType;
        use crate::packet::{Packet, ParseMode};

        // VLAN + VXLAN tunnel
        let mut packet_bytes = Vec::new();

        // Outer Ethernet with VLAN
        packet_bytes.extend_from_slice(&[
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x81,
            0x00, // EtherType: 802.1Q
            0x00, 0xc8, // VID=200
            0x08, 0x00, // EtherType: IPv4
        ]);

        // Outer IPv4
        packet_bytes.extend_from_slice(&[
            0x45, 0x00, 0x00, 0x3c, 0x00, 0x00, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00, 172, 16, 0, 1,
            172, 16, 0, 2,
        ]);

        // UDP
        packet_bytes.extend_from_slice(&[0x30, 0x39, 0x12, 0xb5, 0x00, 0x28, 0x00, 0x00]);

        // VXLAN
        packet_bytes.extend_from_slice(&[
            0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, // VNI=10
        ]);

        // Inner Ethernet
        packet_bytes.extend_from_slice(&[
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x08, 0x00,
        ]);

        // Inner IPv4
        packet_bytes.extend_from_slice(&[
            0x45, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x00, 0x00, 0x40, 0x01, 0x00, 0x00, 192, 168, 1, 1,
            192, 168, 1, 2, // ICMP
            0x08, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01,
        ]);

        let packet = Packet::from_bytes(&packet_bytes, LinkType::Ethernet, ParseMode::Innermost)
            .expect("Should parse packet");

        let vni_stack: SmallVec<[VniLayer; 4]> =
            (&packet).try_into().expect("Should convert to VNI stack");

        // In Innermost mode, the parser overrides the link layer with the inner Ethernet,
        // so we only get the VXLAN tunnel (the outer VLAN is lost)
        assert_eq!(
            vni_stack.len(),
            1,
            "Expected 1 layer (VXLAN only), got {}",
            vni_stack.len()
        );

        // Should be VXLAN
        match &vni_stack[0] {
            VniLayer::Vxlan { vni, endpoints, .. } => {
                assert_eq!(*vni, 10);
                // Verify endpoints
                assert!(endpoints.contains(&IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1))));
                assert!(endpoints.contains(&IpAddr::V4(Ipv4Addr::new(172, 16, 0, 2))));
            }
            _ => panic!("Expected VXLAN layer"),
        }
    }

    #[test]
    fn test_packet_to_vni_nested_vlan() {
        use crate::packet::iter::LinkType;
        use crate::packet::{Packet, ParseMode};

        // Q-in-Q (nested VLAN)
        let packet_bytes = vec![
            // Ethernet
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x81,
            0x00, // EtherType: 802.1Q
            0x00, 0x64, // Outer VLAN: VID=100
            0x81, 0x00, // EtherType: 802.1Q (nested)
            0x00, 0xc8, // Inner VLAN: VID=200
            0x08, 0x00, // EtherType: IPv4
            // IPv4
            0x45, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x00, 0x00, 0x40, 0x01, 0x00, 0x00, 0x0a, 0x00,
            0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, // ICMP
            0x08, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01,
        ];

        let packet = Packet::from_bytes(&packet_bytes, LinkType::Ethernet, ParseMode::Outermost)
            .expect("Should parse packet");

        let vni_stack: SmallVec<[VniLayer; 4]> =
            (&packet).try_into().expect("Should convert to VNI stack");

        // Should have 2 VLAN layers
        assert_eq!(vni_stack.len(), 2);
        assert!(matches!(vni_stack[0], VniLayer::Vlan { vid: 100 }));
        assert!(matches!(vni_stack[1], VniLayer::Vlan { vid: 200 }));
    }

    #[test]
    fn test_packet_to_vni_with_vni_mapper() {
        use crate::packet::iter::LinkType;
        use crate::packet::{Packet, ParseMode};

        // Test integration with VniMapper
        let packet_bytes = vec![
            // Ethernet with VLAN
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x81, 0x00,
            0x01, 0x2c, // VID=300
            0x08, 0x00, // IPv4
            0x45, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x00, 0x00, 0x40, 0x01, 0x00, 0x00, 0x0a, 0x00,
            0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, // ICMP
            0x08, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01,
        ];

        let packet = Packet::from_bytes(&packet_bytes, LinkType::Ethernet, ParseMode::Outermost)
            .expect("Should parse packet");

        let vni_stack: SmallVec<[VniLayer; 4]> =
            (&packet).try_into().expect("Should convert to VNI stack");

        // Use with VniMapper
        let mut mapper = VniMapper::new();
        let vni_id = mapper.get_or_create_vni_id(&vni_stack);

        // Should be able to look it up
        let retrieved = mapper.lookup_vni(vni_id).unwrap();
        assert_eq!(retrieved.len(), 1);
        assert!(matches!(retrieved[0], VniLayer::Vlan { vid: 300 }));
    }

    #[test]
    fn test_regression_vni_id_u32_boundary() {
        // Regression: Test VniId at various u32 boundaries
        let id_zero = VniId::from_u32(0);
        let id_max = VniId::from_u32(u32::MAX);
        let id_mid = VniId::from_u32(u32::MAX / 2);

        assert_eq!(id_zero.as_u32(), 0);
        assert_eq!(id_max.as_u32(), u32::MAX);
        assert_eq!(id_mid.as_u32(), u32::MAX / 2);

        assert_ne!(id_zero, id_max);
        assert_ne!(id_mid, id_max);
    }

    #[test]
    fn test_regression_mapper_clear_and_reuse() {
        // Regression: After clear, mapper should work exactly as new
        let mut mapper = VniMapper::new();
        let vlan = VniLayer::Vlan { vid: 100 };

        // First cycle
        let id1 = mapper.get_or_create_vni_id(std::slice::from_ref(&vlan));
        assert_eq!(id1.as_u32(), 1);
        assert_eq!(mapper.len(), 1);

        // Clear
        mapper.clear();
        assert_eq!(mapper.len(), 0);
        assert!(mapper.is_empty());

        // Second cycle - should behave identically
        let id2 = mapper.get_or_create_vni_id(std::slice::from_ref(&vlan));
        assert_eq!(id2.as_u32(), 1); // Counter resets
        assert_eq!(mapper.len(), 1);

        // Third cycle with different VLAN
        let vlan2 = VniLayer::Vlan { vid: 200 };
        let id3 = mapper.get_or_create_vni_id(&[vlan2]);
        assert_eq!(id3.as_u32(), 2);
        assert_eq!(mapper.len(), 2);
    }

    #[test]
    fn test_regression_mixed_tunnel_stack_uniqueness() {
        // Regression: Complex stacks with similar components should be unique
        let mut mapper = VniMapper::new();
        let endpoints = [
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        ];

        let vlan100 = VniLayer::Vlan { vid: 100 };
        let vlan200 = VniLayer::Vlan { vid: 200 };
        let vxlan = VniLayer::Vxlan {
            vni: 5000,
            group_id: 0,
            endpoints,
        };

        // Different orderings and combinations
        let id1 = mapper.get_or_create_vni_id(&[vlan100.clone(), vxlan.clone()]);
        let id2 = mapper.get_or_create_vni_id(&[vxlan.clone(), vlan100.clone()]);
        let id3 = mapper.get_or_create_vni_id(&[vlan100.clone(), vlan200.clone(), vxlan.clone()]);
        let id4 = mapper.get_or_create_vni_id(&[vlan100.clone(), vxlan.clone(), vlan200.clone()]);

        // All should be unique
        assert_ne!(id1, id2);
        assert_ne!(id1, id3);
        assert_ne!(id1, id4);
        assert_ne!(id2, id3);
        assert_ne!(id2, id4);
        assert_ne!(id3, id4);

        assert_eq!(mapper.len(), 4);
    }
}
