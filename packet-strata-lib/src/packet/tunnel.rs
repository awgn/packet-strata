//! Network tunnel protocol parsers
//!
//! This module provides parsers for various network tunneling and encapsulation protocols.
//! Each parser implements the [`HeaderParser`](crate::packet::HeaderParser) trait for
//! zero-copy parsing of packet headers.
//!
//! # Supported Protocols
//!
//! ## Virtualization and Overlay Networks
//!
//! | Protocol | Module | Description |
//! |----------|--------|-------------|
//! | [VXLAN](vxlan) | `vxlan` | Virtual Extensible LAN (RFC 7348, VXLAN-GBP, VXLAN-GPE) - UDP ports 4789/8472/4790 |
//! | [Geneve](geneve) | `geneve` | Generic Network Virtualization Encapsulation (RFC 8926) - UDP port 6081 |
//! | [NVGRE](nvgre) | `nvgre` | Network Virtualization using GRE (RFC 7637) |
//! | [GUE](gue) | `gue` | Generic UDP Encapsulation (Variant 0 & Variant 1) - UDP port 6080 |
//! | [LISP](lisp) | `lisp` | Locator/ID Separation Protocol Data Plane (RFC 6830) - UDP port 4341 |
//! | [NSH](nsh) | `nsh` | Network Service Header (RFC 8300) - EtherType 0x894F |
//! | [SRv6](srv6) | `srv6` | Segment Routing over IPv6 (RFC 8754 / RFC 8986) - Routing Type 4 & IpProto 143 |
//! | [STT](stt) | `stt` | Stateless Transport Tunneling (VMware) - TCP port 7471 |
//!
//! ## Traffic Mirroring, Campus Wireless, and Data-Center L2 Shims
//!
//! | Protocol | Module | Description |
//! |----------|--------|-------------|
//! | [ERSPAN](erspan) | `erspan` | Cisco ERSPAN Type I (`0x88BE, S=0`), Type II (`0x88BE, S=1`), Type III (`0x22EB`) |
//! | [TZSP](tzsp) | `tzsp` | TaZmen Sniffer Protocol - UDP port 37008 |
//! | [HP ERM](hp_erm) | `hp_erm` | HP ProCurve / ArubaOS-Switch Encapsulated Remote Mirroring - UDP port 7932 |
//! | [Cisco CMD](cmd) | `cmd` | Cisco TrustSec MetaData / SGT - EtherType 0x8909 |
//! | [VN-Tag](vntag) | `vntag` | Cisco VN-Tag / IEEE 802.1BR - EtherType 0x8926 |
//! | [CAPWAP](capwap) | `capwap` | CAPWAP Data (RFC 5415/5416, 802.3 & 802.11) - UDP port 5247 |
//! | [Aruba WLAN](aruba) | `aruba` | Aruba WLAN GRE (`0x8200..0x8370` & `0x9000`) |
//!
//! ## Generic Encapsulation
//!
//! | Protocol | Module | Description |
//! |----------|--------|-------------|
//! | [GRE](gre) | `gre` | Generic Routing Encapsulation (RFC 2784, RFC 2890, RFC 8086) - IP proto 47 / UDP 4754 |
//! | [MPLS](mpls) | `mpls` | Multiprotocol Label Switching (RFC 3032, Explicit-NULL, RFC 5586 ACH, RFC 4385 EoMPLS, RFC 4023/7510) |
//! | [PBB](pbb) | `pbb` | Provider Backbone Bridge / MAC-in-MAC (IEEE 802.1ah) - EtherType 0x88E7/0x88A8 |
//!
//! ## Mobile and Carrier Tunnels
//!
//! | Protocol | Module | Description |
//! |----------|--------|-------------|
//! | [GTPv1-U](gtpv1) | `gtpv1` | GPRS/5G Tunneling Protocol v1 User Plane (3GPP TS 29.281, incl. 5G QFI) - UDP port 2152 |
//! | [GTPv1-C](gtpv1) | `gtpv1` | GPRS Tunneling Protocol v1 Control Plane (3GPP TS 29.060) - UDP port 2123 |
//! | [GTPv2-C](gtpv2) | `gtpv2` | GPRS Tunneling Protocol v2 Control Plane (3GPP TS 29.274) - UDP port 2123 |
//!
//! ## VPN and Access Tunnels
//!
//! | Protocol | Module | Description |
//! |----------|--------|-------------|
//! | [L2TPv2](l2tp) | `l2tp` | Layer 2 Tunneling Protocol v2 (RFC 2661) - UDP port 1701 |
//! | [L2TPv3](l2tp) | `l2tp` | Layer 2 Tunneling Protocol v3 (RFC 3931) - IP protocol 115 |
//! | [PPPoE](pppoe) | `pppoe` | PPP over Ethernet Discovery & Session (RFC 2516) - EtherTypes 0x8863 / 0x8864 |
//! | [PPP](ppp) | `ppp` | Point-to-Point Protocol (RFC 1661) - EtherType 0x880B / L2TP / PPTP / PPPoE |
//! | [EtherIP](etherip) | `etherip` | Ethernet frames in IP datagrams (RFC 3378) - IP protocol 97 |
//! | [PPTP](pptp) | `pptp` | Point-to-Point Tunneling Protocol (RFC 2637) - Enhanced GRE version 1 |
//! | [Teredo](teredo) | `teredo` | IPv6 over UDP/IPv4 tunneling (RFC 4380) - UDP port 3544 |
//!
//! ## IP-in-IP Tunnels
//!
//! | Protocol | Module | Description |
//! |----------|--------|-------------|
//! | [IPIP](ipip) | `ipip` | IPv4-in-IPv4 (RFC 2003) - IP protocol 4 |
//! | [SIT/6in4](ipip) | `ipip` | IPv6-in-IPv4 (RFC 4213) - IP protocol 41 |
//! | [IP4in6](ipip) | `ipip` | IPv4-in-IPv6 (RFC 2473) - IPv6 next header 4 |
//! | [IP6Tnl](ipip) | `ipip` | IPv6-in-IPv6 (RFC 2473) - IPv6 next header 41 |
//!
//! # Usage Example
//!
//! All tunnel parsers follow the same pattern using the `HeaderParser` trait:
//!
//! ```
//! use packet_strata::packet::tunnel::vxlan::VxlanHeader;
//! use packet_strata::packet::HeaderParser;
//!
//! let packet = vec![
//!     0x08, 0x00, 0x00, 0x00,  // VXLAN Flags (I=1)
//!     0x00, 0x00, 0x64, 0x00,  // VNI = 100
//!     // Inner Ethernet frame would follow...
//! ];
//!
//! let (header, payload) = VxlanHeader::from_bytes(&packet).unwrap();
//! assert_eq!(header.vni(), 100);
//! ```
//!
//! # Tunnel Detection
//!
//! Tunnel protocols are detected by the [`PacketIter`](crate::packet::iter::PacketIter)
//! based on the following criteria:
//!
//! ## By UDP/TCP Port
//!
//! | Port | Protocol |
//! |------|----------|
//! | UDP 1701 | L2TPv2 |
//! | UDP 2123 | GTPv1-C / GTPv2-C |
//! | UDP 2152 | GTPv1-U (incl. 5G NR PDU Session Container) |
//! | UDP 3386 | GTP' |
//! | UDP 3544 | Teredo |
//! | UDP 4341 | LISP Data Plane |
//! | UDP 4754 | GRE-in-UDP (RFC 8086) |
//! | UDP 4789 / 8472 | VXLAN & VXLAN-GBP |
//! | UDP 4790 | VXLAN-GPE |
//! | UDP 5247 | CAPWAP Data |
//! | UDP 6080 | GUE (Generic UDP Encapsulation) |
//! | UDP 6081 | Geneve |
//! | UDP 6635 | MPLS-in-UDP (RFC 7510) |
//! | TCP 7471 | STT |
//! | UDP 7932 | HP ERM (Remote Mirroring) |
//! | UDP 37008 | TZSP (TaZmen Sniffer Protocol) |
//!
//! ## By IP Protocol / IPv6 Extension Header
//!
//! | Protocol | Tunnel Type |
//! |----------|-------------|
//! | 4 (IP-ENCAP) | IPIP (IPv4-in-IPv4) or IP4in6 (IPv4-in-IPv6) |
//! | 41 (IPv6) | SIT (IPv6-in-IPv4) or IP6Tnl (IPv6-in-IPv6) |
//! | 43 (IPv6-Route, Type 4) | SRv6 Segment Routing Header (RFC 8754) |
//! | 47 (GRE) | GRE, NVGRE, PPTP, Cisco ERSPAN I/II/III, Aruba WLAN GRE |
//! | 97 (ETHERIP) | EtherIP (RFC 3378) |
//! | 115 (L2TP) | L2TPv3 |
//! | 137 (MPLS-in-IP) | MPLS-in-IP (RFC 4023) |
//! | 143 (ETHERNET) | SRv6 Reduced SRH / RFC 8986 Ethernet |
//!
//! ## By EtherType / GRE Protocol Type
//!
//! | EtherType | Protocol |
//! |-----------|----------|
//! | `0x8100`/`0x88A8`/`0x9100`..`0x9300` | IEEE 802.1Q / 802.1ad QinQ / Legacy QinQ |
//! | `0x8200`..`0x8370` / `0x9000` (GRE) | Aruba WLAN 802.11 / Bridged Ethernet |
//! | `0x8847`/`0x8848` | MPLS & EoMPLS |
//! | `0x8863`/`0x8864` | PPPoE |
//! | `0x88BE` / `0x22EB` (GRE) | Cisco ERSPAN Type I, II, and III |
//! | `0x88E7`/`0x88A8` | PBB (IEEE 802.1ah MAC-in-MAC) |
//! | `0x8909` | Cisco TrustSec CMD (SGT) |
//! | `0x8926` | Cisco VN-Tag / IEEE 802.1BR |
//! | `0x894F` | Network Service Header (NSH, RFC 8300) |

pub mod aruba;
pub mod capwap;
pub mod cmd;
pub mod erspan;
pub mod etherip;
pub mod geneve;
pub mod gre;
pub mod gtpv1;
pub mod gtpv2;
pub mod gue;
pub mod hp_erm;
pub mod ipip;
pub mod l2tp;
pub mod lisp;
pub mod mpls;
pub mod nsh;
pub mod nvgre;
pub mod pbb;
pub mod ppp;
pub mod pppoe;
pub mod pptp;
pub mod srv6;
pub mod stt;
pub mod teredo;
pub mod tzsp;
pub mod vntag;
pub mod vxlan;
