//! High-performance, zero-copy network packet parsing, automatic detunneling, and flow/VNI tracking.
//!
//! `packet-strata` provides two complementary zero-copy parsing engines alongside a bidirectional
//! flow and virtual-network segmentation tracker:
//!
//! - [`Packet::from_bytes`](packet::Packet::from_bytes): parses a packet in a single pass into link,
//!   tunnel stack (`pkt.tunnels()`), and innermost (or outermost) network/transport headers and payload.
//! - [`PacketIter`](packet::iter::PacketIter): streams every header layer sequentially from outermost
//!   link layer through arbitrary tunnel encapsulations down to the innermost transport header.
//! - [`tracker`]: tracks IPv4/IPv6 flows (`FlowTrackerV4` / `FlowTrackerV6`) isolated by full
//!   virtual network stacks ([`VniLayer`](tracker::vni::VniLayer) / [`VniMapper`](tracker::vni::VniMapper)).
//!   Each flow is oriented client → server and records both its
//!   [`Confidence`](tracker::direction::Confidence) and, since 0.8.0, how the orientation was decided
//!   ([`OrientationSource`](tracker::direction::OrientationSource) in
//!   [`FlowBase::orientation`](tracker::flow::FlowBase::orientation)).
//!
//! See [`packet::tunnel`] for the complete table of supported overlay, carrier, wireless, L2 shim,
//! and packet-mirroring protocols (VXLAN, VXLAN-GBP, VXLAN-GPE, Geneve, GUE, GRE / NVGRE / GRE-in-UDP,
//! Cisco ERSPAN I/II/III, TZSP, HP ERM, Cisco TrustSec CMD/SGT, Cisco VN-Tag, CAPWAP Data,
//! Aruba WLAN GRE, GTPv1-U/C incl. 5G QFI, GTPv2-C, MPLS / EoMPLS / Explicit-NULL / ACH / MPLS-in-IP /
//! MPLS-in-UDP, SRv6, NSH, LISP, L2TPv2/v3, PPPoE/PPP, PPTP, PBB 802.1ah, QinQ 802.1ad, STT, Teredo,
//! EtherIP, and IPIP/SIT/IP4in6/IP6Tnl).
//!
//! # Quick Start
//!
//! ```
//! use packet_strata::packet::iter::{LinkType, PacketIter};
//! use packet_strata::packet::{Packet, ParseMode};
//!
//! // Minimal Ethernet + IPv4 + UDP frame
//! let frame = [
//!     0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00,
//!     0x45, 0x00, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11, 0x7c, 0xcd,
//!     192, 168, 1, 1, 192, 168, 1, 2,
//!     0x30, 0x39, 0x00, 0x35, 0x00, 0x08, 0x00, 0x00,
//! ];
//!
//! let pkt = Packet::from_bytes(&frame, LinkType::Ethernet, ParseMode::Innermost).unwrap();
//! assert!(pkt.network().is_some());
//! assert!(pkt.transport().is_some());
//! assert_eq!(PacketIter::new(&frame, LinkType::Ethernet).count(), 3);
//! ```

pub mod macros;
pub mod metadata;
pub mod packet;
pub mod timestamp;
pub mod tracker;
