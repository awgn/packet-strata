//! Bidirectional flow state, metrics, and TCP/IP tracking
//!
//! This module defines [`Flow<T, D>`] and its constituent sub-structures:
//! - [`FlowBase<T>`]: Core protocol-agnostic and L3/L4 flow metadata:
//!   - [`FlowId<T>`]: Canonical flow tuple (`T`, oriented from client to server), Ethernet protocol, and MAC addresses.
//!   - [`FlowTiming`]: First-seen (`start`) and last-seen (`last`) [`Timestamp`]s.
//!   - [`IpState`]: IPv4 IP-ID sequence tracking and estimated packet loss (`u_lost`, `d_lost`).
//!   - [`TcpState`]: TCP connection state machine ([`TcpStatus`]), sequence numbers (`u_seq`, `d_seq`), and 3-way handshake RTT decomposition (`rtt`, `rtt_net`, `rtt_user`).
//!   - [`OrientationConfidence`]: Four-level confidence (`Low < Medium < High < Confirmed`) in the flow's client-server orientation.
//!   - [`FlowMetrics`]: Bidirectional packet, byte, payload, and IPv4/IPv6 fragmentation counters (`u_*` for uplink, `d_*` for downlink).
//! - `data: D`: Custom user-defined per-flow state implementing [`Process`].
//!
//! # Examples
//!
//! ## Creating, Updating, and Flipping a Flow
//!
//! ```
//! use packet_strata::metadata::PacketMetadata;
//! use packet_strata::packet::iter::LinkType;
//! use packet_strata::packet::{Packet, ParseMode};
//! use packet_strata::timestamp::Timestamp;
//! use packet_strata::tracker::direction::{OrientationConfidence, PacketDirection};
//! use packet_strata::tracker::flow::{Flow, FlowIpV4};
//! use packet_strata::tracker::tuple::TupleV4;
//! use packet_strata::tracker::vni::VniMapper;
//!
//! struct Meta<'a> {
//!     ts: Timestamp,
//!     raw: &'a [u8],
//! }
//! impl PacketMetadata for Meta<'_> {
//!     fn timestamp(&self) -> Timestamp { self.ts }
//!     fn caplen(&self) -> u32 { self.raw.len() as u32 }
//!     fn origlen(&self) -> u32 { self.raw.len() as u32 }
//!     fn data(&self) -> &[u8] { self.raw }
//! }
//!
//! // Ethernet + IPv4 + TCP SYN packet (10.0.0.1:50000 -> 10.0.0.2:443)
//! let raw_syn = [
//!     0x00, 0x00, 0x0c, 0x33, 0x44, 0x55,
//!     0x00, 0x00, 0x00, 0x99, 0xaa, 0xbb,
//!     0x08, 0x00,
//!     0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00,
//!     10, 0, 0, 1,
//!     10, 0, 0, 2,
//!     0xc3, 0x50, 0x01, 0xbb,             // 50000 -> 443
//!     0x00, 0x00, 0x03, 0xe8,             // Seq: 1000
//!     0x00, 0x00, 0x00, 0x00,             // Ack: 0
//!     0x50, 0x02, 0xff, 0xff,             // Flags: SYN (0x02)
//!     0x00, 0x00, 0x00, 0x00,
//! ];
//!
//! let mut vni = VniMapper::new();
//! let pkt = Packet::from_bytes(&raw_syn, LinkType::Ethernet, ParseMode::Innermost).unwrap();
//! let tuple = TupleV4::new(&pkt, &mut vni).unwrap();
//!
//! // Phase 1: Create and update flow
//! let mut flow: FlowIpV4<()> = Flow::new(Timestamp::from_nanos(1_000_000_000), tuple, &pkt);
//! let dir = flow.update(&Meta { ts: Timestamp::from_nanos(1_000_000_000), raw: &raw_syn }, &pkt);
//!
//! assert_eq!(dir, PacketDirection::Upwards);
//! assert_eq!(flow.base.confidence, OrientationConfidence::High);
//! assert_eq!(flow.base.metrics.u_pkts, 1);
//! assert_eq!(flow.base.tcp.u_seq, 1000);
//! ```

use serde::{Deserialize, Serialize};

use crate::{
    metadata::PacketMetadata,
    packet::{
        ether::EthAddr,
        header::{NetworkLayer, TransportLayer},
        protocol::EtherProto,
        Packet,
    },
    timestamp::{Interval, Timestamp},
    tracker::{
        direction::{OrientationConfidence, PacketDirection},
        process::Process,
        tuple::Tuple,
        Trackable,
    },
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpStatus {
    #[default]
    /// Initial state, or when tracking metadata is evicted/expired.
    Closed,

    /// Client sent SYN, waiting for SYN-ACK.
    SynSent,

    /// Server sent SYN-ACK.
    SynReceived,

    /// Handshake completed (ACK received).
    Established,

    /// One side sent a FIN.
    FinWait,

    /// The other side acknowledged the FIN.
    CloseWait,

    /// Simultaneous close or final stages of termination.
    Closing,

    /// Connection reset via RST flag.
    Reset,
}

impl TcpStatus {
    #[inline(always)]
    #[must_use]
    pub fn is_established(self) -> bool {
        matches!(self, TcpStatus::Established)
    }

    #[inline(always)]
    #[must_use]
    pub fn is_close_in_progress(self) -> bool {
        matches!(self, TcpStatus::FinWait)
            || matches!(self, TcpStatus::CloseWait)
            || matches!(self, TcpStatus::Closing)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FlowId<T> {
    /// Generic address tuple (e.g. TupleV4, TupleV6 or TupleEth)
    pub tuple: T,
    /// Ethernet protocol.
    pub eth_proto: EtherProto,
    /// Source MAC address.
    pub src_mac: EthAddr,
    /// Destination MAC address.
    pub dst_mac: EthAddr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FlowTiming {
    /// Timestamp of the first packet in the flow.
    pub start: Timestamp,
    /// Timestamp of the last packet in the flow.
    pub last: Timestamp,
}

/// ICMP/ICMPv6 error message correlated to a flow via the inner IP/L4 header in the ICMP payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IcmpError {
    /// ICMPv4 error message (`icmp_type`, `code`).
    V4 { icmp_type: u8, code: u8 },
    /// ICMPv6 error message (`icmp_type`, `code`).
    V6 { icmp_type: u8, code: u8 },
}

impl IcmpError {
    /// Returns the `(icmp_type, code)` pair regardless of IP version.
    #[inline(always)]
    pub const fn into_parts(self) -> (u8, u8) {
        match self {
            Self::V4 { icmp_type, code } | Self::V6 { icmp_type, code } => (icmp_type, code),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct IpState {
    /// Uplink IP identification.
    pub u_id: Option<u16>,
    /// Downlink IP identification.
    pub d_id: Option<u16>,
    /// Uplink packets lost.
    pub u_lost: u32,
    /// Downlink packets lost.
    pub d_lost: u32,
    /// Last ICMP/ICMPv6 error message correlated to this flow (if any).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub icmp_error: Option<IcmpError>,
}

impl IpState {
    #[inline(always)]
    pub fn update(&mut self, pkt: &Packet<'_>, dir: PacketDirection, metrics: &FlowMetrics) {
        if let Some(NetworkLayer::Ipv4(h)) = pkt.network() {
            if !h.has_dont_fragment() {
                let id = h.header.id();
                if id == 0 {
                    return;
                }
                let (last_id, lost, pkts) = match dir {
                    PacketDirection::Upwards => (&mut self.u_id, &mut self.u_lost, metrics.u_pkts),
                    PacketDirection::Downwards => {
                        (&mut self.d_id, &mut self.d_lost, metrics.d_pkts)
                    }
                };

                match *last_id {
                    Some(0) => return, // Tracking disabled (random or shared global IP.ID)
                    Some(prev) => {
                        let delta = id.wrapping_sub(prev);
                        if delta > 0 && delta <= 16 {
                            *lost += (delta - 1) as u32;
                            if pkts >= 4 && *lost > pkts / 2 {
                                *lost = 0;
                                *last_id = Some(0);
                                return;
                            }
                        } else if delta > 16 && delta < 65520 {
                            *lost = 0;
                            *last_id = Some(0);
                            return;
                        }
                    }
                    None => {}
                }
                *last_id = Some(id);
            }
        }
    }

    /// Swaps uplink and downlink IP state counters.
    #[inline]
    pub fn swap_directions(&mut self) {
        std::mem::swap(&mut self.u_id, &mut self.d_id);
        std::mem::swap(&mut self.u_lost, &mut self.d_lost);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TcpState {
    /// Timestamp of the initial SYN packet.
    pub ts_syn: Timestamp,
    /// Timestamp of the SYN-ACK packet.
    pub ts_syn_ack: Timestamp,
    /// Timestamp of the ACK packet completing the handshake.
    pub ts_ack: Timestamp,
    /// Round-trip time.
    pub rtt: Interval,
    /// Network component of the RTT.
    pub rtt_net: Interval,
    /// User/Application component of the RTT.
    pub rtt_user: Interval,
    /// Uplink next expected sequence number.
    pub u_seq: u32,
    /// Downlink next expected sequence number.
    pub d_seq: u32,
    /// Uplink retransmitted TCP packets.
    pub u_rtx: u32,
    /// Downlink retransmitted TCP packets.
    pub d_rtx: u32,
    /// Current TCP status.
    pub status: TcpStatus,
}

impl TcpState {
    #[inline(always)]
    pub fn update<Meta: PacketMetadata>(
        &mut self,
        pkt: &Packet<'_>,
        dir: PacketDirection,
        meta: &Meta,
        metrics: &FlowMetrics,
    ) {
        self.update_with_ts(
            pkt,
            dir,
            meta.timestamp(),
            pkt.wire_payload_len(meta),
            metrics,
        );
    }

    #[inline(always)]
    fn update_with_ts(
        &mut self,
        pkt: &Packet<'_>,
        dir: PacketDirection,
        ts: Timestamp,
        wire_payload_len: usize,
        metrics: &FlowMetrics,
    ) {
        if let Some(TransportLayer::Tcp(hdr)) = pkt.transport() {
            let seq = hdr.sequence_number();
            let payload_len = wire_payload_len as u32;
            let end_seq = seq.wrapping_add(payload_len);

            let (expected_seq, rtx, dir_pkts) = match dir {
                PacketDirection::Upwards => (&mut self.u_seq, &mut self.u_rtx, metrics.u_pkts),
                PacketDirection::Downwards => (&mut self.d_seq, &mut self.d_rtx, metrics.d_pkts),
            };

            if dir_pkts <= 1 || *expected_seq == 0 {
                *expected_seq = end_seq;
            } else {
                let diff = end_seq.wrapping_sub(*expected_seq) as i32;
                if diff > 0 {
                    *expected_seq = end_seq;
                } else if payload_len > 0 {
                    // Segment does not advance expected_seq and carries payload:
                    // ignore 1-byte TCP Keep-Alive probes (`seq == expected_seq - 1`).
                    let is_keepalive = payload_len == 1 && seq.wrapping_add(1) == *expected_seq;
                    if !is_keepalive {
                        *rtx += 1;
                    }
                }
            }

            if hdr.has_rst() {
                // R
                self.status = TcpStatus::Reset;
            } else if hdr.has_fin() {
                // F
                if self.status < TcpStatus::FinWait {
                    self.status = TcpStatus::FinWait;
                } else if self.status == TcpStatus::FinWait || self.status == TcpStatus::CloseWait {
                    self.status = TcpStatus::Closing;
                }
            } else if hdr.has_ack() {
                if hdr.has_syn() {
                    // S|A
                    self.status = TcpStatus::SynReceived;
                    self.ts_syn_ack = ts;
                    if self.ts_syn.0 > 0 {
                        self.rtt_net = ts - self.ts_syn;
                    }
                } else {
                    // A only
                    if matches!(self.status, TcpStatus::SynReceived) {
                        self.status = TcpStatus::Established;
                        self.ts_ack = ts;
                        if self.ts_syn.0 > 0 {
                            self.rtt = self.ts_ack - self.ts_syn;
                        }

                        if self.ts_syn_ack.0 > 0 {
                            self.rtt_user = self.ts_ack - self.ts_syn_ack;
                        }
                    } else if matches!(self.status, TcpStatus::FinWait) {
                        self.status = TcpStatus::CloseWait;
                    } else if self.status < TcpStatus::Established
                        && metrics.d_pkts > 0
                        && metrics.u_pkts > 0
                    {
                        self.status = TcpStatus::Established;
                    }
                }
            } else if hdr.has_syn() {
                self.status = TcpStatus::SynSent;
                self.ts_syn = ts;
            }
        }
    }

    /// Swaps uplink and downlink TCP sequence numbers and retransmission counters.
    #[inline]
    pub fn swap_directions(&mut self) {
        std::mem::swap(&mut self.u_seq, &mut self.d_seq);
        std::mem::swap(&mut self.u_rtx, &mut self.d_rtx);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FlowMetrics {
    /// Total uplink bytes.
    pub u_bytes: u64,
    /// Total downlink bytes.
    pub d_bytes: u64,
    /// Total uplink payload bytes.
    pub u_payload_bytes: u64,
    /// Total downlink payload bytes.
    pub d_payload_bytes: u64,
    /// Total uplink packets.
    pub u_pkts: u32,
    /// Total downlink packets.
    pub d_pkts: u32,
    /// Uplink packets with payload.
    pub u_payload_pkts: u32,
    /// Downlink packets with payload.
    pub d_payload_pkts: u32,
    /// Total uplink fragments count.
    pub u_fragments: u32,
    /// Total uplink fragmented packets.
    pub u_fragmented_pkts: u32,
    /// Total downlink fragments count.
    pub d_fragments: u32,
    /// Total downlink fragmented packets.
    pub d_fragmented_pkts: u32,
}

impl FlowMetrics {
    #[inline(always)]
    pub fn update<Meta: PacketMetadata>(
        &mut self,
        pkt: &Packet<'_>,
        dir: PacketDirection,
        meta: &Meta,
    ) {
        self.update_with_payload_len(pkt, dir, meta, pkt.wire_payload_len(meta));
    }

    #[inline(always)]
    pub(crate) fn update_with_payload_len<Meta: PacketMetadata>(
        &mut self,
        pkt: &Packet<'_>,
        dir: PacketDirection,
        meta: &Meta,
        wire_payload_len: usize,
    ) {
        let payload_len = wire_payload_len as u64;
        let wire_bytes = meta.wire_len() as u64;
        let is_payload = payload_len > 0;
        match dir {
            PacketDirection::Upwards => {
                self.u_bytes += wire_bytes;
                self.u_pkts += 1;
                self.u_payload_bytes += payload_len;
                self.u_payload_pkts += is_payload as u32;
                match pkt.network() {
                    Some(NetworkLayer::Ipv4(hdr)) => {
                        self.u_fragments += hdr.is_fragmenting() as u32;
                        self.u_fragmented_pkts += hdr.is_first_fragment() as u32;
                    }
                    Some(NetworkLayer::Ipv6(hdr)) => {
                        if let Some(frag) = hdr.fragment_info() {
                            if frag.is_fragmenting() {
                                self.u_fragments += 1;
                                self.u_fragmented_pkts += frag.is_first_fragment() as u32;
                            }
                        }
                    }
                    _ => {}
                }
            }
            PacketDirection::Downwards => {
                self.d_bytes += wire_bytes;
                self.d_pkts += 1;
                self.d_payload_bytes += payload_len;
                self.d_payload_pkts += is_payload as u32;
                match pkt.network() {
                    Some(NetworkLayer::Ipv4(hdr)) => {
                        self.d_fragments += hdr.is_fragmenting() as u32;
                        self.d_fragmented_pkts += hdr.is_first_fragment() as u32;
                    }
                    Some(NetworkLayer::Ipv6(hdr)) => {
                        if let Some(frag) = hdr.fragment_info() {
                            if frag.is_fragmenting() {
                                self.d_fragments += 1;
                                self.d_fragmented_pkts += frag.is_first_fragment() as u32;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    /// Swaps all uplink and downlink packet/byte counters.
    #[inline]
    pub fn swap_directions(&mut self) {
        std::mem::swap(&mut self.u_bytes, &mut self.d_bytes);
        std::mem::swap(&mut self.u_payload_bytes, &mut self.d_payload_bytes);
        std::mem::swap(&mut self.u_pkts, &mut self.d_pkts);
        std::mem::swap(&mut self.u_payload_pkts, &mut self.d_payload_pkts);
        std::mem::swap(&mut self.u_fragments, &mut self.d_fragments);
        std::mem::swap(&mut self.u_fragmented_pkts, &mut self.d_fragmented_pkts);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FlowBase<T> {
    /// Identity information (Tuple, MACs, Proto).
    pub id: FlowId<T>,
    /// Timing information (Start, Last).
    pub timing: FlowTiming,
    /// IP layer state and loss tracking.
    pub ip: IpState,
    /// TCP layer state and info.
    pub tcp: TcpState,
    /// Four-level confidence (`Low < Medium < High < Confirmed`) in the inferred flow orientation.
    pub confidence: OrientationConfidence,
    /// Flow statistics and counters.
    pub metrics: FlowMetrics,
}

impl<T: Tuple> FlowBase<T> {
    #[cold]
    #[inline(never)]
    fn flip_direction_with(&mut self, confidence: OrientationConfidence) {
        self.id.tuple = self.id.tuple.flip();
        std::mem::swap(&mut self.id.src_mac, &mut self.id.dst_mac);
        self.ip.swap_directions();
        self.tcp.swap_directions();
        self.metrics.swap_directions();
        self.confidence = confidence;
    }

    /// Flips the canonical orientation of the flow in-place, swaps all uplink/downlink
    /// statistics (including bytes and packets already counted), and locks `confidence`
    /// to [`OrientationConfidence::Confirmed`].
    ///
    /// Can be called during Phase 2 by an external DPI engine whenever it determines
    /// that a heuristic flow direction (`confidence.is_heuristic()`) was inverted.
    #[cold]
    #[inline(never)]
    pub fn flip_direction(&mut self) {
        self.flip_direction_with(OrientationConfidence::Confirmed);
    }

    /// Confirms and locks the current orientation without flipping it, setting `confidence`
    /// to [`OrientationConfidence::Confirmed`].
    ///
    /// Can be called during Phase 2 by an external DPI engine whenever L7 protocol evidence
    /// confirms that the current client-to-server orientation is already correct, preventing
    /// later heuristics from re-opening the decision.
    #[inline]
    pub fn confirm_direction(&mut self) {
        self.confidence = OrientationConfidence::Confirmed;
    }

    #[cold]
    #[inline(never)]
    fn resolve_l4_direction(
        &mut self,
        pkt: &Packet<'_>,
        tuple_dir: PacketDirection,
    ) -> PacketDirection {
        let total_pkts = self.metrics.u_pkts + self.metrics.d_pkts;
        if total_pkts == 0 {
            return tuple_dir;
        }

        if let Some(l4_dir) = PacketDirection::infer_l4_handshake(pkt) {
            if !self.id.tuple.is_symmetric() && l4_dir != tuple_dir {
                self.flip_direction_with(OrientationConfidence::High);
            } else {
                self.confidence = OrientationConfidence::High;
            }
            return l4_dir;
        }

        tuple_dir
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Flow<T, D> {
    /// Basic flow data organized in logical blocks.
    pub base: FlowBase<T>,
    /// Custom data associated with the flow.
    pub data: D,
}

impl<T, D> Flow<T, D>
where
    T: Default + Clone + Tuple + Sized,
    D: Default,
{
    /// Creates a new `Flow` instance (Phase 1 initialization).
    ///
    /// Automatically infers the initial flow orientation (`Upwards` or `Downwards`)
    /// and its [`OrientationConfidence`] (`Low`, `Medium`, or `High`) from L4 headers
    /// and OS-aware port ranking.
    #[inline(always)]
    pub fn new(timestamp: Timestamp, tuple: T, pkt: &Packet<'_>) -> Self {
        Self::new_with_dir(timestamp, tuple, pkt).0
    }

    /// Creates a new `Flow` instance and also returns the inferred direction of the initial packet.
    #[inline(always)]
    pub(crate) fn new_with_dir(
        timestamp: Timestamp,
        tuple: T,
        pkt: &Packet<'_>,
    ) -> (Self, PacketDirection) {
        let (dir, confidence) = if tuple.is_symmetric() {
            match PacketDirection::infer_l4_handshake(pkt) {
                Some(d) => (d, OrientationConfidence::High),
                None => (PacketDirection::Upwards, OrientationConfidence::Low),
            }
        } else {
            PacketDirection::infer_with_confidence(pkt)
        };
        let upwards = matches!(dir, PacketDirection::Upwards);
        let flow = Self {
            base: FlowBase {
                id: FlowId {
                    tuple: if upwards { tuple } else { tuple.flip() },
                    eth_proto: pkt.link().protocol(),
                    src_mac: if upwards {
                        pkt.link().source()
                    } else {
                        pkt.link().dest()
                    },
                    dst_mac: if upwards {
                        pkt.link().dest()
                    } else {
                        pkt.link().source()
                    },
                },
                timing: FlowTiming {
                    start: timestamp,
                    last: timestamp,
                },
                confidence,
                ..Default::default()
            },
            data: Default::default(),
        };
        // Note: relative to the newly oriented `flow.base.id.tuple` (which was flipped if `dir` was Downwards),
        // the initial packet itself travels from `id.tuple.source -> id.tuple.dest` (`Upwards`) when `upwards` is true,
        // and from `id.tuple.dest -> id.tuple.source` (`Downwards`) when `upwards` is false — which is `dir`!
        (flow, dir)
    }
}

impl<T: Tuple, D> Flow<T, D> {
    /// Determines the direction of a packet relative to the flow's current tuple orientation.
    #[inline(always)]
    pub fn packet_dir(&self, pkt: &Packet<'_>) -> PacketDirection {
        if self.base.id.tuple.is_symmetric() {
            return PacketDirection::infer_symmetric(pkt);
        }

        if self.base.id.tuple.is_same_dir(pkt) {
            PacketDirection::Upwards
        } else {
            PacketDirection::Downwards
        }
    }

    /// Flips the canonical orientation of the flow in-place, swaps all uplink/downlink
    /// statistics (including bytes and packets already counted), and locks `confidence`
    /// to [`OrientationConfidence::Confirmed`].
    ///
    /// Call this in Phase 2 if your DPI engine determines that the flow orientation should be swapped.
    #[inline]
    pub fn flip_direction(&mut self) {
        self.base.flip_direction();
    }

    /// Confirms and locks the current orientation without flipping it, setting `confidence`
    /// to [`OrientationConfidence::Confirmed`] (see [`FlowBase::confirm_direction`]).
    #[inline]
    pub fn confirm_direction(&mut self) {
        self.base.confirm_direction();
    }
}

impl<T, D> Flow<T, D>
where
    T: Tuple,
    D: Process,
{
    /// Updates the flow with a new packet (Phase 1) and invokes `self.data.process` (Phase 2).
    ///
    /// Returns the `PacketDirection` assigned to `pkt` during Phase 1.
    /// If external DPI logic running after `flow.update(meta, pkt)` determines that the flow
    /// direction should be swapped, it can simply call `flow.flip_direction()`.
    #[inline(always)]
    pub fn update<Meta: PacketMetadata>(
        &mut self,
        meta: &Meta,
        pkt: &Packet<'_>,
    ) -> PacketDirection {
        let tuple_dir = self.packet_dir(pkt);
        let dir = if self.base.confidence.is_heuristic()
            && (self.base.metrics.u_pkts + self.base.metrics.d_pkts) < 7
            && (self.base.metrics.u_payload_pkts == 0 || self.base.metrics.d_payload_pkts == 0)
            && !self.base.id.tuple.is_symmetric()
        {
            self.base.resolve_l4_direction(pkt, tuple_dir)
        } else {
            tuple_dir
        };
        self.update_with_dir(meta, pkt, dir)
    }

    /// Updates the flow using an already-known packet direction (used on the 1st packet in `track_packet`
    /// to avoid re-evaluating `packet_dir` and `resolve_l4_direction`).
    #[inline(always)]
    pub(crate) fn update_with_dir<Meta: PacketMetadata>(
        &mut self,
        meta: &Meta,
        pkt: &Packet<'_>,
        dir: PacketDirection,
    ) -> PacketDirection {
        let ts = meta.timestamp();
        let wire_payload_len = pkt.wire_payload_len(meta);
        self.base.timing.last = ts;
        self.base
            .metrics
            .update_with_payload_len(pkt, dir, meta, wire_payload_len);
        self.base.ip.update(pkt, dir, &self.base.metrics);
        self.base
            .tcp
            .update_with_ts(pkt, dir, ts, wire_payload_len, &self.base.metrics);
        self.data.process(meta, pkt, dir, &mut self.base);
        dir
    }
}

impl<T, D> Trackable for Flow<T, D> {
    type Timestamp = Timestamp;

    #[inline(always)]
    fn first_seen(&self) -> Timestamp {
        self.base.timing.start
    }

    #[inline(always)]
    fn last_seen(&self) -> Timestamp {
        self.base.timing.last
    }

    #[inline(always)]
    fn set_last_seen(&mut self, ts: Self::Timestamp) {
        self.base.timing.last = ts;
    }
}

pub type FlowIpV4<D> = Flow<crate::tracker::tuple::TupleV4, D>;
pub type FlowIpV6<D> = Flow<crate::tracker::tuple::TupleV6, D>;
pub type FlowEth<D> = Flow<crate::tracker::tuple::TupleEth, D>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{iter::LinkType, Packet, ParseMode};
    use crate::tracker::tuple::TupleV4;
    use crate::tracker::vni::VniMapper;

    struct DummyMeta<'a> {
        ts: Timestamp,
        raw: &'a [u8],
    }

    impl PacketMetadata for DummyMeta<'_> {
        fn timestamp(&self) -> Timestamp {
            self.ts
        }
        fn caplen(&self) -> u32 {
            self.raw.len() as u32
        }
        fn origlen(&self) -> u32 {
            self.raw.len() as u32
        }
        fn data(&self) -> &[u8] {
            self.raw
        }
    }

    fn build_tcp_ipv4(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        build_tcp_ipv4_with_seq(src_ip, dst_ip, src_port, dst_port, 100, 200, flags, payload)
    }

    #[allow(clippy::too_many_arguments)]
    fn build_tcp_ipv4_with_seq(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let total_len = (20 + 20 + payload.len()) as u16;
        let mut buf = Vec::with_capacity(14 + total_len as usize);
        buf.extend_from_slice(&[0x00, 0x00, 0x0C, 0x33, 0x44, 0x55]);
        buf.extend_from_slice(&[0x00, 0x00, 0x00, 0x99, 0xaa, 0xbb]);
        buf.extend_from_slice(&[0x08, 0x00]);
        buf.push(0x45);
        buf.push(0x00);
        buf.extend_from_slice(&total_len.to_be_bytes());
        buf.extend_from_slice(&[0x00, 0x01, 0x40, 0x00]);
        buf.push(64);
        buf.push(6); // TCP
        buf.extend_from_slice(&[0x00, 0x00]);
        buf.extend_from_slice(&src_ip);
        buf.extend_from_slice(&dst_ip);
        buf.extend_from_slice(&src_port.to_be_bytes());
        buf.extend_from_slice(&dst_port.to_be_bytes());
        buf.extend_from_slice(&seq.to_be_bytes());
        buf.extend_from_slice(&ack.to_be_bytes());
        buf.push(0x50);
        buf.push(flags);
        buf.extend_from_slice(&65535u16.to_be_bytes());
        buf.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        buf.extend_from_slice(payload);
        buf
    }

    #[test]
    fn test_two_phase_update_and_dpi_flip_direction() {
        let mut vni = VniMapper::default();
        let clt_ip = [10, 0, 0, 1];
        let srv_ip = [10, 0, 0, 2];
        // Both ports in Dynamic range (49152..=65535 -> Rank 4), so initial ACK has OrientationConfidence::Low
        let clt_port = 50000u16;
        let srv_port = 55000u16;

        // Packet 1: Mid-stream empty ACK from Server (55000) -> Client (50000).
        // Phase 1 (`Flow::new` + `flow.update`) guesses Upwards (55000 > 50000) with OrientationConfidence::Low.
        let raw1 =
            build_tcp_ipv4_with_seq(srv_ip, clt_ip, srv_port, clt_port, 2000, 1000, 0x10, &[]);
        let pkt1 = Packet::from_bytes(&raw1, LinkType::Ethernet, ParseMode::Outermost).unwrap();
        let tuple1 = TupleV4::new(&pkt1, &mut vni).unwrap();

        let mut flow: FlowIpV4<()> = Flow::new(Timestamp(100), tuple1, &pkt1);
        assert_eq!(flow.base.confidence, OrientationConfidence::Low);

        let d1 = flow.update(
            &DummyMeta {
                ts: Timestamp(100),
                raw: &raw1,
            },
            &pkt1,
        );
        assert_eq!(d1, PacketDirection::Upwards);
        assert_eq!(flow.base.metrics.u_pkts, 1);
        assert_eq!(flow.base.metrics.d_pkts, 0);
        assert_eq!(flow.base.tcp.u_seq, 2000);
        assert_eq!(flow.base.tcp.d_seq, 0);

        // Packet 2: Empty ACK from Client (50000) -> Server (55000).
        let raw2 =
            build_tcp_ipv4_with_seq(clt_ip, srv_ip, clt_port, srv_port, 1000, 2000, 0x10, &[]);
        let pkt2 = Packet::from_bytes(&raw2, LinkType::Ethernet, ParseMode::Outermost).unwrap();
        let d2 = flow.update(
            &DummyMeta {
                ts: Timestamp(101),
                raw: &raw2,
            },
            &pkt2,
        );
        assert_eq!(d2, PacketDirection::Downwards);
        assert_eq!(flow.base.confidence, OrientationConfidence::Low);
        assert_eq!(flow.base.metrics.u_pkts, 1);
        assert_eq!(flow.base.metrics.d_pkts, 1);
        assert_eq!(flow.base.tcp.u_seq, 2000);
        assert_eq!(flow.base.tcp.d_seq, 1000);

        // Packet 3: Client (50000) -> Server (55000) sends HTTP GET request!
        // Phase 1 (`flow.update`) provisionally counts it as `Downwards` (`d_pkts` becomes 2, `d_payload_pkts` becomes 1).
        let raw3 = build_tcp_ipv4_with_seq(
            clt_ip,
            srv_ip,
            clt_port,
            srv_port,
            1005,
            2000,
            0x18,
            b"GET /index.html HTTP/1.1\r\n",
        );
        let pkt3 = Packet::from_bytes(&raw3, LinkType::Ethernet, ParseMode::Outermost).unwrap();
        let d3 = flow.update(
            &DummyMeta {
                ts: Timestamp(102),
                raw: &raw3,
            },
            &pkt3,
        );
        assert_eq!(d3, PacketDirection::Downwards);

        // Phase 2: User's DPI inspects `pkt3`, sees it's an HTTP GET request (which must be `Upwards`),
        // notices `d3 != PacketDirection::Upwards`, and calls `flow.flip_direction()`!
        if d3 != PacketDirection::Upwards {
            flow.flip_direction();
        }

        // Now the flow tuple, MACs, TCP seqs, and ALL accumulated counters (including Packet 3!) are flipped and Confirmed!
        assert_eq!(flow.base.confidence, OrientationConfidence::Confirmed);
        assert_eq!(flow.base.id.tuple.source_port(), clt_port);
        assert_eq!(flow.base.id.tuple.dest_port(), srv_port);
        assert_eq!(flow.base.metrics.u_pkts, 2);
        assert_eq!(flow.base.metrics.d_pkts, 1);
        assert_eq!(flow.base.metrics.u_payload_pkts, 1);
        assert_eq!(flow.base.metrics.d_payload_pkts, 0);
        assert_eq!(flow.base.metrics.u_payload_bytes, 26u64);
        assert_eq!(flow.base.metrics.d_payload_bytes, 0u64);
        assert_eq!(flow.base.tcp.u_seq, 1031);
        assert_eq!(flow.base.tcp.d_seq, 2000);
    }

    #[test]
    fn test_flow_l4_handshake_refinement() {
        let mut vni = VniMapper::default();
        let clt_ip = [10, 0, 0, 1];
        let srv_ip = [10, 0, 0, 2];
        let clt_port = 50000u16;
        let srv_port = 55000u16;

        // Packet 1: Stray/out-of-order ACK from Server (55000) -> Client (50000) creates flow with OrientationConfidence::Low
        let raw1 = build_tcp_ipv4(srv_ip, clt_ip, srv_port, clt_port, 0x10, &[]);
        let pkt1 = Packet::from_bytes(&raw1, LinkType::Ethernet, ParseMode::Outermost).unwrap();
        let tuple1 = TupleV4::new(&pkt1, &mut vni).unwrap();
        let mut flow: FlowIpV4<()> = Flow::new(Timestamp(100), tuple1, &pkt1);
        flow.update(
            &DummyMeta {
                ts: Timestamp(100),
                raw: &raw1,
            },
            &pkt1,
        );
        assert_eq!(flow.base.confidence, OrientationConfidence::Low);

        // Packet 2: Retransmitted SYN-ACK (0x12) from Server (55000) -> Client (50000).
        // Phase 1 pure L4 handshake detection recognizes SYN-ACK as `Downwards`, flips the flow, and sets `OrientationConfidence::High`!
        let raw2 = build_tcp_ipv4(srv_ip, clt_ip, srv_port, clt_port, 0x12, &[]);
        let pkt2 = Packet::from_bytes(&raw2, LinkType::Ethernet, ParseMode::Outermost).unwrap();
        let d2 = flow.update(
            &DummyMeta {
                ts: Timestamp(101),
                raw: &raw2,
            },
            &pkt2,
        );
        assert_eq!(d2, PacketDirection::Downwards);
        assert_eq!(flow.base.confidence, OrientationConfidence::High);
        assert_eq!(flow.base.id.tuple.source_port(), clt_port);
        assert_eq!(flow.base.id.tuple.dest_port(), srv_port);
        assert_eq!(flow.base.metrics.u_pkts, 0);
        assert_eq!(flow.base.metrics.d_pkts, 2);

        // Also test late SYN refining a Medium (PortRank) guess (e.g., custom high server port 52000 vs Linux client 38000):
        // Packet 1: Stray ACK from custom server (52000, Rank 4) -> Linux client (38000, Rank 3) -> PortRank guesses 52000 is client (Medium)!
        let raw_m1 = build_tcp_ipv4(srv_ip, clt_ip, 52000, 38000, 0x10, &[]);
        let pkt_m1 = Packet::from_bytes(&raw_m1, LinkType::Ethernet, ParseMode::Outermost).unwrap();
        let mut flow_m: FlowIpV4<()> = Flow::new(
            Timestamp(200),
            TupleV4::new(&pkt_m1, &mut vni).unwrap(),
            &pkt_m1,
        );
        flow_m.update(
            &DummyMeta {
                ts: Timestamp(200),
                raw: &raw_m1,
            },
            &pkt_m1,
        );
        assert_eq!(flow_m.base.confidence, OrientationConfidence::Medium);
        assert_eq!(flow_m.base.id.tuple.source_port(), 52000);

        // Packet 2: Late SYN (0x02) from Linux client (38000) -> custom server (52000) overrides Medium -> High and flips!
        let raw_m2 = build_tcp_ipv4(clt_ip, srv_ip, 38000, 52000, 0x02, &[]);
        let pkt_m2 = Packet::from_bytes(&raw_m2, LinkType::Ethernet, ParseMode::Outermost).unwrap();
        let dm2 = flow_m.update(
            &DummyMeta {
                ts: Timestamp(201),
                raw: &raw_m2,
            },
            &pkt_m2,
        );
        assert_eq!(dm2, PacketDirection::Upwards);
        assert_eq!(flow_m.base.confidence, OrientationConfidence::High);
        assert_eq!(flow_m.base.id.tuple.source_port(), 38000);
        assert_eq!(flow_m.base.id.tuple.dest_port(), 52000);

        // Maturity (> 7 packets without L4 handshake) keeps Low / Medium honest instead of fabricating High,
        // so Phase 2 DPI can still call confirm_direction() or flip_direction() -> Confirmed!
        let mut flow_low: FlowIpV4<()> = Flow::new(
            Timestamp(300),
            TupleV4::new(&pkt1, &mut vni).unwrap(),
            &pkt1,
        );
        for i in 0..10u64 {
            flow_low.update(
                &DummyMeta {
                    ts: Timestamp(300 + i),
                    raw: &raw1,
                },
                &pkt1,
            );
        }
        assert_eq!(flow_low.base.confidence, OrientationConfidence::Low);
        assert!(flow_low.base.confidence.is_heuristic());
        let tuple_before = flow_low.base.id.tuple;
        flow_low.confirm_direction();
        assert_eq!(flow_low.base.id.tuple, tuple_before);
        assert_eq!(flow_low.base.confidence, OrientationConfidence::Confirmed);
        assert!(flow_low.base.confidence.is_authoritative());

        // Symmetric tuple: High only when an actual L4 signal (e.g. SYN) is present; Low otherwise.
        let sym_ack = build_tcp_ipv4(clt_ip, clt_ip, 5000, 5000, 0x10, &[]);
        let pkt_sym_ack =
            Packet::from_bytes(&sym_ack, LinkType::Ethernet, ParseMode::Outermost).unwrap();
        let flow_sym_ack: FlowIpV4<()> = Flow::new(
            Timestamp(400),
            TupleV4::new(&pkt_sym_ack, &mut vni).unwrap(),
            &pkt_sym_ack,
        );
        assert_eq!(flow_sym_ack.base.confidence, OrientationConfidence::Low);

        let sym_syn = build_tcp_ipv4(clt_ip, clt_ip, 5000, 5000, 0x02, &[]);
        let pkt_sym_syn =
            Packet::from_bytes(&sym_syn, LinkType::Ethernet, ParseMode::Outermost).unwrap();
        let flow_sym_syn: FlowIpV4<()> = Flow::new(
            Timestamp(401),
            TupleV4::new(&pkt_sym_syn, &mut vni).unwrap(),
            &pkt_sym_syn,
        );
        assert_eq!(flow_sym_syn.base.confidence, OrientationConfidence::High);
    }

    #[allow(clippy::too_many_arguments)]
    fn build_tcp_ipv4_with_ipid_and_df(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        ip_id: u16,
        df: bool,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let total_len = (20 + 20 + payload.len()) as u16;
        let mut buf = Vec::with_capacity(14 + total_len as usize);
        buf.extend_from_slice(&[0x00, 0x00, 0x0C, 0x33, 0x44, 0x55]);
        buf.extend_from_slice(&[0x00, 0x00, 0x00, 0x99, 0xaa, 0xbb]);
        buf.extend_from_slice(&[0x08, 0x00]);
        buf.push(0x45);
        buf.push(0x00);
        buf.extend_from_slice(&total_len.to_be_bytes());
        buf.extend_from_slice(&ip_id.to_be_bytes());
        buf.extend_from_slice(if df { &[0x40, 0x00] } else { &[0x00, 0x00] });
        buf.push(64);
        buf.push(6); // TCP
        buf.extend_from_slice(&[0x00, 0x00]);
        buf.extend_from_slice(&src_ip);
        buf.extend_from_slice(&dst_ip);
        buf.extend_from_slice(&src_port.to_be_bytes());
        buf.extend_from_slice(&dst_port.to_be_bytes());
        buf.extend_from_slice(&seq.to_be_bytes());
        buf.extend_from_slice(&ack.to_be_bytes());
        buf.push(0x50);
        buf.push(flags);
        buf.extend_from_slice(&65535u16.to_be_bytes());
        buf.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        buf.extend_from_slice(payload);
        buf
    }

    #[test]
    fn test_ip_loss_and_global_ipid_circuit_breaker() {
        let mut vni = VniMapper::default();
        let clt_ip = [10, 0, 0, 1];
        let srv_ip = [10, 0, 0, 2];

        // 1. Sequential per-flow IP.ID with DF=0 and a gap of 2 packets (100 -> 101 -> 104)
        let p1 = build_tcp_ipv4_with_ipid_and_df(
            clt_ip,
            srv_ip,
            50000,
            443,
            100,
            false,
            1,
            1,
            0x02,
            &[],
        );
        let pkt1 = Packet::from_bytes(&p1, LinkType::Ethernet, ParseMode::Outermost).unwrap();
        let tuple = TupleV4::new(&pkt1, &mut vni).unwrap();
        let mut flow: FlowIpV4<()> = Flow::new(Timestamp(1), tuple, &pkt1);
        flow.update(
            &DummyMeta {
                ts: Timestamp(1),
                raw: &p1,
            },
            &pkt1,
        );

        let p2 = build_tcp_ipv4_with_ipid_and_df(
            clt_ip, srv_ip, 50000, 443, 101, false, 2, 1, 0x10, b"a",
        );
        let pkt2 = Packet::from_bytes(&p2, LinkType::Ethernet, ParseMode::Outermost).unwrap();
        flow.update(
            &DummyMeta {
                ts: Timestamp(2),
                raw: &p2,
            },
            &pkt2,
        );
        assert_eq!(flow.base.ip.u_lost, 0);

        let p3 = build_tcp_ipv4_with_ipid_and_df(
            clt_ip, srv_ip, 50000, 443, 104, false, 3, 1, 0x10, b"b",
        );
        let pkt3 = Packet::from_bytes(&p3, LinkType::Ethernet, ParseMode::Outermost).unwrap();
        flow.update(
            &DummyMeta {
                ts: Timestamp(3),
                raw: &p3,
            },
            &pkt3,
        );
        assert_eq!(flow.base.ip.u_lost, 2);

        // 2. Downlink server with DF=0 but shared global IP.ID jumping > 16: circuit-breaker resets d_lost to 0 and disables tracking
        for (i, &id) in [500u16, 505, 550, 552].iter().enumerate() {
            let raw = build_tcp_ipv4_with_ipid_and_df(
                srv_ip,
                clt_ip,
                443,
                50000,
                id,
                false,
                100 + i as u32,
                2,
                0x10,
                b"x",
            );
            let pkt = Packet::from_bytes(&raw, LinkType::Ethernet, ParseMode::Outermost).unwrap();
            flow.update(
                &DummyMeta {
                    ts: Timestamp(10 + i as u64),
                    raw: &raw,
                },
                &pkt,
            );
        }
        assert_eq!(flow.base.ip.d_lost, 0);
        assert_eq!(flow.base.ip.d_id, Some(0));
    }

    #[test]
    fn test_tcp_retransmission_and_keepalive() {
        let mut vni = VniMapper::default();
        let clt_ip = [10, 0, 0, 1];
        let srv_ip = [10, 0, 0, 2];

        // 1. Initial segment seq=1000, len=10 -> expected_seq becomes 1010
        let p1 = build_tcp_ipv4_with_seq(clt_ip, srv_ip, 50000, 443, 1000, 1, 0x18, b"0123456789");
        let pkt1 = Packet::from_bytes(&p1, LinkType::Ethernet, ParseMode::Outermost).unwrap();
        let tuple = TupleV4::new(&pkt1, &mut vni).unwrap();
        let mut flow: FlowIpV4<()> = Flow::new(Timestamp(1), tuple, &pkt1);
        flow.update(
            &DummyMeta {
                ts: Timestamp(1),
                raw: &p1,
            },
            &pkt1,
        );
        assert_eq!(flow.base.tcp.u_seq, 1010);
        assert_eq!(flow.base.tcp.u_rtx, 0);

        // 2. Retransmission of seq=1000, len=10 -> u_rtx becomes 1
        flow.update(
            &DummyMeta {
                ts: Timestamp(2),
                raw: &p1,
            },
            &pkt1,
        );
        assert_eq!(flow.base.tcp.u_seq, 1010);
        assert_eq!(flow.base.tcp.u_rtx, 1);

        // 3. TCP Keep-Alive probe (seq=1009 == expected_seq - 1, len=1) -> ignored, u_rtx stays 1
        let ka = build_tcp_ipv4_with_seq(clt_ip, srv_ip, 50000, 443, 1009, 1, 0x10, b"0");
        let pkt_ka = Packet::from_bytes(&ka, LinkType::Ethernet, ParseMode::Outermost).unwrap();
        flow.update(
            &DummyMeta {
                ts: Timestamp(3),
                raw: &ka,
            },
            &pkt_ka,
        );
        assert_eq!(flow.base.tcp.u_rtx, 1);
    }

    struct SnaplenMeta<'a> {
        ts: Timestamp,
        caplen: u32,
        origlen: u32,
        raw: &'a [u8],
    }

    impl PacketMetadata for SnaplenMeta<'_> {
        fn timestamp(&self) -> Timestamp {
            self.ts
        }
        fn caplen(&self) -> u32 {
            self.caplen
        }
        fn origlen(&self) -> u32 {
            self.origlen
        }
        fn data(&self) -> &[u8] {
            self.raw
        }
    }

    #[test]
    fn test_snaplen_truncated_tcp_segment_bytes_and_seq_tracking() {
        let mut vni = VniMapper::default();
        let clt_ip = [10, 0, 0, 1];
        let srv_ip = [10, 0, 0, 2];
        let payload_1460 = vec![0x41u8; 1460];

        // 1. 1514B Ethernet(14) + IPv4(20) + TCP(20) + 1460B payload truncated at snaplen = 256
        let full1 =
            build_tcp_ipv4_with_seq(clt_ip, srv_ip, 50000, 443, 1000, 1, 0x18, &payload_1460);
        assert_eq!(full1.len(), 1514);
        let cap1 = &full1[..256];
        let meta1 = SnaplenMeta {
            ts: Timestamp(1),
            caplen: 256,
            origlen: 1514,
            raw: cap1,
        };
        let pkt1 = Packet::from_bytes(meta1.data(), LinkType::Ethernet, ParseMode::Innermost)
            .unwrap();
        assert_eq!(pkt1.data().len(), 202);
        assert_eq!(pkt1.wire_payload_len(&meta1), 1460);

        let tuple = TupleV4::new(&pkt1, &mut vni).unwrap();
        let mut flow: FlowIpV4<()> = Flow::new(Timestamp(1), tuple, &pkt1);
        flow.update(&meta1, &pkt1);

        assert_eq!(flow.base.metrics.u_bytes, 1514);
        assert_eq!(flow.base.metrics.u_payload_bytes, 1460);
        assert_eq!(flow.base.metrics.u_payload_pkts, 1);
        assert_eq!(flow.base.tcp.u_seq, 2460);
        assert_eq!(flow.base.tcp.u_rtx, 0);

        // 2. Next contiguous segment (seq = 2460, 1460B payload) also truncated at snaplen = 256:
        //    must NOT trigger a false retransmission!
        let full2 =
            build_tcp_ipv4_with_seq(clt_ip, srv_ip, 50000, 443, 2460, 1, 0x18, &payload_1460);
        let meta2 = SnaplenMeta {
            ts: Timestamp(2),
            caplen: 256,
            origlen: 1514,
            raw: &full2[..256],
        };
        let pkt2 = Packet::from_bytes(meta2.data(), LinkType::Ethernet, ParseMode::Innermost)
            .unwrap();
        flow.update(&meta2, &pkt2);

        assert_eq!(flow.base.metrics.u_bytes, 3028);
        assert_eq!(flow.base.metrics.u_payload_bytes, 2920);
        assert_eq!(flow.base.tcp.u_seq, 3920);
        assert_eq!(flow.base.tcp.u_rtx, 0);

        // 3. True retransmission of seq = 2460 truncated at snaplen = 256 -> u_rtx == 1
        flow.update(
            &SnaplenMeta {
                ts: Timestamp(3),
                caplen: 256,
                origlen: 1514,
                raw: &full2[..256],
            },
            &pkt2,
        );
        assert_eq!(flow.base.tcp.u_rtx, 1);

        // 4. Segment with 12B TCP options (data_offset = 8 -> 32B TCP header, 1448B payload on 1514B frame)
        let mut opt_frame = Vec::with_capacity(256);
        opt_frame.extend_from_slice(&full1[..34]); // Eth(14) + IPv4(20, total_length=1500)
        opt_frame.extend_from_slice(&full1[34..54]); // TCP fixed 20B
        opt_frame[46] = 0x80; // TCP data_offset = 8 (32 bytes)
        opt_frame.extend_from_slice(&[0x01, 0x01, 0x08, 0x0a, 0, 0, 0, 1, 0, 0, 0, 2]); // 12B NOP+TS
        opt_frame.resize(256, 0x42);
        let meta_opt = SnaplenMeta {
            ts: Timestamp(4),
            caplen: 256,
            origlen: 1514,
            raw: &opt_frame,
        };
        let pkt_opt =
            Packet::from_bytes(meta_opt.data(), LinkType::Ethernet, ParseMode::Innermost).unwrap();
        assert_eq!(pkt_opt.wire_payload_len(&meta_opt), 1448);
    }

    #[test]
    fn test_snaplen_truncated_padded_pure_tcp_ack() {
        let mut vni = VniMapper::default();
        let clt_ip = [10, 0, 0, 1];
        let srv_ip = [10, 0, 0, 2];

        // 1. Seed flow with initial data packet (seq=1000, len=10 -> u_seq=1010)
        let init = build_tcp_ipv4_with_seq(clt_ip, srv_ip, 50000, 443, 1000, 1, 0x18, b"0123456789");
        let init_pkt =
            Packet::from_bytes(&init, LinkType::Ethernet, ParseMode::Innermost).unwrap();
        let tuple = TupleV4::new(&init_pkt, &mut vni).unwrap();
        let mut flow: FlowIpV4<()> = Flow::new(Timestamp(1), tuple, &init_pkt);
        flow.update(
            &DummyMeta {
                ts: Timestamp(1),
                raw: &init,
            },
            &init_pkt,
        );
        assert_eq!(flow.base.tcp.u_seq, 1010);

        // 2. Minimum 60B Ethernet-padded pure TCP ACK (ipv4.total_length = 40, 54B headers + 6B L2 padding)
        //    truncated at snaplen = 54 (origlen = 60, caplen = 54)
        let mut ack_60 = build_tcp_ipv4_with_seq(clt_ip, srv_ip, 50000, 443, 1010, 500, 0x10, &[]);
        assert_eq!(ack_60.len(), 54);
        ack_60.extend_from_slice(&[0u8; 6]); // 6B Ethernet L2 padding -> 60B on wire

        let meta_ack = SnaplenMeta {
            ts: Timestamp(2),
            caplen: 54,
            origlen: 60,
            raw: &ack_60[..54],
        };
        let pkt_ack =
            Packet::from_bytes(meta_ack.data(), LinkType::Ethernet, ParseMode::Innermost).unwrap();
        assert_eq!(pkt_ack.wire_payload_len(&meta_ack), 0);

        flow.update(&meta_ack, &pkt_ack);
        assert_eq!(flow.base.metrics.u_bytes, (init.len() + 60) as u64);
        assert_eq!(flow.base.metrics.u_payload_bytes, 10);
        assert_eq!(flow.base.metrics.u_payload_pkts, 1);
        assert_eq!(flow.base.tcp.u_seq, 1010);
        assert_eq!(flow.base.tcp.u_rtx, 0);
    }

    #[test]
    fn test_snaplen_forged_headers_clamped_to_physical_wire_len() {
        let mut vni = VniMapper::default();
        let clt_ip = [10, 0, 0, 1];
        let srv_ip = [10, 0, 0, 2];

        // 1. Forged ipv4.total_length = 5000 on a 100B wire packet truncated at snaplen = 64 (54B headers -> 46B payload)
        let mut forged_tcp =
            build_tcp_ipv4_with_seq(clt_ip, srv_ip, 50000, 443, 1000, 1, 0x18, &[0xAA; 46]);
        assert_eq!(forged_tcp.len(), 100);
        forged_tcp[16..18].copy_from_slice(&5000u16.to_be_bytes()); // forged IPv4 total_length = 5000

        let meta = SnaplenMeta {
            ts: Timestamp(1),
            caplen: 64,
            origlen: 100,
            raw: &forged_tcp[..64],
        };
        let pkt =
            Packet::from_bytes(meta.data(), LinkType::Ethernet, ParseMode::Innermost).unwrap();
        assert_eq!(pkt.wire_payload_len(&meta), 46);

        let tuple = TupleV4::new(&pkt, &mut vni).unwrap();
        let mut flow: FlowIpV4<()> = Flow::new(Timestamp(1), tuple, &pkt);
        flow.update(&meta, &pkt);
        assert_eq!(flow.base.metrics.u_bytes, 100);
        assert_eq!(flow.base.metrics.u_payload_bytes, 46);

        // 2. UDP packet where udp.length (28 -> 20B payload) is smaller than ipv4.total_length (86)
        let mut udp_buf = vec![0u8; 64];
        udp_buf[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        udp_buf[14] = 0x45;
        udp_buf[16..18].copy_from_slice(&86u16.to_be_bytes());
        udp_buf[22] = 64;
        udp_buf[23] = 17; // UDP
        udp_buf[26..30].copy_from_slice(&clt_ip);
        udp_buf[30..34].copy_from_slice(&srv_ip);
        udp_buf[34..36].copy_from_slice(&50000u16.to_be_bytes());
        udp_buf[36..38].copy_from_slice(&53u16.to_be_bytes());
        udp_buf[38..40].copy_from_slice(&28u16.to_be_bytes()); // 8B UDP hdr + 20B UDP payload
        let meta_udp = SnaplenMeta {
            ts: Timestamp(2),
            caplen: 64,
            origlen: 100,
            raw: &udp_buf,
        };
        let pkt_udp =
            Packet::from_bytes(meta_udp.data(), LinkType::Ethernet, ParseMode::Innermost).unwrap();
        assert_eq!(pkt_udp.wire_payload_len(&meta_udp), 20);
    }

    #[test]
    fn test_snaplen_tso_superframe_ipv6_and_broken_origlen() {
        let mut vni = VniMapper::default();
        let clt_ip = [10, 0, 0, 1];
        let srv_ip = [10, 0, 0, 2];

        // 1. TSO super-frame: origlen = 8246, caplen = 256, ipv4.total_length = 0 (54B headers + 8192B payload)
        let mut tso =
            build_tcp_ipv4_with_seq(clt_ip, srv_ip, 50000, 443, 1000, 1, 0x18, &[0x55; 202]);
        assert_eq!(tso.len(), 256);
        tso[16..18].copy_from_slice(&0u16.to_be_bytes()); // ipv4.total_length = 0 (TSO)

        let meta_tso = SnaplenMeta {
            ts: Timestamp(1),
            caplen: 256,
            origlen: 8246,
            raw: &tso,
        };
        let pkt_tso =
            Packet::from_bytes(meta_tso.data(), LinkType::Ethernet, ParseMode::Innermost).unwrap();
        assert_eq!(pkt_tso.wire_payload_len(&meta_tso), 8192);

        let tuple = TupleV4::new(&pkt_tso, &mut vni).unwrap();
        let mut flow: FlowIpV4<()> = Flow::new(Timestamp(1), tuple, &pkt_tso);
        flow.update(&meta_tso, &pkt_tso);
        assert_eq!(flow.base.metrics.u_bytes, 8246);
        assert_eq!(flow.base.metrics.u_payload_bytes, 8192);
        assert_eq!(flow.base.tcp.u_seq, 9192);

        // 2. IPv6 TCP frame (14B Eth + 40B IPv6 [payload_len=1460] + 20B TCP + 1440B payload = 1514B) truncated at 128B
        let mut v6 = vec![0u8; 128];
        v6[12..14].copy_from_slice(&0x86DDu16.to_be_bytes());
        v6[14] = 0x60;
        v6[18..20].copy_from_slice(&1460u16.to_be_bytes()); // IPv6 payload_length = 1460
        v6[20] = 6; // Next Header = TCP
        v6[21] = 64;
        v6[54..56].copy_from_slice(&50000u16.to_be_bytes());
        v6[56..58].copy_from_slice(&443u16.to_be_bytes());
        v6[66] = 0x50; // TCP data_offset = 5 (20B)
        v6[67] = 0x18;
        let meta_v6 = SnaplenMeta {
            ts: Timestamp(2),
            caplen: 128,
            origlen: 1514,
            raw: &v6,
        };
        let pkt_v6 =
            Packet::from_bytes(meta_v6.data(), LinkType::Ethernet, ParseMode::Innermost).unwrap();
        assert_eq!(pkt_v6.wire_payload_len(&meta_v6), 1440);

        // 3. Broken synthetic caller passing origlen < caplen (origlen = 0, caplen = 74)
        let full_small =
            build_tcp_ipv4_with_seq(clt_ip, srv_ip, 50000, 443, 1000, 1, 0x18, &[0x11; 20]);
        assert_eq!(full_small.len(), 74);
        let broken_meta = SnaplenMeta {
            ts: Timestamp(3),
            caplen: 74,
            origlen: 0,
            raw: &full_small,
        };
        assert_eq!(broken_meta.wire_len(), 74);
        let pkt_small =
            Packet::from_bytes(broken_meta.data(), LinkType::Ethernet, ParseMode::Innermost)
                .unwrap();
        assert_eq!(pkt_small.wire_payload_len(&broken_meta), 20);
    }

    #[test]
    fn test_flow_metrics_ipv6_fragmentation_counters() {
        use crate::tracker::tuple::TupleV6;

        struct RawMeta<'a> {
            ts: Timestamp,
            raw: &'a [u8],
        }
        impl PacketMetadata for RawMeta<'_> {
            fn timestamp(&self) -> Timestamp {
                self.ts
            }
            fn caplen(&self) -> u32 {
                self.raw.len() as u32
            }
            fn origlen(&self) -> u32 {
                self.raw.len() as u32
            }
            fn data(&self) -> &[u8] {
                self.raw
            }
        }

        let build_v6_frag = |src_last: u8, dst_last: u8, off_flags: u16, body: &[u8]| -> Vec<u8> {
            let mut f = vec![
                0x00, 0x11, 0x22, 0x33, 0x44, dst_last, 0x66, 0x77, 0x88, 0x99, 0xaa, src_last,
                0x86, 0xdd, 0x60, 0x00, 0x00, 0x00,
            ];
            let plen = (8 + body.len()) as u16;
            f.extend_from_slice(&plen.to_be_bytes());
            f.extend_from_slice(&[44, 64]); // Next Header = Fragment (44)
            f.extend_from_slice(&[
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, src_last,
            ]);
            f.extend_from_slice(&[
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, dst_last,
            ]);
            f.extend_from_slice(&[17, 0]); // Next Header = UDP (17)
            f.extend_from_slice(&off_flags.to_be_bytes());
            f.extend_from_slice(&0x1122_3344u32.to_be_bytes());
            f.extend_from_slice(body);
            f
        };

        let mut vni = VniMapper::new();

        // Uplink: first fragment (off=0, M=1) + terminal fragment (off=1, M=0)
        let u0 = build_v6_frag(1, 2, 0x0001, &[0xc3, 0x50, 0x00, 0x35, 0, 16, 0, 0]);
        let u1 = build_v6_frag(1, 2, 0x0008, b"payload!");
        // Downlink: first fragment (off=0, M=1) + middle (off=1, M=1) + terminal (off=2, M=0)
        let d0 = build_v6_frag(2, 1, 0x0001, &[0x00, 0x35, 0xc3, 0x50, 0, 24, 0, 0]);
        let d1 = build_v6_frag(2, 1, 0x0009, b"mid-frag");
        let d2 = build_v6_frag(2, 1, 0x0010, b"end-frag");

        let pkt_u0 = Packet::from_bytes(&u0, LinkType::Ethernet, ParseMode::Innermost).unwrap();
        let tuple = TupleV6::new(&pkt_u0, &mut vni).unwrap();
        let mut flow: Flow<TupleV6, ()> = Flow::new(Timestamp(1), tuple, &pkt_u0);

        for (idx, raw) in [&u0, &u1, &d0, &d1, &d2].into_iter().enumerate() {
            let meta = RawMeta {
                ts: Timestamp(idx as u64 + 1),
                raw,
            };
            let pkt =
                Packet::from_bytes(meta.data(), LinkType::Ethernet, ParseMode::Innermost).unwrap();
            flow.update(&meta, &pkt);
        }

        assert_eq!(flow.base.metrics.u_pkts, 2);
        assert_eq!(flow.base.metrics.u_fragments, 2);
        assert_eq!(flow.base.metrics.u_fragmented_pkts, 1);
        assert_eq!(flow.base.metrics.d_pkts, 3);
        assert_eq!(flow.base.metrics.d_fragments, 3);
        assert_eq!(flow.base.metrics.d_fragmented_pkts, 1);

        // RFC 6946 atomic fragment (off=0, M=0) MUST NOT increment fragment counters
        let atomic_raw = build_v6_frag(1, 2, 0x0000, &[0xc3, 0x50, 0x00, 0x35, 0, 8, 0, 0]);
        let atomic_meta = RawMeta {
            ts: Timestamp(10),
            raw: &atomic_raw,
        };
        let atomic_pkt = Packet::from_bytes(&atomic_raw, LinkType::Ethernet, ParseMode::Innermost)
            .expect("atomic UDP packet must parse");
        let atomic_tuple = TupleV6::new(&atomic_pkt, &mut vni).unwrap();
        let mut atomic_flow: Flow<TupleV6, ()> =
            Flow::new(Timestamp(10), atomic_tuple, &atomic_pkt);
        atomic_flow.update(&atomic_meta, &atomic_pkt);
        assert_eq!(atomic_flow.base.metrics.u_fragments, 0);
        assert_eq!(atomic_flow.base.metrics.u_fragmented_pkts, 0);
    }
}
