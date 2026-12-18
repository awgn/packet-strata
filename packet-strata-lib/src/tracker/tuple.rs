//! Flow tuples and canonical symmetric hashing
//!
//! This module defines the [`Tuple`] trait and its concrete implementations:
//! - [`TupleV4`]: IPv4 5-tuple (`src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`) + [`VniId`]
//! - [`TupleV6`]: IPv6 5-tuple (`src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`) + [`VniId`]
//! - [`TupleEth`]: Ethernet L2 3-tuple (`src`, `dst`, `protocol`)
//!
//! # Canonical Bidirectional Lookup (`Symmetric<T>`)
//!
//! By default, [`TupleV4`], [`TupleV6`], and [`TupleEth`] implement directional `Hash` and `Eq`
//! (`(A -> B) != (B -> A)`). When tracking bidirectional flows in [`Tracker`](crate::tracker::Tracker),
//! wrapping a tuple in [`Symmetric<T>`] switches `Hash` and `Eq` to [`Tuple::hash_canonical`] and
//! [`Tuple::eq_canonical`], guaranteeing that:
//! - `Hash(Symmetric(A -> B)) == Hash(Symmetric(B -> A))`
//! - `Symmetric(A -> B) == Symmetric(B -> A)`
//!
//! This allows both uplink (`A -> B`) and downlink (`B -> A`) packets to resolve to the exact
//! same flow entry in a single hash table lookup without allocating or mutating the key when
//! [`Flow::flip_direction`](crate::tracker::flow::Flow::flip_direction) is called.
//!
//! # Example
//!
//! ```
//! use std::collections::hash_map::DefaultHasher;
//! use std::hash::{Hash, Hasher};
//! use std::net::Ipv4Addr;
//! use packet_strata::packet::protocol::IpProto;
//! use packet_strata::tracker::tuple::{Symmetric, Tuple, TupleV4};
//! use packet_strata::tracker::vni::VniId;
//!
//! let uplink = TupleV4 {
//!     src_ip: Ipv4Addr::new(10, 0, 0, 1),
//!     dst_ip: Ipv4Addr::new(1, 1, 1, 1),
//!     src_port: 50000,
//!     dst_port: 443,
//!     protocol: IpProto::TCP,
//!     vni: VniId::default(),
//! };
//!
//! let downlink = uplink.flip();
//!
//! // Directional tuples are distinct:
//! assert_ne!(uplink, downlink);
//!
//! // Symmetric wrappers are equal and produce the exact same hash:
//! assert_eq!(Symmetric(uplink), Symmetric(downlink));
//!
//! let mut h1 = DefaultHasher::new();
//! let mut h2 = DefaultHasher::new();
//! Symmetric(uplink).hash(&mut h1);
//! Symmetric(downlink).hash(&mut h2);
//! assert_eq!(h1.finish(), h2.finish());
//! ```

use serde::{Deserialize, Serialize};
use smallvec::SmallVec;
use std::hash::{Hash, Hasher};
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::packet::ether::EthAddr;
use crate::packet::header::{NetworkTunnelLayer, SourceDestLayer, TransportLayer};
use crate::packet::ipv4::Ipv4Header;
use crate::packet::ipv6::Ipv6Header;
use crate::packet::protocol::{EtherProto, IpProto};
use crate::packet::HeaderParser;
use crate::tracker::flow::IcmpError;
use crate::{
    packet::{
        header::{LinkLayer, NetworkLayer},
        Packet,
    },
    tracker::vni::{VniId, VniLayer, VniMapper},
};

/// Common trait for all flow tuple types
///
/// This trait defines the interface for creating flow tuples from packets.
/// (e.g., 5-tuple with VNI, 3-tuple, MAC-based, etc.)
pub trait Tuple: Sized + Hash + Eq + Clone + Copy {
    type Addr: Eq;

    /// Create a new flow tuple from a packet
    fn from_packet(pkt: &Packet<'_>, vni_mapper: &mut VniMapper) -> Option<Self>;

    /// If `pkt` is an ICMP/ICMPv6 error message carrying an inner IP + L4 header
    /// (`TCP`, `UDP`, or `SCTP`), extracts the [`IcmpError`] and the inner flow tuple
    /// of the offending packet using `vni`.
    #[inline(always)]
    fn from_icmp_error(pkt: &Packet<'_>, vni: VniId) -> Option<(IcmpError, Self)> {
        let _ = (pkt, vni);
        None
    }

    /// Flip the source and destination fields of the flow tuple
    fn flip(&self) -> Self;

    /// Hashes the tuple in a canonical (symmetric) way without creating a new instance.
    /// Used by `Symmetric` wrapper to ensure `Hash(A->B) == Hash(B->A)`.
    fn hash_canonical<H: Hasher>(&self, state: &mut H);

    /// Checks equality in a canonical (symmetric) way without creating a new instance.
    /// Used by `Symmetric` wrapper to ensure `Eq(A->B, B->A)`.
    fn eq_canonical(&self, other: &Self) -> bool;

    /// Checks if the packet travels in the same direction (source -> dest) as this tuple.
    fn is_same_dir(&self, pkt: &Packet<'_>) -> bool;

    /// Checks if the tuple is symmetric (source equals destination).
    ///
    /// A tuple is considered symmetric when both the source address equals the destination
    /// address and the source port equals the destination port. This is useful for
    /// identifying self-referential connections.
    #[inline(always)]
    fn is_symmetric(&self) -> bool {
        self.source_port() == self.dest_port() && self.source() == self.dest()
    }

    /// Returns the source address of the flow tuple.
    fn source(&self) -> Self::Addr;

    /// Returns the destination address of the flow tuple.
    fn dest(&self) -> Self::Addr;

    /// Returns the source port of the flow tuple.
    fn source_port(&self) -> u16;

    /// Returns the destination port of the flow tuple.
    fn dest_port(&self) -> u16;

    /// Returns the IP protocol of the flow tuple.
    fn protocol(&self) -> IpProto;

    /// Returns the VNI (VXLAN Network Identifier) of the flow tuple.
    fn vni(&self) -> VniId;
}

#[cold]
#[inline(never)]
fn extract_vni_slow(
    network_tunnel_layers: &[NetworkTunnelLayer<'_>],
    vni_mapper: &mut VniMapper,
) -> Option<VniId> {
    let vni_stack: SmallVec<[VniLayer; 4]> = network_tunnel_layers
        .iter()
        .filter_map(|t| VniLayer::try_from(t).ok())
        .collect();

    if vni_stack.is_empty() {
        return Some(VniId::default());
    }

    Some(vni_mapper.get_or_create_vni_id(&vni_stack))
}

/// Helper function to extract VNI from packet tunnels
///
/// This function is shared between all Tuple implementations to avoid code duplication.
/// Returns `VNI_NULL` if there are no tunnel layers, otherwise extracts and maps the VNI stack.
#[inline(always)]
fn extract_vni(pkt: &Packet<'_>, vni_mapper: &mut VniMapper) -> Option<VniId> {
    let network_tunnel_layers = pkt.tunnels();

    if network_tunnel_layers.is_empty() {
        return Some(VniId::default());
    }

    extract_vni_slow(network_tunnel_layers, vni_mapper)
}

/// Helper function to extract transport layer ports
///
/// Returns (src_port, dst_port) or (0, 0) if no transport layer is present.
#[inline(always)]
fn extract_ports(pkt: &Packet<'_>) -> (u16, u16) {
    pkt.transport().map(|t| t.ports()).unwrap_or((0, 0))
}

/// Zero-cost wrapper that switches a [`Tuple`]'s `Hash` and `PartialEq`/`Eq` implementations
/// to [`Tuple::hash_canonical`] and [`Tuple::eq_canonical`] (`Symmetric(A -> B) == Symmetric(B -> A)`).
#[derive(Debug, Copy, Clone)]
#[repr(transparent)]
pub struct Symmetric<T: Tuple>(pub T);

impl<T: Tuple> PartialEq for Symmetric<T> {
    #[inline(always)]
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_canonical(&other.0)
    }
}

impl<T: Tuple> Eq for Symmetric<T> {}

impl<T: Tuple> Hash for Symmetric<T> {
    #[inline(always)]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hash_canonical(state);
    }
}

impl<T: Tuple> From<T> for Symmetric<T> {
    #[inline(always)]
    fn from(t: T) -> Self {
        Self(t)
    }
}

/// IPv4 5-tuple flow with VNI support
///
/// This tuple uniquely identifies a network flow using:
/// - Source and destination IPv4 addresses
/// - Source and destination ports
/// - IP protocol number
/// - Virtual Network Identifier (VNI) for tunnel-aware flow tracking
#[derive(Hash, Eq, PartialEq, Debug, Copy, Clone, Serialize, Deserialize)]
pub struct TupleV4 {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: IpProto,
    pub vni: VniId,
}

impl Default for TupleV4 {
    fn default() -> Self {
        Self {
            src_ip: Ipv4Addr::UNSPECIFIED,
            dst_ip: Ipv4Addr::UNSPECIFIED,
            src_port: 0,
            dst_port: 0,
            protocol: IpProto::default(),
            vni: VniId::default(),
        }
    }
}

impl TupleV4 {
    #[inline(always)]
    const fn endpoint_u64(ip: Ipv4Addr, port: u16) -> u64 {
        ((u32::from_be_bytes(ip.octets()) as u64) << 16) | (port as u64)
    }

    /// Create a new IPv4 flow tuple from a packet
    ///
    /// Returns `None` if the packet does not contain an IPv4 header or if VNI extraction fails.
    #[inline(always)]
    pub fn new(pkt: &Packet<'_>, vni_mapper: &mut VniMapper) -> Option<Self> {
        let NetworkLayer::Ipv4(ipv4) = pkt.network()? else {
            return None;
        };

        let src_ip = ipv4.header.src_ip();
        let dst_ip = ipv4.header.dst_ip();
        let protocol = ipv4.header.protocol();
        let (src_port, dst_port) = extract_ports(pkt);
        let vni = extract_vni(pkt, vni_mapper)?;

        Some(Self {
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            protocol,
            vni,
        })
    }

    #[cold]
    #[inline(never)]
    fn parse_icmp_error_payload(
        icmp_type: u8,
        code: u8,
        payload: &[u8],
        vni: VniId,
    ) -> Option<(IcmpError, Self)> {
        let (ipv4, l4_bytes) = Ipv4Header::from_bytes(payload).ok()?;
        if ipv4.fragment_offset() > 0 || l4_bytes.len() < 4 {
            return None;
        }
        let protocol = ipv4.header.protocol();
        match protocol {
            IpProto::TCP | IpProto::UDP | IpProto::SCTP => {
                let src_port = u16::from_be_bytes([l4_bytes[0], l4_bytes[1]]);
                let dst_port = u16::from_be_bytes([l4_bytes[2], l4_bytes[3]]);
                Some((
                    IcmpError::V4 { icmp_type, code },
                    Self {
                        src_ip: ipv4.header.src_ip(),
                        dst_ip: ipv4.header.dst_ip(),
                        src_port,
                        dst_port,
                        protocol,
                        vni,
                    },
                ))
            }
            _ => None,
        }
    }
}

impl Tuple for TupleV4 {
    type Addr = Ipv4Addr;

    #[inline(always)]
    fn source(&self) -> Self::Addr {
        self.src_ip
    }

    #[inline(always)]
    fn dest(&self) -> Self::Addr {
        self.dst_ip
    }

    #[inline(always)]
    fn source_port(&self) -> u16 {
        self.src_port
    }

    #[inline(always)]
    fn dest_port(&self) -> u16 {
        self.dst_port
    }

    #[inline(always)]
    fn protocol(&self) -> IpProto {
        self.protocol
    }

    #[inline(always)]
    fn vni(&self) -> VniId {
        self.vni
    }

    #[inline(always)]
    fn from_packet(pkt: &Packet<'_>, vni_mapper: &mut VniMapper) -> Option<Self> {
        Self::new(pkt, vni_mapper)
    }

    #[inline(always)]
    fn from_icmp_error(pkt: &Packet<'_>, vni: VniId) -> Option<(IcmpError, Self)> {
        if let Some(TransportLayer::Icmp(icmp)) = pkt.transport() {
            if icmp.icmp_type().is_error() {
                return Self::parse_icmp_error_payload(
                    icmp.icmp_type().0,
                    icmp.code(),
                    pkt.data(),
                    vni,
                );
            }
        }
        None
    }

    #[inline(always)]
    fn flip(&self) -> Self {
        Self {
            src_ip: self.dst_ip,
            dst_ip: self.src_ip,
            src_port: self.dst_port,
            dst_port: self.src_port,
            protocol: self.protocol,
            vni: self.vni,
        }
    }

    #[inline(always)]
    fn hash_canonical<H: Hasher>(&self, state: &mut H) {
        let ep1 = Self::endpoint_u64(self.src_ip, self.src_port);
        let ep2 = Self::endpoint_u64(self.dst_ip, self.dst_port);
        let (lo, hi) = if ep1 <= ep2 { (ep1, ep2) } else { (ep2, ep1) };

        let vni_raw = self.vni.as_u32();
        let w0 = lo | ((u8::from(self.protocol) as u64) << 48) | (((vni_raw & 0xFF) as u64) << 56);
        let w1 = hi | (((vni_raw >> 8) as u64) << 48);
        state.write_u128(((w1 as u128) << 64) | (w0 as u128));
    }

    #[inline(always)]
    fn eq_canonical(&self, other: &Self) -> bool {
        if self.protocol != other.protocol || self.vni != other.vni {
            return false;
        }

        let s1 = Self::endpoint_u64(self.src_ip, self.src_port);
        let s2 = Self::endpoint_u64(self.dst_ip, self.dst_port);
        let o1 = Self::endpoint_u64(other.src_ip, other.src_port);
        let o2 = Self::endpoint_u64(other.dst_ip, other.dst_port);

        (s1 == o1 && s2 == o2) || (s1 == o2 && s2 == o1)
    }

    #[inline(always)]
    fn is_same_dir(&self, pkt: &Packet<'_>) -> bool {
        pkt.network()
            .and_then(|net| SourceDestLayer::<Ipv4Addr>::source(net))
            .is_some_and(|src| src == self.src_ip)
            && pkt
                .transport()
                .and_then(|tr| SourceDestLayer::<u16>::source(tr))
                .unwrap_or(0)
                == self.src_port
    }
}

/// IPv6 5-tuple flow tuple with VNI support
///
/// This tuple uniquely identifies a network flow using:
/// - Source and destination IPv6 addresses
/// - Source and destination ports
/// - IP protocol number (next header)
/// - Virtual Network Identifier (VNI) for tunnel-aware flow tracking
#[derive(Hash, Eq, PartialEq, Debug, Copy, Clone, Serialize, Deserialize)]
pub struct TupleV6 {
    pub src_ip: Ipv6Addr,
    pub dst_ip: Ipv6Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: IpProto,
    pub vni: VniId,
}

impl Default for TupleV6 {
    fn default() -> Self {
        Self {
            src_ip: Ipv6Addr::UNSPECIFIED,
            dst_ip: Ipv6Addr::UNSPECIFIED,
            src_port: 0,
            dst_port: 0,
            protocol: IpProto::default(),
            vni: VniId::default(),
        }
    }
}

impl TupleV6 {
    /// Create a new IPv6 flow tuple from a packet
    ///
    /// Returns `None` if the packet does not contain an IPv6 header or if VNI extraction fails.
    #[inline(always)]
    pub fn new(pkt: &Packet<'_>, vni_mapper: &mut VniMapper) -> Option<Self> {
        let NetworkLayer::Ipv6(ipv6) = pkt.network()? else {
            return None;
        };

        let src_ip = ipv6.header.src_ip();
        let dst_ip = ipv6.header.dst_ip();
        let protocol = ipv6.upper_protocol();
        let (src_port, dst_port) = extract_ports(pkt);
        let vni = extract_vni(pkt, vni_mapper)?;

        Some(Self {
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            protocol,
            vni,
        })
    }

    #[cold]
    #[inline(never)]
    fn parse_icmp6_error_payload(
        icmp_type: u8,
        code: u8,
        payload: &[u8],
        vni: VniId,
    ) -> Option<(IcmpError, Self)> {
        let (ipv6, l4_bytes) = Ipv6Header::from_bytes(payload).ok()?;
        if ipv6
            .fragment_info()
            .is_some_and(|frag| frag.fragment_offset > 0)
            || l4_bytes.len() < 4
        {
            return None;
        }
        let protocol = ipv6.upper_protocol();
        match protocol {
            IpProto::TCP | IpProto::UDP | IpProto::SCTP => {
                let src_port = u16::from_be_bytes([l4_bytes[0], l4_bytes[1]]);
                let dst_port = u16::from_be_bytes([l4_bytes[2], l4_bytes[3]]);
                Some((
                    IcmpError::V6 { icmp_type, code },
                    Self {
                        src_ip: ipv6.header.src_ip(),
                        dst_ip: ipv6.header.dst_ip(),
                        src_port,
                        dst_port,
                        protocol,
                        vni,
                    },
                ))
            }
            _ => None,
        }
    }
}

impl Tuple for TupleV6 {
    type Addr = Ipv6Addr;

    #[inline(always)]
    fn source(&self) -> Self::Addr {
        self.src_ip
    }

    #[inline(always)]
    fn dest(&self) -> Self::Addr {
        self.dst_ip
    }

    #[inline(always)]
    fn source_port(&self) -> u16 {
        self.src_port
    }

    #[inline(always)]
    fn dest_port(&self) -> u16 {
        self.dst_port
    }

    #[inline(always)]
    fn protocol(&self) -> IpProto {
        self.protocol
    }

    #[inline(always)]
    fn vni(&self) -> VniId {
        self.vni
    }

    #[inline(always)]
    fn from_packet(pkt: &Packet<'_>, vni_mapper: &mut VniMapper) -> Option<Self> {
        Self::new(pkt, vni_mapper)
    }

    #[inline(always)]
    fn from_icmp_error(pkt: &Packet<'_>, vni: VniId) -> Option<(IcmpError, Self)> {
        if let Some(TransportLayer::Icmp6(icmp6)) = pkt.transport() {
            if icmp6.icmp6_type().is_error() {
                return Self::parse_icmp6_error_payload(
                    icmp6.icmp6_type().0,
                    icmp6.code(),
                    pkt.data(),
                    vni,
                );
            }
        }
        None
    }

    #[inline(always)]
    fn flip(&self) -> Self {
        Self {
            src_ip: self.dst_ip,
            dst_ip: self.src_ip,
            src_port: self.dst_port,
            dst_port: self.src_port,
            protocol: self.protocol,
            vni: self.vni,
        }
    }

    #[inline(always)]
    fn hash_canonical<H: Hasher>(&self, state: &mut H) {
        let ip1 = u128::from_be_bytes(self.src_ip.octets());
        let ip2 = u128::from_be_bytes(self.dst_ip.octets());
        let (lo_ip, lo_port, hi_ip, hi_port) = if (ip1, self.src_port) <= (ip2, self.dst_port) {
            (ip1, self.src_port, ip2, self.dst_port)
        } else {
            (ip2, self.dst_port, ip1, self.src_port)
        };

        state.write_u128(lo_ip);
        state.write_u128(hi_ip);
        let meta = ((self.vni.as_u32() as u64) << 32)
            | ((lo_port as u64) << 16)
            | (hi_port as u64) ^ ((u8::from(self.protocol) as u64) << 56);
        state.write_u64(meta);
    }

    #[inline(always)]
    fn eq_canonical(&self, other: &Self) -> bool {
        if self.protocol != other.protocol || self.vni != other.vni {
            return false;
        }

        (self.src_ip == other.src_ip
            && self.dst_ip == other.dst_ip
            && self.src_port == other.src_port
            && self.dst_port == other.dst_port)
            || (self.src_ip == other.dst_ip
                && self.dst_ip == other.src_ip
                && self.src_port == other.dst_port
                && self.dst_port == other.src_port)
    }

    #[inline(always)]
    fn is_same_dir(&self, pkt: &Packet<'_>) -> bool {
        pkt.network()
            .and_then(|net| SourceDestLayer::<Ipv6Addr>::source(net))
            .is_some_and(|src| src == self.src_ip)
            && pkt
                .transport()
                .and_then(|tr| SourceDestLayer::<u16>::source(tr))
                .unwrap_or(0)
                == self.src_port
    }
}

/// Ethernet Layer-2 3-tuple (`src` MAC, `dst` MAC, `protocol` EtherType)
#[derive(Hash, Eq, PartialEq, Debug, Copy, Clone, Serialize, Deserialize)]
pub struct TupleEth {
    pub src: EthAddr,
    pub dst: EthAddr,
    pub protocol: EtherProto,
}

impl Default for TupleEth {
    fn default() -> Self {
        Self {
            src: EthAddr::default(),
            dst: EthAddr::default(),
            protocol: EtherProto::default(),
        }
    }
}

impl TupleEth {
    /// Create a new Ethernet flow tuple from a packet
    ///
    /// Returns `None` if the packet is not Ethernet.
    #[inline(always)]
    pub fn new(pkt: &Packet<'_>) -> Option<Self> {
        let LinkLayer::Ethernet(eth) = pkt.link() else {
            return None;
        };

        Some(Self {
            src: *eth.source(),
            dst: *eth.dest(),
            protocol: eth.inner_type(),
        })
    }
}

impl Tuple for TupleEth {
    type Addr = EthAddr;

    #[inline(always)]
    fn source(&self) -> Self::Addr {
        self.src
    }

    #[inline(always)]
    fn dest(&self) -> Self::Addr {
        self.dst
    }

    #[inline(always)]
    fn source_port(&self) -> u16 {
        0
    }

    #[inline(always)]
    fn dest_port(&self) -> u16 {
        0
    }

    #[inline(always)]
    fn protocol(&self) -> IpProto {
        IpProto::default()
    }

    #[inline(always)]
    fn vni(&self) -> VniId {
        VniId::default()
    }

    #[inline(always)]
    fn from_packet(pkt: &Packet<'_>, _vni_mapper: &mut VniMapper) -> Option<Self> {
        Self::new(pkt)
    }

    #[inline(always)]
    fn flip(&self) -> Self {
        Self {
            src: self.dst,
            dst: self.src,
            protocol: self.protocol,
        }
    }

    #[inline(always)]
    fn hash_canonical<H: Hasher>(&self, state: &mut H) {
        self.protocol.hash(state);

        // EthAddr implements Ord so we can compare directly
        if self.src <= self.dst {
            self.src.hash(state);
            self.dst.hash(state);
        } else {
            self.dst.hash(state);
            self.src.hash(state);
        }
    }

    #[inline(always)]
    fn eq_canonical(&self, other: &Self) -> bool {
        if self.protocol != other.protocol {
            return false;
        }

        (self.src == other.src && self.dst == other.dst)
            || (self.src == other.dst && self.dst == other.src)
    }

    #[inline(always)]
    fn is_same_dir(&self, pkt: &Packet<'_>) -> bool {
        SourceDestLayer::<EthAddr>::source(pkt.link()).is_some_and(|src| src == self.src)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::iter::LinkType;
    use crate::packet::ParseMode;
    use std::collections::hash_map::DefaultHasher;

    fn build_eth_ipv6(
        src: [u8; 16],
        dst: [u8; 16],
        next_header: u8,
        ext_and_l4: &[u8],
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(14 + 40 + ext_and_l4.len());
        buf.extend_from_slice(&[0x33, 0x33, 0x00, 0x00, 0x00, 0x16]); // dst MAC
        buf.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]); // src MAC
        buf.extend_from_slice(&0x86DDu16.to_be_bytes());
        buf.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]); // version 6
        buf.extend_from_slice(&(ext_and_l4.len() as u16).to_be_bytes());
        buf.push(next_header);
        buf.push(1); // hop limit
        buf.extend_from_slice(&src);
        buf.extend_from_slice(&dst);
        buf.extend_from_slice(ext_and_l4);
        buf
    }

    #[test]
    fn test_tuple_v6_hop_by_hop_icmpv6_mldv2() {
        let src = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x16];
        // Hop-by-Hop (8B, Next=ICMPv6 58) + MLDv2 ICMPv6 header (8B)
        let body = [
            58, 0, 0x05, 0x02, 0x00, 0x00, 0x01, 0x00, // Hop-by-Hop Router Alert
            143, 0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // ICMPv6 MLDv2 Report
        ];
        // Add trailing Ethernet padding (should be clamped by clamp_to_ip_length)
        let mut raw = build_eth_ipv6(src, dst, 0, &body);
        raw.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);

        let pkt = Packet::from_bytes(&raw, LinkType::Ethernet, ParseMode::Innermost).unwrap();
        let mut vni = VniMapper::new();
        let tuple = TupleV6::new(&pkt, &mut vni).unwrap();
        assert_eq!(tuple.protocol, IpProto::IPV6_ICMP);
        assert_eq!(pkt.data().len(), 0); // 16B payload_len - 8B ext - 8B ICMPv6 = 0B (padding stripped)
    }

    #[test]
    fn test_tuple_v6_asymmetric_extensions_tcp_symmetric_key() {
        let a = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let b = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

        // Forward: Hop-by-Hop (16B) + Fragment (8B, non-zero reserved byte) + TCP (20B)
        let mut fwd_body = Vec::new();
        // Hop-by-Hop: Next=Fragment(44), hdr_ext_len=1 (16B total)
        fwd_body.extend_from_slice(&[44, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        // Fragment: Next=TCP(6), Reserved=0x7f (verify 8B fixed length ignores byte 1)
        fwd_body.extend_from_slice(&[6, 0x7f, 0, 0, 0, 0, 0, 1]);
        // TCP 50000 -> 443
        fwd_body.extend_from_slice(&50000u16.to_be_bytes());
        fwd_body.extend_from_slice(&443u16.to_be_bytes());
        fwd_body.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0x20, 0x00, 0, 0, 0, 0]);
        let fwd_raw = build_eth_ipv6(a, b, 0, &fwd_body);

        // Reverse: plain IPv6 + TCP 443 -> 50000 (no extensions)
        let mut rev_body = Vec::new();
        rev_body.extend_from_slice(&443u16.to_be_bytes());
        rev_body.extend_from_slice(&50000u16.to_be_bytes());
        rev_body.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, 0x50, 0x12, 0x20, 0x00, 0, 0, 0, 0]);
        let rev_raw = build_eth_ipv6(b, a, 6, &rev_body);

        let fwd_pkt = Packet::from_bytes(&fwd_raw, LinkType::Ethernet, ParseMode::Innermost).unwrap();
        let rev_pkt = Packet::from_bytes(&rev_raw, LinkType::Ethernet, ParseMode::Innermost).unwrap();

        let mut vni = VniMapper::new();
        let t_fwd = TupleV6::new(&fwd_pkt, &mut vni).unwrap();
        let t_rev = TupleV6::new(&rev_pkt, &mut vni).unwrap();

        assert_eq!(t_fwd.protocol, IpProto::TCP);
        assert_eq!(t_rev.protocol, IpProto::TCP);
        assert_eq!(Symmetric(t_fwd), Symmetric(t_rev));

        let mut h1 = DefaultHasher::new();
        let mut h2 = DefaultHasher::new();
        Symmetric(t_fwd).hash(&mut h1);
        Symmetric(t_rev).hash(&mut h2);
        assert_eq!(h1.finish(), h2.finish());
    }

    #[test]
    fn test_tuple_v6_ah_extension_udp() {
        let a = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let b = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

        // AH (payload_len=1 -> (1+2)*4 = 12B, Next=UDP 17) + UDP (8B)
        let body = [
            17, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, // AH (12B)
            0x13, 0x88, 0x00, 0x35, 0x00, 0x08, 0x00, 0x00, // UDP 5000 -> 53
        ];
        let raw = build_eth_ipv6(a, b, 51, &body);

        let pkt = Packet::from_bytes(&raw, LinkType::Ethernet, ParseMode::Innermost).unwrap();
        let mut vni = VniMapper::new();
        let tuple = TupleV6::new(&pkt, &mut vni).unwrap();
        assert_eq!(tuple.protocol, IpProto::UDP);
        assert_eq!(tuple.src_port, 5000);
        assert_eq!(tuple.dst_port, 53);
    }

    #[test]
    fn test_tuple_v6_truncated_extension_does_not_panic() {
        let a = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let b = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        // Truncated Hop-by-Hop claiming 24 bytes (hdr_ext_len = 2) with only 4 bytes present
        let raw = build_eth_ipv6(a, b, 0, &[58, 2, 0, 0]);
        let pkt = Packet::from_bytes(&raw, LinkType::Ethernet, ParseMode::Innermost).unwrap();
        let mut vni = VniMapper::new();
        let tuple = TupleV6::new(&pkt, &mut vni).unwrap();
        // Falls back safely without panicking
        assert_eq!(tuple.protocol, IpProto::IPV6_HOPOPT);
    }

    #[test]
    fn test_icmp_and_icmp6_error_fragment_offset_guard() {
        // 1. IPv4 ICMP Time Exceeded (type=11, code=1) quoting first fragment (off=0, MF=1)
        //    vs non-first fragment (off=1, MF=0)
        let build_icmp4_time_exceeded = |inner_flags_off: u16, inner_l4: &[u8; 8]| -> Vec<u8> {
            let mut inner_ip = Vec::with_capacity(28);
            inner_ip.extend_from_slice(&[0x45, 0x00, 0x00, 28]);
            inner_ip.extend_from_slice(&0x1234u16.to_be_bytes());
            inner_ip.extend_from_slice(&inner_flags_off.to_be_bytes());
            inner_ip.extend_from_slice(&[64, 6, 0, 0]); // TCP
            inner_ip.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
            inner_ip.extend_from_slice(inner_l4);

            let mut outer = Vec::with_capacity(14 + 20 + 8 + inner_ip.len());
            outer.extend_from_slice(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00]);
            let outer_tot = (20 + 8 + inner_ip.len()) as u16;
            outer.extend_from_slice(&[0x45, 0x00]);
            outer.extend_from_slice(&outer_tot.to_be_bytes());
            outer.extend_from_slice(&[0, 1, 0, 0, 64, 1, 0, 0]); // ICMP (1)
            outer.extend_from_slice(&[192, 0, 2, 1, 10, 0, 0, 1]);
            outer.extend_from_slice(&[11, 1, 0, 0, 0, 0, 0, 0]); // Time Exceeded, code 1
            outer.extend_from_slice(&inner_ip);
            outer
        };

        // First fragment (offset=0, MF=1): ports 50000 -> 443 are genuine L4 ports
        let icmp4_first = build_icmp4_time_exceeded(0x2000, &[0xc3, 0x50, 0x01, 0xbb, 0, 0, 0, 1]);
        let pkt4_first =
            Packet::from_bytes(&icmp4_first, LinkType::Ethernet, ParseMode::Innermost).unwrap();
        let (_, t4) = TupleV4::from_icmp_error(&pkt4_first, VniId::default())
            .expect("first fragment in ICMP error carries valid L4 ports");
        assert_eq!((t4.src_port, t4.dst_port), (50000, 443));

        // Non-first fragment (offset=1, MF=0): payload bytes MUST NOT be read as ports
        let icmp4_nonfirst = build_icmp4_time_exceeded(0x0001, b"GET /foo");
        let pkt4_nonfirst =
            Packet::from_bytes(&icmp4_nonfirst, LinkType::Ethernet, ParseMode::Innermost).unwrap();
        assert!(TupleV4::from_icmp_error(&pkt4_nonfirst, VniId::default()).is_none());

        // 2. IPv6 ICMPv6 Time Exceeded (type=3, code=1) quoting first fragment (off=0, M=1)
        //    vs non-first fragment (off=1, M=0)
        let a = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let b = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let rtr = [
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff,
        ];

        let build_icmp6_time_exceeded = |off_flags: u16, inner_l4: &[u8; 8]| -> Vec<u8> {
            let mut body = Vec::with_capacity(8 + 40 + 8 + 8);
            body.extend_from_slice(&[3, 1, 0, 0, 0, 0, 0, 0]); // ICMPv6 Time Exceeded, code 1
            body.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
            body.extend_from_slice(&16u16.to_be_bytes()); // 8B Frag + 8B payload
            body.extend_from_slice(&[44, 64]); // Next = Fragment (44)
            body.extend_from_slice(&a);
            body.extend_from_slice(&b);
            body.extend_from_slice(&[17, 0]); // Next = UDP (17)
            body.extend_from_slice(&off_flags.to_be_bytes());
            body.extend_from_slice(&0xdead_beefu32.to_be_bytes());
            body.extend_from_slice(inner_l4);
            build_eth_ipv6(rtr, a, 58, &body)
        };

        let icmp6_first = build_icmp6_time_exceeded(0x0001, &[0xc3, 0x50, 0x00, 0x35, 0, 16, 0, 0]);
        let pkt6_first =
            Packet::from_bytes(&icmp6_first, LinkType::Ethernet, ParseMode::Innermost).unwrap();
        let (_, t6) = TupleV6::from_icmp_error(&pkt6_first, VniId::default())
            .expect("first IPv6 fragment in ICMPv6 error carries valid L4 ports");
        assert_eq!((t6.src_port, t6.dst_port), (50000, 53));

        let icmp6_nonfirst = build_icmp6_time_exceeded(0x0008, b"DNS-DATA");
        let pkt6_nonfirst =
            Packet::from_bytes(&icmp6_nonfirst, LinkType::Ethernet, ParseMode::Innermost).unwrap();
        assert!(TupleV6::from_icmp_error(&pkt6_nonfirst, VniId::default()).is_none());
    }
}
