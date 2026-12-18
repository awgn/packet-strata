# Packet Strata

A high-performance packet parsing library and PCAP reader for Rust.

## ⚠️ Disclaimer

**This library is under active development.** Breaking changes may occur between versions as the API evolves and stabilizes. 

If you're using or experimenting with this library and encounter bugs or develop interesting features, please consider opening a pull request at https://github.com/awgn/packet-strata

## Workspace Structure

This repository is organized as a Cargo workspace containing:

- **`packet-strata-lib/`** - Core packet parsing library
  - Zero-copy packet parsing
  - Support for multiple protocols (Ethernet, IPv4/IPv6, TCP, UDP, tunnels, etc.)
  - Iterator-based and full-packet parsing modes

- **`pcap-reader/`** - Command-line PCAP file analyzer
  - Reads PCAP and PCAPNG files
  - Provides detailed packet statistics
  - High-performance packet processing

## Building

Build the library (default):

```bash
cargo build --release
```

Build the entire workspace (library + pcap-reader):

```bash
cargo build --release --workspace
```

Build only the library:

```bash
cargo build --release -p packet-strata
```

Build only the pcap-reader:

```bash
cargo build --release -p pcap-reader
```

## Usage

### Using the Library

Add to your `Cargo.toml`:

```toml
[dependencies]
packet-strata = "0.8.1"
```

Zero-copy innermost packet parsing (with automatic detunneling) and layer-by-layer header iteration:

```rust
use packet_strata::packet::iter::{LinkType, PacketIter};
use packet_strata::packet::{Packet, ParseMode};
use packet_strata::tracker::vni::VniLayer;
use smallvec::SmallVec;

// Parse outer + tunnel + inner headers in one pass (zero-copy)
let pkt = Packet::from_bytes(raw_bytes, LinkType::Ethernet, ParseMode::Innermost)?;
println!("Tunnel layers: {}", pkt.tunnels().len());
println!("Inner L3: {:?}, Inner L4: {:?}", pkt.network(), pkt.transport());

// Extract virtual network segmentation stack (VLAN, VXLAN, Geneve, MPLS, ERSPAN, GTP-U, SRv6, ...)
let vni_stack = SmallVec::<[VniLayer; 4]>::try_from(&pkt)?;

// Or stream every header from outermost to innermost
for hdr in PacketIter::new(raw_bytes, LinkType::Ethernet) {
    println!("{}", hdr?);
}
```

**Note**: When adding `packet-strata` as a dependency, only the library will be built. The `pcap-reader` binary is excluded from default builds and won't be compiled unless explicitly requested with `cargo build --workspace` or `cargo build -p pcap-reader`.

### Using the PCAP Reader

```bash
# Basic usage
cargo run -p pcap-reader -- -p path/to/file.pcap

# With statistics
cargo run -p pcap-reader -- -p path/to/file.pcap --stats

# Dump packet contents
cargo run -p pcap-reader -- -p path/to/file.pcap --dump-packet

# Use full packet parsing (instead of iterator mode) with flow & VNI/tunnel tracking
cargo run -p pcap-reader -- -p path/to/file.pcap --full-parse --flow-tracker --stats
```

Or after building:

```bash
./target/release/pcap-reader --help
```

## Features

### Supported Protocols

**Link Layer:**
- Ethernet II & IEEE 802.3 (802.1Q, 802.1ad QinQ, Legacy QinQ `0x9100`/`0x9200`/`0x9300`, up to 3+ stacked VLAN tags)
- Linux Cooked Capture (SLL/SLLv2)
- BSD Null/Loopback & Raw IP (`DLT_RAW`)

**Network Layer:**
- IPv4 (with options)
- IPv6 (with extension headers & Segment Routing Header)
- ARP / RARP
- MPLS (L3 MPLS, Explicit-NULL `0`/`2`, RFC 5586 ACH `ach-ipv4`/`ach-ipv6`/OAM, & EoMPLS with/without RFC 4385 Pseudowire Control Word)

**Transport Layer:**
- TCP (with options)
- UDP
- SCTP
- ICMP / ICMPv6

**Tunnel, Overlay, Mirroring & L2 Shim Protocols:**
- VXLAN (RFC 7348 `UDP 4789`, legacy Linux/Flannel `UDP 8472`, VXLAN-GBP Group Policy ID)
- VXLAN-GPE (`UDP 4790`, `draft-ietf-nvo3-vxlan-gpe` — IPv4, IPv6, Ethernet, NSH, MPLS)
- Geneve (RFC 8926 `UDP 6081`, with TLV options)
- GRE (RFC 2784 / RFC 2890 `IP proto 47`), GRE-in-UDP (RFC 8086 `UDP 4754`), and NVGRE (RFC 7637)
- GUE (Generic UDP Encapsulation `UDP 6080`, Variant 0 with options/VNID & Variant 1 direct IP)
- Cisco ERSPAN Type I (`GRE 0x88BE, S=0`), Type II (`GRE 0x88BE, S=1`), and Type III (`GRE 0x22EB`, incl. optional platform subheader)
- TZSP (TaZmen Sniffer Protocol `UDP 37008`) & HP ERM (ProCurve/ArubaOS-Switch Remote Mirroring `UDP 7932`)
- Cisco TrustSec CMD / SGT (`EtherType 0x8909`) & Cisco VN-Tag / IEEE 802.1BR (`EtherType 0x8926`)
- CAPWAP Data (RFC 5415/5416 `UDP 5247` — IEEE 802.3 Ethernet & IEEE 802.11 Data + LLC/SNAP)
- Aruba WLAN GRE (`GRE 0x8200..0x8370` IEEE 802.11 + LLC/SNAP & `GRE 0x9000` bridged Ethernet)
- GTPv1-U / GTPv1-C (`UDP 2152`/`2123`, incl. 5G NR Extension Headers & `0x85` PDU Session Container QFI) and GTPv2-C (`UDP 2123`)
- MPLS, MPLS-in-IP (RFC 4023 `IP proto 137`), & MPLS-in-UDP (RFC 7510 `UDP 6635`)
- SRv6 (RFC 8754 Segment Routing Header Type 4 & RFC 8986 `IpProto 143` L2/L3VPN, incl. Reduced SRH)
- NSH (Network Service Header RFC 8300 `EtherType 0x894F` / VXLAN-GPE / Geneve, MD Type 1 & 2)
- LISP Data Plane (RFC 6830 `UDP 4341`, with 24-bit Instance ID)
- L2TPv2 (`UDP 1701`), L2TPv3 (`IP proto 115`), PPPoE (`0x8863`/`0x8864`), PPP (`0x880B`), and PPTP (Enhanced GRE v1)
- PBB / MAC-in-MAC (IEEE 802.1ah `0x88E7` / `0x88A8`)
- STT (Stateless Transport Tunneling `TCP 7471`)
- Teredo (RFC 4380 `UDP 3544`)
- IP-in-IP (IPIP, SIT/6in4, IP4in6, IP6Tnl) & EtherIP (RFC 3378 `IP proto 97`)

### Flow Orientation (`OrientationConfidence`)

`FlowTrackerV4` / `FlowTrackerV6` orient every flow client → server and record a 4-level ordered [`OrientationConfidence`](packet-strata-lib/src/tracker/direction.rs) (`Low < Medium < High < Confirmed`):

- `low`: provisional first-packet fallback (same port tier, equal ports, or L3 without ports).
- `medium`: 5-tier OS-aware port-rank heuristic (distinct port tiers, incl. IT, Telco, gRPC, and ICS/OT ports, when no L4 handshake was observed).
- `high`: authoritative L4 signal observed on the wire (TCP `SYN`/`SYN-ACK`, SCTP control chunks, ICMP/ICMPv6 request/reply, or DHCP/DHCPv6).
- `confirmed`: explicitly flipped (`flip_direction()`) or locked (`confirm_direction()`) by an external Phase 2 DPI engine.

A Phase 2 DPI engine reading L7 request/response markers can safely override or confirm heuristic orientations (`flow.base.confidence.is_heuristic()`, i.e. `< OrientationConfidence::High`) without ever overturning an observed L4 handshake (`High`) or a prior DPI decision (`Confirmed`).

## License

MIT

## Author

Nicola Bonelli <nicola.bonelli@larthia.com>
