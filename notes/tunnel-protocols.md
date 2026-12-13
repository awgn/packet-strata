# Packet Strata v0.7.0 — Enterprise Tunnel & Mirroring Coverage

## Summary

`packet-strata` `v0.7.0` expands zero-copy detunneling, protocol iteration (`PacketIter`), innermost packet extraction (`Packet::from_bytes(..., ParseMode::Innermost)`), virtual network segmentation tracking (`VniLayer`), and `pcap-reader` statistics to cover ~97% of enterprise, campus, wireless, telco, and cloud/data-center tunnel and traffic-mirroring encapsulations.

## Supported Tunnel, Mirroring, Wireless & L2 Shim Matrix

| Category | Protocol | Wire Identifier | Header / Key Metadata Extracted | VNI Layer Variant | Integration Test Suite |
|---|---|---|---|---|---|
| **VLAN / QinQ** | 802.1Q, 802.1ad QinQ, Legacy QinQ | EtherType `0x8100`, `0x88A8`, `0x9100`..`0x9300` | Up to 3 inline VLAN tags in `EtherHeaderVlan` + arbitrary post-shim VLAN tags | `VniLayer::Vlan { vid }` | `tests/qinq.rs` |
| **MAC-in-MAC** | IEEE 802.1ah PBB | EtherType `0x88E7` / `0x88A8 -> 0x88E7` | Optional `B-VID` + 24-bit `I-SID` + inner Customer MACs | `VniLayer::Pbb { isid, bvid }` | `tests/mpls_pbb.rs`, `tests/qinq.rs` |
| **MPLS / EoMPLS** | L3 MPLS, Explicit-NULL (`0`/`2`), RFC 5586 ACH (`0x0021`/`0x0057`/OAM), EoMPLS (RFC 4385 CW & no-CW incl. IEC 61850 GOOSE), MPLS-in-IP (RFC 4023), MPLS-in-UDP (RFC 7510) | EtherType `0x8847`/`0x8848`, `IpProto 137`, `UDP 6635` | Full label stack (`label`, `tc`, `ttl`), `MplsPayloadKind`, 4B `MplsPwControlWord`, 4B `MplsAchHeader`, CW vs raw Ethernet scoring | `VniLayer::Mpls { label }` | `tests/mpls_pbb.rs` |
| **Data-Center Overlays** | VXLAN (RFC 7348), Legacy VXLAN, VXLAN-GBP | `UDP 4789`, `UDP 8472` | 24-bit `VNI`, GBP `G`/`D`/`A` flags, 16-bit `Group Policy ID` | `VniLayer::Vxlan { vni, group_id, endpoints }` | `tests/vxlan_geneve.rs` |
| **Multi-Protocol VXLAN** | VXLAN-GPE (`draft-ietf-nvo3-vxlan-gpe`) | `UDP 4790` | 24-bit `VNI`, `OAM`/`BUM` flags, `Next Protocol` (IPv4, IPv6, Ethernet, NSH, MPLS) | `VniLayer::VxlanGpe { vni, next_protocol, endpoints }` | `tests/vxlan_geneve.rs` |
| **Cloud Overlays** | Geneve (RFC 8926) | `UDP 6081` | 24-bit `VNI`, inner `EtherProto`, TLV options iterator (AWS GWLB / OVN / Cilium) | `VniLayer::Geneve { vni, protocol_type, endpoints }` | `tests/vxlan_geneve.rs` |
| **Cloud UDP Encap** | GUE (`draft-ietf-intarea-gue`) | `UDP 6080` | Variant 0 (`IpProto` + optional 32-bit `VNID`) & Variant 1 (0-byte direct IPv4/IPv6) | `VniLayer::Gue { vnid, endpoints }` | `tests/gue.rs` |
| **GRE Family** | GRE (RFC 2784/2890), GRE-in-UDP (RFC 8086), NVGRE (RFC 7637) | `IpProto 47`, `UDP 4754` | Checksum, Key, Sequence, 24-bit `VSID` + 8-bit `FlowID` | `VniLayer::Gre`, `VniLayer::NvGre` | `tests/gre_nvgre.rs`, `tests/gre_in_udp.rs` |
| **Cisco Mirroring** | ERSPAN Type I, Type II, Type III | `GRE 0x88BE` (`S=0`/`S=1`), `GRE 0x22EB` | 10-bit `Session ID`, `VLAN`, `COS`, `Index`, Type III `Timestamp`, `SGT`, `HwID`, `Dir`, optional 8B platform subheader (`O=1`) | `VniLayer::Erspan { version, session_id }` | `tests/erspan.rs` |
| **Probe / Switch Mirroring** | TZSP & HP ProCurve / ArubaOS-Switch ERM | `UDP 37008`, `UDP 7932` | TZSP TLV tag iterator (RSSI, Channel, etc., Ethernet/PPP/RawIP/802.11); HP ERM 12B shim (`VLAN`, `PCP`, `Is_Tagged`) | `VniLayer::Tzsp`, `VniLayer::HpErm` | `tests/tzsp.rs`, `tests/hp_erm.rs` |
| **Cisco L2 Shims** | Cisco TrustSec CMD (SGT) & Cisco VN-Tag (IEEE 802.1BR) | EtherType `0x8909`, `0x8926` | 16-bit Security Group Tag (`SGT`); 14-bit `dvif` & 12-bit `svif` + post-shim `802.1Q` | `VniLayer::CiscoCmd { sgt }`, `VniLayer::VnTag { dvif, svif }` | `tests/cisco_cmd.rs`, `tests/vntag.rs` |
| **Campus Wi-Fi Tunnels** | CAPWAP Data (RFC 5415/5416) & Aruba WLAN GRE | `UDP 5247`, `GRE 0x8200..0x8370` & `0x9000` | Radio MAC, `RID`, `WBID`, 802.3 Ethernet & unencrypted 802.11 Data/QoS Data (incl. A-MSDU & Cisco swapped FC) + LLC/SNAP | `VniLayer::Capwap`, `VniLayer::ArubaWlan` | `tests/capwap.rs`, `tests/aruba_gre.rs` |
| **Mobile / 5G Core** | GTPv1-U / GTPv1-C / GTP' & GTPv2-C | `UDP 2152`, `UDP 2123`, `UDP 3386` | 32-bit `TEID`, 3GPP TS 29.281 Extension Header chain (`E=1`), TS 38.415 `0x85` PDU Session Container `QFI` | `VniLayer::GtpU { teid, endpoints }` | `tests/gtp.rs` |
| **Service Chaining** | NSH (RFC 8300) | EtherType `0x894F`, VXLAN-GPE `0x04`, Geneve `0x894F` | 24-bit `SPI`, 8-bit `SI`, `TTL`, MD Type 1 (16B context) & MD Type 2 TLVs | `VniLayer::Nsh { spi, si }` | `tests/nsh.rs` |
| **Segment Routing** | SRv6 (RFC 8754 SRH & RFC 8986 L2/L3VPN) | IPv6 Routing Type `4`, `IpProto 143` | Segment List iterator, `final_segment()`, `active_segment()`, `Segments Left`, `Tag`, plus Reduced SRH (`H.Encaps.Red`) | `VniLayer::Srv6 { sid, endpoints }` | `tests/srv6.rs` |
| **Campus SD-Access** | LISP Data Plane (RFC 6830) | `UDP 4341` | 24-bit `Instance ID` (`I=1`), 24-bit `Nonce`, Map-Version, Locator-Status-Bits | `VniLayer::Lisp { instance_id, endpoints }` | `tests/lisp.rs` |
| **Access / VPN / Legacy** | L2TPv2, L2TPv3, PPPoE, PPP, PPTP, Teredo, STT, EtherIP, IPIP/SIT/IP4in6/IP6Tnl | `UDP 1701`, `IpProto 115`, `0x8863/64`, `UDP 3544`, `TCP 7471`, `IpProto 97/4/41` | Session/Tunnel/Call/Context IDs, Teredo Auth & Origin indicators | `L2tpV2`, `L2tpV3`, `Pppoe`, `Pptp`, `Teredo`, `Stt`, `EtherIp`, `Ipip`, `Sit`, `Ip4in6`, `Ip6Tnl` | `tests/l2tp_pppoe_teredo_stt.rs`, `tests/etherip.rs`, `tests/ipip.rs` |

## Local PCAP Corpus (`pcaps/`)

All 69 real-world and `tshark`-validated PCAP fixtures (including the `idaholab/icsnpp-mpls` trace suite) are stored locally in `pcaps/` (excluded from Git/crates.io via `.gitignore`). Every integration test embeds canonical wire frames as `const` byte arrays for deterministic standalone `cargo test` execution while automatically validating against 100% of the `pcaps/*.pcap` corpus (including mixed normal + tunneled captures) whenever present.
