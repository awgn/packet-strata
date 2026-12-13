use std::fs::File;
use std::path::PathBuf;

use pcap_parser::{create_reader, PcapBlockOwned, PcapError};

/// Reads all packets and link-layer DLT from `../pcaps/<filename>` when available locally.
#[allow(dead_code)]
pub fn read_pcap_packets(filename: &str) -> Option<(u32, Vec<Vec<u8>>)> {
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.pop();
    path.push("pcaps");
    path.push(filename);

    let file = File::open(&path).ok()?;
    let mut reader = create_reader(65536, file).ok()?;
    let mut dlt: u32 = 1;
    let mut packets = Vec::new();

    loop {
        match reader.next() {
            Ok((offset, block)) => {
                match block {
                    PcapBlockOwned::LegacyHeader(hdr) => {
                        dlt = hdr.network.0 as u32;
                    }
                    PcapBlockOwned::Legacy(pkt) => {
                        packets.push(pkt.data.to_vec());
                    }
                    PcapBlockOwned::NG(pcap_parser::Block::InterfaceDescription(idb)) => {
                        dlt = idb.linktype.0 as u32;
                    }
                    PcapBlockOwned::NG(pcap_parser::Block::EnhancedPacket(epb)) => {
                        packets.push(epb.data.to_vec());
                    }
                    PcapBlockOwned::NG(pcap_parser::Block::SimplePacket(spb)) => {
                        packets.push(spb.data.to_vec());
                    }
                    PcapBlockOwned::NG(_) => {}
                }
                reader.consume(offset);
            }
            Err(PcapError::Eof) => break,
            Err(PcapError::Incomplete(_)) => {
                if reader.refill().is_err() {
                    break;
                }
            }
            Err(e) => panic!("Error reading PCAP {}: {:?}", path.display(), e),
        }
    }

    Some((dlt, packets))
}

/// Verifies that `PacketIter` streams all headers of `raw` without returning any parse error.
#[allow(dead_code)]
pub fn assert_iter_ok(raw: &[u8], lt: packet_strata::packet::iter::LinkType) {
    for res in packet_strata::packet::iter::PacketIter::new(raw, lt) {
        assert!(res.is_ok(), "PacketIter failed on packet: {:?}", res.err());
    }
}
