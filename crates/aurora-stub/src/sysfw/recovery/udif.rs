// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! The uncompressed, single-data-fork UDIF layout observed on J313.
//! Translate the two extent types in memory. No kernel mounts, temporary
//! disk images or write-through API. Reject any other encoding.
use crate::error::{Error, Result, refuse};
use crate::{plist, stub, sysfw_stage};
use apfuse_fs::{Container, Device, Volume};
use std::io;
use std::sync::Arc;

const SECTOR: u64 = 512;
const APFS: [u8; 16] = [
    0xef, 0x57, 0x34, 0x7c, 0, 0, 0xaa, 0x11, 0xaa, 0x11, 0, 0x30, 0x65, 0x43, 0xec, 0xac,
];

pub(super) fn volume_root(data: &[u8]) -> Result<[u8; 32]> {
    // Limit this comparison to the observed v2 SHA-256 csys payload.
    if data.len() != 208
        || data[..16] != [2, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 32, 0, 0, 0]
        || data[48..].iter().any(|b| *b != 0)
        || data[16..48] == [0u8; 32]
    {
        refuse!("unsupported BaseSystem volume root");
    }
    Ok(data[16..48].try_into().unwrap())
}

// Call only on checked fixed-size records.
fn u32be(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes(b[i..i + 4].try_into().unwrap())
}
fn u64be(b: &[u8], i: usize) -> u64 {
    u64::from_be_bytes(b[i..i + 8].try_into().unwrap())
}

struct Trailer {
    xml: u64,
    length: usize,
    sectors: u64,
}

fn trailer(b: &[u8; 512], size: u64) -> Result<Trailer> {
    let xml = u64be(b, 216);
    let length = u64be(b, 224);
    let sectors = u64be(b, 492);
    // 26C91 puts the trailer on the next 512-byte boundary. The installed
    // recovery releases put it immediately after the XML. Check any gap below.
    let contiguous = xml.checked_add(length).and_then(|v| v.checked_add(SECTOR));
    let aligned = contiguous.and_then(|v| v.checked_next_multiple_of(SECTOR));
    if &b[..4] != b"koly"
        || u32be(b, 4) != 4
        || u32be(b, 8) != 512
        || u32be(b, 12) != 1
        || u64be(b, 16) != 0
        || u64be(b, 24) != 0
        || u64be(b, 32) != xml
        || !(1..=1 << 20).contains(&length)
        || !(4..=(8 << 30) / SECTOR).contains(&sectors)
        || u64be(b, 40) != 0
        || u64be(b, 48) != 0
        || u32be(b, 56) != 1
        || u32be(b, 60) != 1
        || (contiguous != Some(size) && aligned != Some(size))
    {
        refuse!("invalid or unsupported BaseSystem UDIF trailer");
    }
    Ok(Trailer {
        xml,
        length: length as usize,
        sectors,
    })
}

#[derive(Debug)]
struct Span {
    start: u64,
    end: u64,
    source: Option<u64>,
}

fn extents(t: &Trailer, xml: &[u8]) -> Result<Vec<Span>> {
    let doc = plist::parse_any(xml)?;
    sysfw_stage::unique_dict(&doc, "UDIF")?;
    let Some(fork) = doc.get("resource-fork") else {
        refuse!("missing UDIF resources")
    };
    sysfw_stage::unique_dict(fork, "UDIF resources")?;
    let Some(blocks) = fork.get("blkx").and_then(plist::Value::as_array) else {
        refuse!("missing UDIF block tables")
    };
    if blocks.is_empty() || blocks.len() > 64 {
        refuse!("invalid UDIF block table count")
    }
    let mut spans = Vec::new();
    let mut file_offset = 0u64;
    let mut sector = 0u64;
    for entry in blocks {
        sysfw_stage::unique_dict(entry, "UDIF block table")?;
        let Some(b) = entry.get("Data").and_then(plist::Value::as_data) else {
            refuse!("missing UDIF block data")
        };
        if b.len() < 204
            || &b[..4] != b"mish"
            || u32be(b, 4) != 1
            || u64be(b, 8) != sector
            || u64be(b, 24) != 0
        {
            refuse!("invalid or discontiguous UDIF block table");
        }
        let count = u32be(b, 200) as usize;
        let first = sector;
        let length = u64be(b, 16);
        if !(2..=4096).contains(&count)
            || b.len() != 204 + count * 40
            || length == 0
            || length > t.sectors - first
        {
            refuse!("invalid UDIF block range");
        }
        for (i, run) in b[204..].as_chunks::<40>().0.iter().enumerate() {
            let kind = u32be(run, 0);
            let n = u64be(run, 16);
            let offset = u64be(run, 24);
            let bytes = u64be(run, 32);
            if u64be(run, 8) != sector - first {
                refuse!("overlapping or missing UDIF sectors")
            }
            if i + 1 == count {
                if kind != u32::MAX
                    || sector != first + length
                    || n != 0
                    || offset != 0
                    || bytes != 0
                {
                    refuse!("invalid UDIF terminator");
                }
                continue;
            }
            if n == 0 || n > first + length - sector || spans.len() >= 4096 {
                refuse!("invalid UDIF run length")
            }
            let source = match kind {
                1 if offset == file_offset
                    && bytes == n * SECTOR
                    && bytes <= t.xml - file_offset =>
                {
                    file_offset += bytes;
                    Some(offset)
                }
                2 if offset == 0 && bytes == 0 => None,
                _ => refuse!("unsupported UDIF extent or out-of-bounds data"),
            };
            spans.push(Span {
                start: sector * SECTOR,
                end: (sector + n) * SECTOR,
                source,
            });
            sector += n;
        }
    }
    if file_offset != t.xml || sector != t.sectors {
        refuse!("incomplete UDIF data fork")
    }
    Ok(spans)
}

fn read(vol: &Volume<'_>, id: u64, mut pos: u64, mut buf: &mut [u8]) -> io::Result<()> {
    let inode = vol.inode_required(id).map_err(io::Error::other)?;
    while !buf.is_empty() {
        let n = vol.read(&inode, pos, buf).map_err(io::Error::other)?;
        if n == 0 || n > buf.len() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        buf = &mut buf[n..];
        pos += n as u64;
    }
    Ok(())
}

type ReadAt = dyn Fn(u64, &mut [u8]) -> io::Result<()> + Send + Sync;

struct Image {
    read: Box<ReadAt>,
    spans: Vec<Span>,
    offset: u64,
    len: u64,
}

impl Device for Image {
    fn is_read_only(&self) -> bool {
        true
    }
    fn write_at(&self, _: u64, _: &[u8]) -> io::Result<()> {
        Err(io::ErrorKind::PermissionDenied.into())
    }
    fn flush(&self) -> io::Result<()> {
        Ok(())
    }
    fn size(&self) -> Option<u64> {
        Some(self.len)
    }
    fn read_at(&self, offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
        if offset > self.len || (buf.len() as u64) > self.len - offset {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let mut pos = self.offset + offset;
        while !buf.is_empty() {
            let idx = self.spans.partition_point(|s| s.end <= pos);
            let s = self
                .spans
                .get(idx)
                .filter(|s| s.start <= pos)
                .ok_or(io::ErrorKind::InvalidData)?;
            let n = (s.end - pos).min(buf.len() as u64) as usize;
            match s.source {
                Some(start) => (self.read)(start + pos - s.start, &mut buf[..n])?,
                None => buf[..n].fill(0),
            }
            buf = &mut buf[n..];
            pos += n as u64;
        }
        Ok(())
    }
}

pub(super) fn verify(
    volume: Arc<Volume<'static>>,
    node: &stub::Node,
    expected: &[u8; 32],
) -> Result<super::Release> {
    let id = node.id;
    verify_image(
        node.size,
        expected,
        Box::new(move |offset, buf| read(&volume, id, offset, buf)),
    )
}

// The same bounded decoder handles a file from the installed Recovery volume
// and an anonymous temporary file filled from a checked local archive.
pub(super) fn verify_archive(file: std::fs::File, root: &[u8; 32]) -> Result<super::Release> {
    use std::os::unix::fs::FileExt;
    verify_image(
        file.metadata()?.len(),
        root,
        Box::new(move |offset, buf| file.read_exact_at(buf, offset)),
    )
}

fn verify_image(size: u64, expected: &[u8; 32], read: Box<ReadAt>) -> Result<super::Release> {
    let mut footer = [0; 512];
    let offset = size
        .checked_sub(512)
        .ok_or_else(|| Error::Refused("short BaseSystem".into()))?;
    read(offset, &mut footer)?;
    let t = trailer(&footer, size)?;
    let mut xml = vec![0u8; (offset - t.xml) as usize];
    read(t.xml, &mut xml)?;
    if xml[t.length..].iter().any(|b| *b != 0) {
        refuse!("nonzero BaseSystem UDIF trailer padding");
    }
    xml.truncate(t.length);
    let mut image = Image {
        read,
        spans: extents(&t, &xml)?,
        offset: 0,
        len: t.sectors * SECTOR,
    };
    let parts = apfuse_fs::partition::read_only_partitions(&image, 512)?;
    let [part] = parts.as_slice() else {
        refuse!("expected one BaseSystem partition")
    };
    if part.type_guid != APFS || part.offset > image.len || part.length > image.len - part.offset {
        refuse!("unexpected BaseSystem APFS extent");
    }
    image.offset = part.offset;
    image.len = part.length;
    let cx = Arc::new(Container::open(Arc::new(image))?);
    let slots = cx.volume_slots();
    let [(_, oid)] = slots.as_slice() else {
        refuse!("expected a single BaseSystem volume")
    };
    let vol = Volume::open(&cx, *oid)?;
    if !vol.superblock().is_sealed() || vol.seal_sha256() != Some(expected) {
        refuse!("BaseSystem APFS seal disagrees with csys root")
    }
    // The sealed volume reader checks the tree path and file hash records.
    let version = super::read(
        &vol,
        "System/Library/CoreServices/SystemVersion.plist",
        1 << 20,
    )?;
    super::release_of(&version)
}

#[cfg(test)]
mod tests {
    use super::*;
    use plist::Value as P;

    #[test]
    fn csys_rejects_unknown_format_missing_hash_and_reserved_bytes() {
        let mut data = [0u8; 208];
        data[..16].copy_from_slice(&[2, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 32, 0, 0, 0]);
        assert!(volume_root(&data).is_err());
        data[16..48].fill(0x44);
        assert_eq!(volume_root(&data).unwrap(), [0x44; 32]);
        assert!(volume_root(&data[..207]).is_err());
        for off in [0, 4, 8, 12, 48, 207] {
            let mut changed = data;
            changed[off] ^= 1;
            assert!(volume_root(&changed).is_err());
        }
    }

    fn set64(b: &mut [u8], at: usize, value: u64) {
        b[at..at + 8].copy_from_slice(&value.to_be_bytes());
    }

    #[test]
    fn bounded_single_fork_ends_just_before_trailer() {
        let mut footer = [0u8; 512];
        footer[..4].copy_from_slice(b"koly");
        for (at, value) in [(4, 4u32), (8, 512), (12, 1), (56, 1), (60, 1)] {
            footer[at..at + 4].copy_from_slice(&value.to_be_bytes());
        }
        for (at, n) in [(32, 1024), (216, 1024), (224, 30), (492, 4)] {
            set64(&mut footer, at, n);
        }
        let size = 1024 + 30 + 512;
        let t = trailer(&footer, size).unwrap();
        assert_eq!((t.xml, t.length, t.sectors), (1024, 30, 4));
        assert!(trailer(&footer, size - 1).is_err());
        assert!(trailer(&footer, size + 1).is_err());
        let aligned = size.next_multiple_of(512);
        assert!(trailer(&footer, aligned).is_ok());
        assert!(trailer(&footer, aligned + 512).is_err());
        let source = move |offset: u64, buf: &mut [u8]| {
            if offset == aligned - 512 {
                buf.copy_from_slice(&footer)
            } else {
                buf.fill(0);
                buf[30] = 1;
            }
            Ok(())
        };
        let err = verify_image(aligned, &[0; 32], Box::new(source)).unwrap_err();
        assert!(err.to_string().contains("padding"));
        for at in [0, 4, 8, 12, 16, 24, 32, 40, 48, 56, 60, 216, 224, 492] {
            let mut data = footer;
            data[at] ^= 1;
            assert!(trailer(&data, size).is_err());
        }
        set64(&mut footer, 32, u64::MAX);
        set64(&mut footer, 216, u64::MAX);
        assert!(trailer(&footer, size).is_err());
    }

    fn table(b: &[u8]) -> Vec<u8> {
        let record = P::Dict(vec![("Data".into(), P::Data(b.to_vec()))]);
        let blocks = P::Dict(vec![("blkx".into(), P::Array(vec![record]))]);
        plist::to_xml(&P::Dict(vec![("resource-fork".into(), blocks)]))
    }

    #[test]
    fn runs_must_cover_sector_space_and_backing_bytes_exactly_once() {
        let mut b = vec![0u8; 204 + 40 * 3];
        b[..4].copy_from_slice(b"mish");
        b[7] = 1;
        set64(&mut b, 16, 4);
        b[203] = 3;
        let runs = &mut b[204..];
        runs[3] = 1;
        set64(runs, 16, 2);
        set64(runs, 32, 1024);
        runs[43] = 2;
        set64(runs, 48, 2);
        set64(runs, 56, 2);
        runs[80..84].fill(255);
        set64(runs, 88, 4);
        let t = Trailer {
            xml: 1024,
            length: table(&b).len(),
            sectors: 4,
        };
        let spans = extents(&t, &table(&b)).unwrap();
        assert_eq!(spans.len(), 2);
        assert_eq!(
            (spans[0].start, spans[0].end, spans[0].source),
            (0, 1024, Some(0))
        );
        assert_eq!(
            (spans[1].start, spans[1].end, spans[1].source),
            (1024, 2048, None)
        );
        for len in [0, 203, 204, 244, b.len() - 1] {
            assert!(extents(&t, &table(&b[..len])).is_err());
        }
        for off in [
            0, 4, 8, 16, 24, 200, 204, 212, 220, 228, 236, 244, 252, 260, 268, 276, 284, 292, 300,
            308, 316,
        ] {
            let mut bad = b.clone();
            bad[off] ^= 0x80;
            assert!(extents(&t, &table(&bad)).is_err(), "changed offset {off}");
        }
        for bytes in [1023, 1025] {
            assert!(extents(&Trailer { xml: bytes, ..t }, &table(&b)).is_err());
        }
    }
}
