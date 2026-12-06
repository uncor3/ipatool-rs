//! Export the pinned FairPlayIOKit member using the shared Mach-O serializer.
use super::*;
use std::{collections::HashMap, io::Write, rc::Rc};
fn range(data: &[u8], offset: u64, size: usize) -> io::Result<&[u8]> {
    let start = usize::try_from(offset).map_err(|_| bad("kernel offset overflow"))?;
    data.get(
        start
            ..start
                .checked_add(size)
                .ok_or_else(|| bad("kernel size overflow"))?,
    )
    .ok_or_else(|| bad("truncated kernel data"))
}
fn der<'a>(data: &mut &'a [u8]) -> io::Result<(u8, &'a [u8])> {
    let tag = *data.first().ok_or_else(|| bad("truncated IM4P"))?;
    let mut cursor = 2;
    let first = *data.get(1).ok_or_else(|| bad("truncated IM4P length"))?;
    let size = if first & 128 == 0 {
        first as usize
    } else {
        let n = (first & 127) as usize;
        if n == 0 || n > 4 {
            return Err(bad("invalid IM4P length"));
        }
        let mut size = 0usize;
        for byte in range(data, 2, n)? {
            size = (size << 8) | *byte as usize;
        }
        cursor += n;
        size
    };
    let bytes = range(data, cursor as u64, size)?;
    *data = &data[cursor + size..];
    Ok((tag, bytes))
}
fn commands(data: &[u8], offset: u64) -> io::Result<Vec<&[u8]>> {
    let header = range(data, offset, 32)?;
    if u32le(header) != 0xfeedfacf {
        return Err(bad("invalid kernel Mach-O"));
    }
    let count = u32le(&header[16..]) as usize;
    let size = u32le(&header[20..]) as usize;
    if count > 16384 || size > 16 << 20 {
        return Err(bad("excessive kernel commands"));
    }
    let mut raw = range(data, offset + 32, size)?;
    let mut result = Vec::new();
    for _ in 0..count {
        if raw.len() < 8 {
            return Err(bad("truncated kernel command"));
        }
        let size = u32le(&raw[4..]) as usize;
        if size < 8 || size > raw.len() {
            return Err(bad("invalid kernel command size"));
        }
        result.push(&raw[..size]);
        raw = &raw[size..];
    }
    if !raw.is_empty() {
        return Err(bad("kernel command count mismatch"));
    }
    Ok(result)
}
fn symbols(data: &[u8], commands: &[&[u8]]) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let Some(sym) = commands.iter().find(|c| u32le(c) == 2) else {
        return Ok(Vec::new());
    };
    if sym.len() != 24 {
        return Err(bad("invalid kernel symbols"));
    }
    let count = u32le(&sym[12..]) as usize;
    if count > 1 << 20 {
        return Err(bad("excessive kernel symbols"));
    }
    let entries = range(data, u32le(&sym[8..]) as u64, count * 16)?;
    let strings = range(data, u32le(&sym[16..]) as u64, u32le(&sym[20..]) as usize)?;
    entries
        .chunks_exact(16)
        .map(|entry| {
            let suffix = strings
                .get(u32le(entry) as usize..)
                .ok_or_else(|| bad("invalid kernel string index"))?;
            let end = suffix
                .iter()
                .position(|b| *b == 0)
                .ok_or_else(|| bad("unterminated kernel symbol"))?;
            let mut name = suffix[..end].to_vec();
            if name.starts_with(b"_") && name.contains(&b'.') {
                name.remove(0);
            }
            Ok((entry.to_vec(), name))
        })
        .collect()
}
struct Bytes(Vec<u8>);
impl super::super::apfs::ReadAt for Bytes {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
    fn read_exact_at(&self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        out.copy_from_slice(range(&self.0, offset, out.len())?);
        Ok(())
    }
}
struct Limited(Vec<u8>);
impl Write for Limited {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > 124_354_560 - self.0.len() {
            return Err(bad("kernel decompression exceeds pinned size"));
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
pub fn export_kernel(archive: &[u8]) -> io::Result<Vec<u8>> {
    let mut input = archive;
    let (tag, mut fields) = der(&mut input)?;
    if tag != 0x30 || !input.is_empty() {
        return Err(bad("invalid IM4P container"));
    }
    if der(&mut fields)? != (0x16, b"IM4P".as_slice())
        || der(&mut fields)? != (0x16, b"krnl".as_slice())
    {
        return Err(bad("invalid IM4P kernel type"));
    }
    let _ = der(&mut fields)?;
    let (tag, payload) = der(&mut fields)?;
    if tag != 4 || payload.len() != 33_096_384 {
        return Err(bad("incorrect kernel payload size"));
    }
    let mut image = Limited(Vec::with_capacity(124_354_560));
    lzfse_rust::LzfseRingDecoder::default()
        .decode(&mut &payload[..], &mut image)
        .map_err(|_| bad("kernel LZFSE decode failed"))?;
    if image.0.len() != 124_354_560 {
        return Err(bad("incorrect kernel image size"));
    }
    let output = export_collection(image.0)?;
    Ok(output)
}
fn export_collection(image: Vec<u8>) -> io::Result<Vec<u8>> {
    if u32le(range(&image, 12, 4)?) != 0xc {
        return Err(bad("kernel is not a fileset"));
    }
    let root = commands(&image, 0)?;
    let mut defined = HashMap::new();
    let mut target = None;
    for command in &root {
        if u32le(command) != 0x80000035 {
            continue;
        }
        if command.len() < 32 {
            return Err(bad("invalid kernel fileset entry"));
        }
        let offset = u64le(&command[16..]);
        let member = commands(&image, offset)?;
        let name = command
            .get(u32le(&command[24..]) as usize..)
            .ok_or_else(|| bad("invalid kernel fileset name"))?;
        let end = name
            .iter()
            .position(|b| *b == 0)
            .ok_or_else(|| bad("unterminated fileset name"))?;
        if &name[..end] == b"com.apple.driver.FairPlayIOKit" {
            target = Some((u64le(&command[8..]), offset));
        }
        for (entry, name) in symbols(&image, &member)? {
            if entry[4] & 1 != 0 && entry[4] & 0xe != 0 && u64le(&entry[8..]) != 0 {
                defined.insert(name, u64le(&entry[8..]));
                if defined.len() > 1 << 20 {
                    return Err(bad("excessive kernel defined symbols"));
                }
            }
        }
    }
    let (address, offset) = target.ok_or_else(|| bad("FairPlayIOKit fileset member absent"))?;
    let mut extra = Vec::new();
    for (mut entry, name) in symbols(&image, &commands(&image, offset)?)? {
        if entry[4] & 0xe == 0
            && !name.is_empty()
            && let Some(value) = defined.get(&name)
        {
            entry[4] = 3;
            entry[5] = 0;
            entry[8..16].copy_from_slice(&value.to_le_bytes());
            extra.push((entry, name));
        }
    }
    let mut mappings = Vec::new();
    for command in &root {
        if u32le(command) == 0x19 {
            if command.len() < 72 {
                return Err(bad("invalid collection segment"));
            }
            let address = u64le(&command[24..]);
            let size = u64le(&command[48..]);
            let offset = u64le(&command[40..]);
            range(
                &image,
                offset,
                usize::try_from(size).map_err(|_| bad("kernel segment too large"))?,
            )?;
            if size > 0 {
                mappings.push(Mapping {
                    address,
                    size,
                    offset,
                    slide_offset: 0,
                    slide_size: 0,
                });
            }
        }
    }
    let cache = Cache {
        members: vec![Member {
            file: Rc::new(Bytes(image)),
            uuid: [0; 16],
            mappings,
            header: vec![],
        }],
    };
    cache.export_image_at(address, &extra)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "requires the previously fetched public kernel fixture in /tmp"]
    fn cached_kernel_matches_upstream() {
        let bytes = std::fs::read("/tmp/ipatool-kernel-archive").unwrap();
        let output = export_kernel(&bytes).unwrap();
        assert_eq!(
            crate::sap::hex_digest(&output),
            "47452960ec010d3a80b02cceec73a65f8a9758850fd0fb7b2fdac7a5d1b81025"
        );
        std::fs::write("/tmp/ipatool-adi-assets/FairPlayIOKit", &output).unwrap();
    }
    #[test]
    fn malformed_im4p_is_rejected() {
        for input in [
            &b""[..],
            &[0x30, 0x80],
            &[0x30, 0x84, 255, 255, 255, 255],
            b"untrusted",
        ] {
            assert!(export_kernel(input).is_err());
        }
    }
}
