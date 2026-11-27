use std::{fs, io::Write, path::PathBuf};

use adler2::adler32_slice;
use flate2::{write::ZlibEncoder, Compression};

pub struct RecordBlock {
    pub data: Vec<u8>,
    pub decoded_len: usize,
}

pub fn fixture(dir: &tempfile::TempDir, name: &str, data: &[u8]) -> PathBuf {
    let path = dir.path().join(name);
    fs::write(&path, data).unwrap();
    path
}

pub fn dictionary_header(version: u8, attributes: &[u8]) -> Vec<u8> {
    let raw = [
        format!("<Dictionary GeneratedByEngineVersion=\"{version}.0\" Encoding=\"UTF-8\"")
            .as_bytes(),
        attributes,
        b"/>\0",
    ]
    .concat();
    [
        &(raw.len() as u32).to_be_bytes()[..],
        &raw,
        &adler32_slice(&raw).to_le_bytes(),
    ]
    .concat()
}

pub fn block(kind: u32, decoded: &[u8], stored: &[u8]) -> Vec<u8> {
    [
        &kind.to_le_bytes()[..],
        &adler32_slice(decoded).to_be_bytes(),
        stored,
    ]
    .concat()
}

pub fn dictionary_v1_v2(
    version: u8,
    attributes: &[u8],
    keys: &[(u64, &[u8])],
    records: &[RecordBlock],
) -> Vec<u8> {
    let mut contents = dictionary_header(version, attributes);
    let mut key_data = Vec::new();
    for (offset, key) in keys {
        key_data.extend(number(version, *offset));
        key_data.extend_from_slice(key);
        key_data.push(0);
    }
    let key_data_block = if version == 2 {
        block(2, &key_data, &zlib(&key_data, Compression::default()))
    } else {
        block(0, &key_data, &key_data)
    };
    let mut key_info = number(version, keys.len() as u64);
    for key in [keys.first().unwrap().1, keys.last().unwrap().1] {
        if version == 2 {
            key_info.extend((key.len() as u16).to_be_bytes());
        } else {
            key_info.push(key.len().try_into().unwrap());
        }
        key_info.extend_from_slice(key);
        if version == 2 {
            key_info.push(0);
        }
    }
    key_info.extend(number(version, key_data_block.len() as u64));
    key_info.extend(number(version, key_data.len() as u64));
    let mut sizes = [1, keys.len()].to_vec();
    if version == 2 {
        sizes.push(key_info.len());
        key_info = block(2, &key_info, &zlib(&key_info, Compression::none()));
    }
    sizes.extend([key_info.len(), key_data_block.len()]);
    let sizes: Vec<_> = sizes
        .into_iter()
        .flat_map(|value| number(version, value as u64))
        .collect();
    contents.extend_from_slice(&sizes);
    if version == 2 {
        contents.extend(adler32_slice(&sizes).to_be_bytes());
    }
    contents.extend(key_info);
    contents.extend(key_data_block);

    let records_size = records
        .iter()
        .map(|record| record.data.len())
        .sum::<usize>();
    let index_len = records.len() * 2 * number(version, 0).len();
    for value in [records.len(), keys.len(), index_len, records_size] {
        contents.extend(number(version, value as u64));
    }
    for record in records {
        contents.extend(number(version, record.data.len() as u64));
        contents.extend(number(version, record.decoded_len as u64));
    }
    for record in records {
        contents.extend_from_slice(&record.data);
    }
    contents
}

pub fn dictionary_v3(
    attributes: &[u8],
    keys: &[(u64, &[u8])],
    records: &[(&[u8], bool)],
) -> Vec<u8> {
    let mut contents = dictionary_header(3, attributes);
    let mut index = Vec::new();
    let mut parts = Vec::new();
    for &(raw, damaged) in records {
        index.extend((raw.len() as u64 + 16).to_be_bytes());
        index.extend((raw.len() as u64).to_be_bytes());
        parts.push(v3_entry(raw, damaged));
    }
    contents.extend(v3_section(1, &parts));
    contents.extend(v3_section(2, &[v3_entry(&index, false)]));
    let mut key_data = Vec::new();
    for (offset, key) in keys {
        key_data.extend(offset.to_be_bytes());
        key_data.extend_from_slice(key);
        key_data.push(0);
    }
    contents.extend(v3_section(3, &[v3_entry(&key_data, false)]));
    contents.extend(v3_section(4, &[]));
    contents
}

fn v3_entry(data: &[u8], damaged: bool) -> Vec<u8> {
    let stored = block(0, data, data);
    [
        &(data.len() as u32).to_be_bytes()[..],
        &(stored.len() as u32 + u32::from(damaged)).to_be_bytes(),
        &stored,
    ]
    .concat()
}

fn v3_section(id: u32, blocks: &[Vec<u8>]) -> Vec<u8> {
    let data = blocks.concat();
    [
        &(id << 24).to_be_bytes()[..],
        &(data.len() as u64 + 12).to_be_bytes(),
        &(blocks.len() as u32).to_be_bytes(),
        &(data.len() as u64).to_be_bytes(),
        &data,
    ]
    .concat()
}

fn zlib(data: &[u8], level: Compression) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), level);
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn number(version: u8, value: u64) -> Vec<u8> {
    if version == 1 {
        u32::try_from(value).unwrap().to_be_bytes().to_vec()
    } else {
        value.to_be_bytes().to_vec()
    }
}
