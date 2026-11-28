use std::{
    borrow::Cow,
    collections::{HashMap, VecDeque},
    fs::File,
    io::{BufReader, Cursor, Read, Seek, SeekFrom},
    iter,
    ops::Deref,
    path::{Path, PathBuf},
    sync::LazyLock,
};

use adler2::adler32_slice;
use byteorder::{BigEndian, ByteOrder, LittleEndian, ReadBytesExt};
use encoding_rs::{DecoderResult, Encoding, UTF_16BE, UTF_16LE, UTF_8};
use flate2::read::ZlibDecoder;
use regex::bytes::{Captures, Regex as BytesRegex};
use rust_lzo::LZOContext;
use xxhash_rust::xxh64::xxh64;

use crate::error::{Error, Result};
use crate::pure_salsa20::Salsa20;
use crate::ripemd128::ripemd128;

/// Header text beyond this size cannot be a real MDict header.
const MAX_HEADER_BYTES: u32 = 16 * 1024 * 1024;

/// More record blocks than this cannot come from a real dictionary.
const MAX_RECORD_BLOCKS: usize = 1_000_000;

enum NumberFormat {
    BI,
    BQ,
    BH,
    BB,
}

impl NumberFormat {
    fn size(&self) -> usize {
        match self {
            NumberFormat::BI => 4,
            NumberFormat::BQ => 8,
            NumberFormat::BH => 2,
            NumberFormat::BB => 1,
        }
    }

    fn read<R: Read>(&self, r: &mut R) -> std::result::Result<u64, std::io::Error> {
        match self {
            NumberFormat::BI => Ok(r.read_u32::<BigEndian>()?.into()),
            NumberFormat::BQ => Ok(r.read_u64::<BigEndian>()?),
            NumberFormat::BH => Ok(r.read_u16::<BigEndian>()?.into()),
            NumberFormat::BB => Ok(r.read_u8()?.into()),
        }
    }
}

fn unescape_entities(text: &[u8]) -> Vec<u8> {
    static ENTITIES: LazyLock<BytesRegex> =
        LazyLock::new(|| BytesRegex::new(r"&(?:lt|gt|quot|amp);").unwrap());
    ENTITIES
        .replace_all(text, |cap: &Captures<'_>| match &cap[0] {
            b"&lt;" => b"<",
            b"&gt;" => b">",
            b"&quot;" => b"\"",
            _ => b"&",
        })
        .into_owned()
}

fn split_lines(mut data: &[u8]) -> impl Iterator<Item = &[u8]> {
    iter::from_fn(move || {
        if data.is_empty() {
            return None;
        }
        if let Some(i) = data.iter().position(|&byte| matches!(byte, b'\r' | b'\n')) {
            let line = &data[..i];
            let newline_len = if data[i..].starts_with(b"\r\n") { 2 } else { 1 };
            data = &data[i + newline_len..];
            Some(line)
        } else {
            Some(std::mem::take(&mut data))
        }
    })
}

fn utf16_with_bom(data: &[u8]) -> (&'static Encoding, &[u8]) {
    if let Some(rest) = data.strip_prefix(b"\xff\xfe") {
        (UTF_16LE, rest)
    } else if let Some(rest) = data.strip_prefix(b"\xfe\xff") {
        (UTF_16BE, rest)
    } else if cfg!(target_endian = "little") {
        (UTF_16LE, data)
    } else {
        (UTF_16BE, data)
    }
}

fn normalized_encoding_label(encoding: &str) -> Cow<'_, str> {
    if matches!(encoding, "UTF-8" | "UTF-16") {
        Cow::Borrowed(encoding)
    } else {
        Cow::Owned(encoding.to_ascii_uppercase().replace('_', "-"))
    }
}

fn encoding_is_supported(encoding: &str) -> bool {
    let label = normalized_encoding_label(encoding);
    matches!(
        label.as_ref(),
        "UTF-8"
            | "UTF8"
            | "U8"
            | "CP65001"
            | "UTF-8-SIG"
            | "UTF-16"
            | "UTF16"
            | "UTF-16-LE"
            | "UTF-16LE"
            | "UTF-16-BE"
            | "UTF-16BE"
            | "ASCII"
            | "US-ASCII"
            | "US"
            | "646"
            | "ANSI-X3.4-1968"
            | "LATIN-1"
            | "LATIN1"
            | "ISO-8859-1"
            | "ISO8859-1"
            | "CP819"
            | "IBM819"
            | "L1"
    ) || Encoding::for_label(label.as_bytes()).is_some()
}

fn decode_text<'a>(data: &'a [u8], encoding: &str) -> Result<Cow<'a, str>> {
    let label = normalized_encoding_label(encoding);
    let (codec, mut rest) = match label.as_ref() {
        "UTF-8" | "UTF8" | "U8" | "CP65001" => (UTF_8, data),
        "UTF-8-SIG" => (UTF_8, data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data)),
        "UTF-16" | "UTF16" => utf16_with_bom(data),
        "UTF-16-LE" | "UTF-16LE" => (UTF_16LE, data),
        "UTF-16-BE" | "UTF-16BE" => (UTF_16BE, data),
        "ASCII" | "US-ASCII" | "US" | "646" | "ANSI-X3.4-1968" => {
            return Ok(Cow::Owned(
                data.iter()
                    .copied()
                    .filter(u8::is_ascii)
                    .map(char::from)
                    .collect(),
            ));
        }
        "LATIN-1" | "LATIN1" | "ISO-8859-1" | "ISO8859-1" | "CP819" | "IBM819" | "L1" => {
            return Ok(Cow::Owned(data.iter().copied().map(char::from).collect()));
        }
        label => (
            Encoding::for_label(label.as_bytes()).ok_or_else(|| {
                Error::unsupported(format!("unsupported text encoding: {encoding}"))
            })?,
            data,
        ),
    };
    if let Some(decoded) = codec.decode_without_bom_handling_and_without_replacement(rest) {
        return Ok(decoded);
    }

    let mut decoder = codec.new_decoder_without_bom_handling();
    let mut decoded = String::with_capacity(
        decoder
            .max_utf8_buffer_length_without_replacement(rest.len())
            .ok_or_else(|| Error::format("decoded text exceeds the platform address space"))?,
    );
    loop {
        let (status, consumed) =
            decoder.decode_to_string_without_replacement(rest, &mut decoded, true);
        rest = &rest[consumed..];
        match status {
            DecoderResult::InputEmpty => return Ok(Cow::Owned(decoded)),
            DecoderResult::Malformed(..) => {}
            DecoderResult::OutputFull => decoded.reserve(rest.len().saturating_mul(4).max(4)),
        }
    }
}

fn decrypt_regcode_by_userid(reg_code: &[u8], userid: &[u8]) -> Vec<u8> {
    let userid_digest = ripemd128(userid);
    let mut s20 = Salsa20::new(Some(&userid_digest), Some(&[0; 8]), 8);
    s20.encrypt_bytes(reg_code)
}

fn encrypt_uuid64(uuid: &[u8]) -> Vec<u8> {
    let (first, second) = uuid.split_at(uuid.len().div_ceil(2));
    [
        xxh64(first, 0).to_be_bytes(),
        xxh64(second, 0).to_be_bytes(),
    ]
    .concat()
}

fn fast_decrypt(data: &[u8], key: &[u8]) -> Vec<u8> {
    // XOR decryption

    let mut b = data.to_vec();
    let key = key.to_vec();
    let mut previous = 0x36;

    for i in 0..b.len() {
        let t = (b[i] >> 4 | b[i] << 4) & 0xff;
        let t = t ^ previous ^ (i as u8 & 0xff) ^ key[i % key.len()];
        previous = b[i];
        b[i] = t;
    }

    b
}

fn salsa_decrypt(data: &[u8], encrypt_key: &[u8]) -> Vec<u8> {
    // salsa20 (8 rounds) decryption

    let mut s20 = Salsa20::new(Some(&encrypt_key), Some(&[0; 8]), 8);
    s20.encrypt_bytes(data)
}

fn lzo_decompress(input: &[u8], len: usize) -> Result<Vec<u8>> {
    let mut dst = vec![0u8; len];
    let (dst, err) = LZOContext::decompress_to_slice(input, &mut dst);
    if err != rust_lzo::LZOError::OK {
        return Err(Error::format(format!(
            "LZO decompression failed: {}",
            err as i32
        )));
    }
    Ok(dst.to_vec())
}

fn zlib_decompress(data: &[u8]) -> Result<Vec<u8>> {
    let mut decoder = ZlibDecoder::new(data);
    let mut decompressed = Vec::new();
    decoder.read_to_end(&mut decompressed)?;
    Ok(decompressed)
}

/// A UTF-8 key and its record. Resource records keep their original bytes.
pub type Item = (Vec<u8>, Vec<u8>);

/// Registration code and UTF-8 user ID.
pub type Passcode<'a> = (&'a [u8], &'a [u8]);

#[derive(Clone, Copy, PartialEq, Eq)]
enum FileKind {
    Dictionary,
    Resource,
}

/// An MDX dictionary or MDD resource file.
pub struct MDict {
    fname: PathBuf,
    kind: FileKind,
    encoding: String,
    encrypted_key: Option<Vec<u8>>,
    encrypt: i32,
    header: HashMap<String, String>,
    header_bytes: HashMap<Vec<u8>, Vec<u8>>,
    substyle: bool,
    stylesheet: HashMap<Vec<u8>, (Vec<u8>, Vec<u8>)>,
    key_list: Vec<(u64, Vec<u8>)>,
    version: f64,
    key_block_offset: u64,
    number_format: NumberFormat,
    record_block_offset: u64,
    record_index_offset: u64,
    key_data_offset: u64,
    key_index_offset: u64,
    num_entries: u64,
}

/// Where one record block starts in the file and in the decoded record stream.
struct RecordBlock {
    data_offset: u64,
    compressed_size: u64,
    decompressed_size: u64,
}

struct MdictIteratorData<'a> {
    mdict: &'a MDict,
    buff_reader: Option<BufReader<File>>,
    record_block_size: u64,
    record_block_info_list: VecDeque<(u64, u64)>,
    size_counter: u64,

    key_list_index: usize,
    record_block: Option<Vec<u8>>,
    record_block_offset: u64,
}

impl<'a> MdictIteratorData<'a> {
    fn new(mdict: &'a MDict) -> Self {
        MdictIteratorData {
            mdict,
            buff_reader: None,
            record_block_size: 0,
            record_block_info_list: VecDeque::new(),
            size_counter: 0,
            key_list_index: 0,
            record_block: None,
            record_block_offset: 0,
        }
    }

    fn take_item(&mut self) -> Option<Item> {
        let block = self.record_block.as_deref()?;
        let offset = self.record_block_offset;
        let block_end = offset + block.len() as u64;
        if let Some((start, key)) = self.mdict.key_list.get(self.key_list_index) {
            if *start < block_end {
                self.key_list_index += 1;
                let end = self
                    .mdict
                    .key_list
                    .get(self.key_list_index)
                    .map_or(block_end, |entry| entry.0);
                let start = record_slice_index(*start, offset, block_end);
                let end = record_slice_index(end, offset, block_end).max(start);
                let record = self
                    .mdict
                    .treat_record_data(&block[start..end])
                    .expect("Unable to decode a record");
                return Some((key.clone(), record));
            }
        }
        self.record_block_offset = block_end;
        self.record_block = None;
        None
    }
}

fn record_slice_index(position: u64, offset: u64, block_end: u64) -> usize {
    // A negative Python slice index counts from the end of the block.
    if position < offset {
        (block_end - offset).saturating_sub(offset - position) as usize
    } else {
        (position.min(block_end) - offset) as usize
    }
}

fn buffer_len(size: u64) -> usize {
    usize::try_from(size).expect("Block size exceeds the platform address space")
}

struct MDictIteratorV1V2<'a> {
    data: MdictIteratorData<'a>,
}

impl<'a> MDictIteratorV1V2<'a> {
    fn new(mdict: &'a MDict) -> Self {
        let mut iter = MDictIteratorV1V2 {
            data: MdictIteratorData::new(mdict),
        };
        iter.init().expect("Unable to read the record block index");
        iter
    }

    fn init(&mut self) -> Result<()> {
        self.data.buff_reader = Some(BufReader::new(File::open(&self.data.mdict.fname)?));
        let f = self.data.buff_reader.as_mut().unwrap();

        f.seek(SeekFrom::Start(self.data.mdict.record_block_offset))?;

        let num_record_blocks = self.data.mdict.read_number(f)?;
        let num_entries = self.data.mdict.read_number(f)?;
        if num_entries != self.data.mdict.num_entries {
            return Err(Error::format(format!(
                "record count {num_entries} does not match the key count {}",
                self.data.mdict.num_entries
            )));
        }

        let record_block_info_size = self.data.mdict.read_number(f)?;

        self.data.record_block_size = self.data.mdict.read_number(f)?;

        // Record block info section
        let mut check_record_block_info_size = 0;
        for _ in 0..num_record_blocks {
            let compressed_size = self.data.mdict.read_number(f)?;
            let decompressed_size = self.data.mdict.read_number(f)?;
            self.data
                .record_block_info_list
                .push_back((compressed_size, decompressed_size));
            check_record_block_info_size += self.data.mdict.number_format.size() * 2;
        }
        if check_record_block_info_size as u64 != record_block_info_size {
            return Err(Error::format("record block info size mismatch"));
        }

        Ok(())
    }
}

impl<'a> Iterator for MDictIteratorV1V2<'a> {
    type Item = Item;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(item) = self.data.take_item() {
            return Some(item);
        }

        while let Some((compressed_size, decompressed_size)) =
            self.data.record_block_info_list.pop_front()
        {
            let f = self.data.buff_reader.as_mut().unwrap();

            let mut compressed_data = vec![0; buffer_len(compressed_size)];
            f.read_exact(compressed_data.as_mut_slice())
                .expect("Unable to read a record block");
            self.data.size_counter += compressed_size;

            let record_block = self
                .data
                .mdict
                .decode_block(&compressed_data, decompressed_size)
                .expect("Unable to decode a record block");
            self.data.record_block = Some(record_block);

            if let Some(item) = self.data.take_item() {
                return Some(item);
            }
        }
        assert_eq!(self.data.size_counter, self.data.record_block_size);
        None
    }
}

struct MDictIteratorV3<'a> {
    data: MdictIteratorData<'a>,
    record_index: Vec<(u64, u64)>,
    num_record_blocks: u32,
    num_record_blocks_idx: u32,
}

impl<'a> MDictIteratorV3<'a> {
    fn new(mdict: &'a MDict) -> Self {
        let mut iterv3 = MDictIteratorV3 {
            data: MdictIteratorData::new(mdict),
            record_index: Vec::new(),
            num_record_blocks: 0,
            num_record_blocks_idx: 0,
        };
        iterv3.init().expect("Failed to initialize MDictIteratorV3");
        iterv3
    }

    fn init(&mut self) -> Result<()> {
        self.data.buff_reader = Some(BufReader::new(File::open(&self.data.mdict.fname)?));
        let f = self.data.buff_reader.as_mut().unwrap();

        self.record_index = self.data.mdict.read_record_index(f)?;

        f.seek(SeekFrom::Start(self.data.mdict.record_block_offset))?;
        self.num_record_blocks = self.data.mdict.read_u32(f)?;
        let _ = self.data.mdict.read_number(f)?;

        Ok(())
    }

    fn get_record_block(&mut self) -> Result<Option<Vec<u8>>> {
        let f = self.data.buff_reader.as_mut().unwrap();
        while self.num_record_blocks_idx < self.num_record_blocks {
            let decompressed_size = u64::from(f.read_u32::<BigEndian>()?);
            let compressed_size = u64::from(f.read_u32::<BigEndian>()?);
            let expected = self.record_index[self.num_record_blocks_idx as usize];
            self.num_record_blocks_idx += 1;

            if (compressed_size + 8, decompressed_size) != expected {
                let indexed_size = expected
                    .0
                    .checked_sub(8)
                    .ok_or_else(|| Error::format("invalid record block size in the index"))?;
                let next_block = f
                    .stream_position()?
                    .checked_add(indexed_size)
                    .ok_or_else(|| Error::format("invalid record block position"))?;
                println!("Skip (potentially) damaged record block");
                f.seek(SeekFrom::Start(next_block))?;
                continue;
            }
            let mut compressed_data = vec![0; buffer_len(compressed_size)];
            f.read_exact(&mut compressed_data)?;
            return Ok(Some(
                self.data
                    .mdict
                    .decode_block(&compressed_data, decompressed_size)?,
            ));
        }
        Ok(None)
    }
}

impl<'a> Iterator for MDictIteratorV3<'a> {
    type Item = Item;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(item) = self.data.take_item() {
                return Some(item);
            }
            self.data.record_block = Some(
                self.get_record_block()
                    .expect("Unable to read a record block")?,
            );
        }
    }
}

struct MDictIterator<'a> {
    iter: Box<dyn Iterator<Item = Item> + 'a>,
}

impl<'a> MDictIterator<'a> {
    fn new(mdict: &'a MDict) -> Self {
        if mdict.version < 3.0 {
            MDictIterator {
                iter: Box::new(MDictIteratorV1V2::new(mdict)),
            }
        } else {
            MDictIterator {
                iter: Box::new(MDictIteratorV3::new(mdict)),
            }
        }
    }
}

impl<'a> Iterator for MDictIterator<'a> {
    type Item = Item;

    fn next(&mut self) -> Option<Self::Item> {
        self.iter.next()
    }
}

/// An iterator over keys in dictionary order.
pub struct Keys<'a>(std::slice::Iter<'a, (u64, Vec<u8>)>);

impl Iterator for Keys<'_> {
    type Item = Vec<u8>;

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(|(_, key)| key.clone())
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

impl ExactSizeIterator for Keys<'_> {}

impl<'a> IntoIterator for &'a MDict {
    type Item = Vec<u8>;
    type IntoIter = Keys<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.keys()
    }
}

macro_rules! typed_dictionary {
    ($name:ident, $description:literal) => {
        #[doc = $description]
        pub struct $name(MDict);

        impl Deref for $name {
            type Target = MDict;

            fn deref(&self) -> &MDict {
                &self.0
            }
        }

        impl<'a> IntoIterator for &'a $name {
            type Item = Vec<u8>;
            type IntoIter = Keys<'a>;

            fn into_iter(self) -> Self::IntoIter {
                self.keys()
            }
        }
    };
}

typed_dictionary!(Mdx, "An MDX dictionary with text records.");
typed_dictionary!(Mdd, "An MDD archive with binary resource records.");

impl Mdx {
    /// Opens an MDX file, or reports why it cannot be opened.
    pub fn try_new(
        path: impl AsRef<Path>,
        encoding: Option<&str>,
        substyle: bool,
        passcode: Option<Passcode<'_>>,
    ) -> Result<Self> {
        Ok(Self(MDict::open_as(
            path.as_ref(),
            FileKind::Dictionary,
            encoding,
            passcode,
            substyle,
        )?))
    }

    /// Opens an MDX file. The filename extension does not determine its type.
    ///
    /// # Panics
    ///
    /// Panics when the file cannot be opened. Use `Mdx::try_new` for a
    /// fallible variant.
    pub fn new(
        path: impl AsRef<Path>,
        encoding: Option<&str>,
        substyle: bool,
        passcode: Option<Passcode<'_>>,
    ) -> Self {
        let path = path.as_ref();
        match Self::try_new(path, encoding, substyle, passcode) {
            Ok(dictionary) => dictionary,
            Err(error) => panic!("Unable to open {}: {error}", path.display()),
        }
    }
}

impl Mdd {
    /// Opens an MDD file, or reports why it cannot be opened.
    pub fn try_new(path: impl AsRef<Path>, passcode: Option<Passcode<'_>>) -> Result<Self> {
        Ok(Self(MDict::open_as(
            path.as_ref(),
            FileKind::Resource,
            None,
            passcode,
            false,
        )?))
    }

    /// Opens an MDD file. The filename extension does not determine its type.
    ///
    /// # Panics
    ///
    /// Panics when the file cannot be opened. Use `Mdd::try_new` for a
    /// fallible variant.
    pub fn new(path: impl AsRef<Path>, passcode: Option<Passcode<'_>>) -> Self {
        let path = path.as_ref();
        match Self::try_new(path, passcode) {
            Ok(archive) => archive,
            Err(error) => panic!("Unable to open {}: {error}", path.display()),
        }
    }
}

pub use Mdd as MDD;
pub use Mdx as MDX;

impl MDict {
    /// Opens an MDX or MDD file based on its extension, or reports why it
    /// cannot be opened.
    pub fn try_new(
        fname: impl AsRef<Path>,
        encoding: Option<&str>,
        passcode: Option<Passcode<'_>>,
        substyle: Option<bool>,
    ) -> Result<Self> {
        let path = fname.as_ref();
        let kind = match path.extension() {
            Some(ext) if ext.eq_ignore_ascii_case("mdx") => FileKind::Dictionary,
            Some(ext) if ext.eq_ignore_ascii_case("mdd") => FileKind::Resource,
            _ => {
                return Err(Error::unsupported(format!(
                    "unknown file type: {}",
                    path.display()
                )))
            }
        };
        Self::open_as(path, kind, encoding, passcode, substyle.unwrap_or(false))
    }

    /// Opens an MDX or MDD file based on its extension.
    ///
    /// # Panics
    ///
    /// Panics when the file cannot be opened. Use `MDict::try_new` for a
    /// fallible variant.
    pub fn new(
        fname: impl AsRef<Path>,
        encoding: Option<&str>,
        passcode: Option<Passcode<'_>>,
        substyle: Option<bool>,
    ) -> Self {
        let path = fname.as_ref();
        match Self::try_new(path, encoding, passcode, substyle) {
            Ok(mdict) => mdict,
            Err(error) => panic!("Unable to open {}: {error}", path.display()),
        }
    }

    fn open_as(
        path: &Path,
        kind: FileKind,
        encoding: Option<&str>,
        passcode: Option<Passcode<'_>>,
        substyle: bool,
    ) -> Result<Self> {
        let mut mdict = Self {
            fname: path.to_path_buf(),
            kind,
            encoding: match kind {
                FileKind::Dictionary => encoding.unwrap_or("").to_uppercase(),
                FileKind::Resource => "UTF-16".to_owned(),
            },
            encrypted_key: None,
            encrypt: 0,
            header: HashMap::new(),
            header_bytes: HashMap::new(),
            substyle,
            stylesheet: HashMap::new(),
            key_list: Vec::new(),
            version: 0.0,
            key_block_offset: 0,
            number_format: NumberFormat::BQ,
            record_block_offset: 0,
            record_index_offset: 0,
            key_data_offset: 0,
            key_index_offset: 0,
            num_entries: 0,
        };
        mdict.init(passcode)?;
        Ok(mdict)
    }

    /// Returns the dictionary entry count.
    pub fn len(&self) -> u64 {
        self.num_entries
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn keys(&self) -> Keys<'_> {
        Keys(self.key_list.iter())
    }

    /// Reads records on demand, in key order.
    pub fn items(&self) -> impl Iterator<Item = Item> + '_ {
        iter::once_with(|| MDictIterator::new(self)).flatten()
    }

    /// Looks up one entry by its exact key.
    ///
    /// Keys are matched as UTF-8 bytes, so the key must use the same form the
    /// dictionary stores. An MDD resource keeps the backslash-separated path
    /// written in the archive. The search scans the key list, so it takes time
    /// proportional to the number of entries.
    pub fn lookup(&self, key: &str) -> Result<Option<Item>> {
        self.lookup_bytes(key.as_bytes())
    }

    /// Looks up one entry by its raw key bytes.
    ///
    /// The key is compared byte for byte with the decoded keys. See
    /// `MDict::lookup` for the cost of a lookup.
    pub fn lookup_bytes(&self, key: &[u8]) -> Result<Option<Item>> {
        let index = match self
            .key_list
            .iter()
            .position(|(_, entry)| entry.as_slice() == key)
        {
            Some(index) => index,
            None => return Ok(None),
        };
        let start = self.key_list[index].0;
        let end = self
            .key_list
            .get(index + 1)
            .map_or(u64::MAX, |(offset, _)| *offset);
        Ok(Some((key.to_vec(), self.record_range(start, end)?)))
    }

    /// Decodes the record between `start` and `end`.
    fn record_range(&self, start: u64, end: u64) -> Result<Vec<u8>> {
        let mut stream_start = 0u64;
        for block in self.record_blocks()? {
            let stream_end = stream_start + block.decompressed_size;
            if start < stream_end {
                let data = self.read_record_block(&block)?;
                let slice_start = record_slice_index(start, stream_start, stream_end);
                let slice_end = record_slice_index(end, stream_start, stream_end).max(slice_start);
                let record = data.get(slice_start..slice_end).ok_or_else(|| {
                    Error::format("record range is outside the decoded record block")
                })?;
                return self.treat_record_data(record);
            }
            stream_start = stream_end;
        }
        Err(Error::format("record offset is outside the record blocks"))
    }

    fn read_record_block(&self, block: &RecordBlock) -> Result<Vec<u8>> {
        let mut f = File::open(&self.fname)?;
        f.seek(SeekFrom::Start(block.data_offset))?;
        let mut compressed = vec![0; buffer_len(block.compressed_size)];
        f.read_exact(&mut compressed)?;
        self.decode_block(&compressed, block.decompressed_size)
    }

    fn record_blocks(&self) -> Result<Vec<RecordBlock>> {
        let mut f = File::open(&self.fname)?;
        if self.version >= 3.0 {
            self.record_blocks_v3(&mut f)
        } else {
            self.record_blocks_v1v2(&mut f)
        }
    }

    fn record_blocks_v1v2(&self, f: &mut File) -> Result<Vec<RecordBlock>> {
        f.seek(SeekFrom::Start(self.record_block_offset))?;
        let num_blocks = self.read_number(f)?;
        let num_entries = self.read_number(f)?;
        if num_entries != self.num_entries {
            return Err(Error::format("record count does not match the key count"));
        }
        let _record_block_info_size = self.read_number(f)?;
        let _record_block_size = self.read_number(f)?;

        let count =
            usize::try_from(num_blocks).map_err(|_| Error::format("too many record blocks"))?;
        if count > MAX_RECORD_BLOCKS {
            return Err(Error::format("too many record blocks"));
        }
        let mut sizes = Vec::with_capacity(count);
        for _ in 0..count {
            sizes.push((self.read_number(f)?, self.read_number(f)?));
        }

        let mut data_offset = f.stream_position()?;
        let mut blocks = Vec::with_capacity(count);
        for (compressed_size, decompressed_size) in sizes {
            blocks.push(RecordBlock {
                data_offset,
                compressed_size,
                decompressed_size,
            });
            data_offset = data_offset
                .checked_add(compressed_size)
                .ok_or_else(|| Error::format("record block offset overflow"))?;
        }
        Ok(blocks)
    }

    fn record_blocks_v3(&self, f: &mut File) -> Result<Vec<RecordBlock>> {
        f.seek(SeekFrom::Start(self.record_block_offset))?;
        let num_blocks = self.read_u32(f)?;
        let _num_bytes = self.read_number(f)?;
        let count =
            usize::try_from(num_blocks).map_err(|_| Error::format("too many record blocks"))?;
        if count > MAX_RECORD_BLOCKS {
            return Err(Error::format("too many record blocks"));
        }
        let mut blocks = Vec::with_capacity(count);
        for _ in 0..count {
            let decompressed_size = u64::from(self.read_u32(f)?);
            let compressed_size = u64::from(self.read_u32(f)?);
            let data_offset = f.stream_position()?;
            blocks.push(RecordBlock {
                data_offset,
                compressed_size,
                decompressed_size,
            });
            f.seek(SeekFrom::Current(compressed_size as i64))?;
        }
        Ok(blocks)
    }
    /// Returns the header fields as text. Use `header_bytes` for exact values.
    pub fn header(&self) -> &HashMap<String, String> {
        &self.header
    }

    /// Returns the header fields with entities expanded and byte values preserved.
    pub fn header_bytes(&self) -> &HashMap<Vec<u8>, Vec<u8>> {
        &self.header_bytes
    }

    /// Returns the stylesheet lines without their line endings.
    pub fn stylesheet_lines(&self) -> impl Iterator<Item = &[u8]> {
        let style = self
            .header_bytes
            .get(b"StyleSheet".as_slice())
            .map_or(&[][..], Vec::as_slice);
        split_lines(style)
    }

    fn init(&mut self, passcode: Option<Passcode<'_>>) -> Result<()> {
        self.header_bytes = self.read_header()?;
        self.header = self
            .header_bytes
            .iter()
            .map(|(key, value)| {
                (
                    String::from_utf8_lossy(key).into_owned(),
                    String::from_utf8_lossy(value).into_owned(),
                )
            })
            .collect();

        // Decrypt regcode to get the encrypted key
        if let Some((regcode, userid)) = passcode {
            self.encrypted_key = Some(decrypt_regcode_by_userid(regcode, userid));
        } else if self.version >= 3.0 {
            if let Some(uuid) = self.header_bytes.get(b"UUID".as_slice()) {
                if !uuid.is_empty() {
                    self.encrypted_key = Some(encrypt_uuid64(uuid));
                }
            }
        }

        self.key_list = self.read_keys()?;
        Ok(())
    }

    fn read_record_index<R: Read + Seek>(&self, f: &mut R) -> Result<Vec<(u64, u64)>> {
        f.seek(SeekFrom::Start(self.record_index_offset))?;

        let num_record_blocks = self.read_u32(f)?;
        let _num_bytes = self.read_number(f)?;

        let mut record_index = Vec::new();
        for _ in 0..num_record_blocks {
            let decompressed_size = u64::from(self.read_u32(f)?);
            let compressed_size = buffer_len(u64::from(self.read_u32(f)?));
            let mut compressed_data = vec![0; compressed_size];
            f.read_exact(&mut compressed_data)?;
            let record_block = self.decode_block(&compressed_data, decompressed_size)?;
            if record_block.len() % 16 != 0 {
                return Err(Error::format("invalid record index block"));
            }

            let mut j = 0;
            while j < record_block.len() {
                let block_size = (&record_block[j..j + 8]).read_u64::<BigEndian>()?;
                let decompressed_size = (&record_block[j + 8..j + 16]).read_u64::<BigEndian>()?;
                record_index.push((block_size, decompressed_size));
                j += 16;
            }
        }
        Ok(record_index)
    }

    fn read_header(&mut self) -> Result<HashMap<Vec<u8>, Vec<u8>>> {
        let mut f = File::open(&self.fname)?;
        let header_size = f.read_u32::<BigEndian>()?;
        if header_size > MAX_HEADER_BYTES {
            return Err(Error::format("header is too large"));
        }
        let mut header_bytes = vec![0u8; header_size as usize];
        f.read_exact(&mut header_bytes)?;

        let adler32 = f.read_u32::<LittleEndian>()?;
        if adler32 != adler32_slice(&header_bytes) {
            return Err(Error::format("header checksum mismatch"));
        }
        self.key_block_offset = f.stream_position()?;

        let header_text = if let Some(raw) = header_bytes.strip_suffix(b"\0\0") {
            let (encoding, raw) = utf16_with_bom(raw);
            encoding
                .decode_without_bom_handling_and_without_replacement(raw)
                .ok_or_else(|| Error::format("invalid UTF-16 header"))?
                .into_owned()
                .into_bytes()
        } else {
            header_bytes.pop();
            header_bytes
        };

        static ATTRIBUTES: LazyLock<BytesRegex> =
            LazyLock::new(|| BytesRegex::new(r#"(?s-u)(\w+)="(.*?)""#).unwrap());
        let header: HashMap<_, _> = ATTRIBUTES
            .captures_iter(&header_text)
            .map(|cap| (cap[1].to_vec(), unescape_entities(&cap[2])))
            .collect();
        let field = |name: &[u8]| header.get(name).map(Vec::as_slice);

        if self.encoding.is_empty() {
            let encoding = field(b"Encoding").unwrap_or(b"utf-8");
            self.encoding = match encoding {
                b"GBK" | b"GB2312" => "GB18030".to_owned(),
                _ => std::str::from_utf8(encoding)
                    .map_err(|_| Error::format("invalid encoding label"))?
                    .to_owned(),
            };
        }

        self.encrypt = match field(b"Encrypted") {
            None | Some(b"No") => 0,
            Some(b"Yes") => 1,
            Some(number) => std::str::from_utf8(number)
                .ok()
                .and_then(|text| text.trim().parse().ok())
                .ok_or_else(|| Error::format("invalid encryption flag"))?,
        };

        if let Some(style) = field(b"StyleSheet") {
            let mut lines = split_lines(style);
            while let Some(key) = lines.next() {
                let start = lines
                    .next()
                    .ok_or_else(|| Error::format("incomplete stylesheet entry"))?;
                let end = lines
                    .next()
                    .ok_or_else(|| Error::format("incomplete stylesheet entry"))?;
                self.stylesheet
                    .insert(key.to_vec(), (start.to_vec(), end.to_vec()));
            }
        }

        let version = field(b"GeneratedByEngineVersion")
            .ok_or_else(|| Error::missing("GeneratedByEngineVersion"))?;
        self.version = std::str::from_utf8(version)
            .map_err(|_| Error::format("invalid engine version"))?
            .trim()
            .parse()
            .map_err(|_| Error::format("invalid engine version"))?;
        self.number_format = if self.version < 2.0 {
            NumberFormat::BI
        } else {
            NumberFormat::BQ
        };
        if self.version >= 3.0 {
            self.encoding = "UTF-8".to_owned();
        }
        if !encoding_is_supported(&self.encoding) {
            return Err(Error::unsupported(format!(
                "unsupported text encoding: {}",
                self.encoding
            )));
        }
        Ok(header)
    }

    fn read_keys(&mut self) -> Result<Vec<(u64, Vec<u8>)>> {
        if self.version >= 3.0 {
            self.read_keys_v3()
        } else if (self.encrypt & 0x01) != 0 && self.encrypted_key.is_none() {
            println!("Try Brutal Force on Encrypted Key Blocks");
            self.read_keys_brutal()
        } else {
            self.read_keys_v1v2()
        }
    }

    fn read_number<R: Read>(&self, f: &mut R) -> std::io::Result<u64> {
        self.number_format.read(f)
    }

    fn read_u32<R: Read>(&self, f: &mut R) -> std::io::Result<u32> {
        f.read_u32::<BigEndian>()
    }

    fn read_keys_v3(&mut self) -> Result<Vec<(u64, Vec<u8>)>> {
        let mut f = File::open(&self.fname)?;
        f.seek(SeekFrom::Start(self.key_block_offset))?;

        loop {
            let block_type = self.read_u32(&mut f)?;
            let block_size = self.read_number(&mut f)?;
            let block_offset = f.stream_position()?;

            match block_type {
                0x01000000 => self.record_block_offset = block_offset,
                0x02000000 => self.record_index_offset = block_offset,
                0x03000000 => self.key_data_offset = block_offset,
                0x04000000 => self.key_index_offset = block_offset,
                _ => {
                    return Err(Error::format(format!(
                        "unknown key section block type: 0x{block_type:08x}"
                    )))
                }
            }
            f.seek(SeekFrom::Current(block_size as i64))?;
            if f.read_exact(&mut [0u8; 4]).is_ok() {
                f.seek(SeekFrom::Current(-4))?;
            } else {
                break;
            }
        }

        f.seek(SeekFrom::Start(self.key_data_offset))?;
        let num = self.read_u32(&mut f)?;
        let _ = self.read_number(&mut f)?;

        let mut key_list = Vec::new();
        for _ in 0..num {
            let decompressed_size = u64::from(self.read_u32(&mut f)?);
            let compressed_size = u64::from(self.read_u32(&mut f)?);
            let mut block_data = vec![0u8; buffer_len(compressed_size)];
            f.read_exact(&mut block_data)?;

            let decompressed_block_data = self.decode_block(&block_data, decompressed_size)?;
            key_list.extend(self.split_key_block(decompressed_block_data.as_slice())?);
        }

        self.num_entries = key_list.len() as u64;
        Ok(key_list)
    }

    fn read_keys_brutal(&mut self) -> Result<Vec<(u64, Vec<u8>)>> {
        let mut f = File::open(&self.fname)?;

        f.seek(SeekFrom::Start(self.key_block_offset))?;

        let (num_bytes, key_block_type) = if self.version >= 2.0 {
            (8 * 5 + 4, b"\x02\x00\x00\x00")
        } else {
            (4 * 4, b"\x01\x00\x00\x00")
        };

        f.seek(SeekFrom::Current(num_bytes))?;
        let info_start = f.stream_position()?;
        let mut key_block_info = vec![0u8; 8];
        f.read_exact(&mut key_block_info)?;
        if self.version >= 2.0 && key_block_info[..4] != key_block_type[..] {
            return Err(Error::format("invalid key block marker"));
        }

        let mut search_from = key_block_info.len();
        let mut chunk = [0; 1024];
        loop {
            let read = f.read(&mut chunk)?;
            if read == 0 {
                return Err(Error::format("key block marker not found"));
            }
            key_block_info.extend_from_slice(&chunk[..read]);
            if let Some(index) = key_block_info[search_from..]
                .windows(key_block_type.len())
                .position(|window| window == key_block_type)
            {
                let marker = search_from + index;
                key_block_info.truncate(marker);
                f.seek(SeekFrom::Start(info_start + marker as u64))?;
                break;
            }
            search_from = search_from.max(key_block_info.len() - (key_block_type.len() - 1));
        }

        let key_block_info_list = self.decode_key_block_info(&key_block_info)?;
        let key_block_size = key_block_info_list.iter().map(|(size, _)| size).sum();
        let mut key_block_compressed = vec![0u8; buffer_len(key_block_size)];
        f.read_exact(&mut key_block_compressed)?;
        let key_list = self.decode_key_block(&key_block_compressed, &key_block_info_list)?;
        self.record_block_offset = f.stream_position()?;
        self.num_entries = key_list.len() as u64;
        Ok(key_list)
    }

    fn read_keys_v1v2(&mut self) -> Result<Vec<(u64, Vec<u8>)>> {
        let mut f = File::open(&self.fname)?;
        f.seek(SeekFrom::Start(self.key_block_offset))?;

        let num_bytes = if self.version >= 2.0 { 8 * 5 } else { 4 * 4 };
        let mut block = vec![0u8; num_bytes as usize];
        f.read_exact(&mut block)?;

        if (self.encrypt & 0x01) != 0 {
            if let Some(ref ek) = self.encrypted_key {
                block = salsa_decrypt(&block, ek);
            }
        }
        let mut sf = Cursor::new(&block);
        let num_key_blocks = self.read_number(&mut sf)?;
        self.num_entries = self.read_number(&mut sf)?;
        if self.version >= 2.0 {
            // skip the size of key block info section (decompressed size)
            self.read_number(&mut sf)?;
        }
        let key_block_info_size = self.read_number(&mut sf)?;
        let key_block_size = self.read_number(&mut sf)?;
        if self.version >= 2.0 {
            let adler32 = f.read_u32::<BigEndian>()?;
            if adler32 != adler32_slice(&block) {
                return Err(Error::format("key section checksum mismatch"));
            }
        }

        let mut key_block_info = vec![0u8; buffer_len(key_block_info_size)];
        f.read_exact(&mut key_block_info)?;
        let key_block_info_list = self.decode_key_block_info(&key_block_info)?;
        if num_key_blocks as usize != key_block_info_list.len() {
            return Err(Error::format("key block count mismatch"));
        }

        let mut key_block_compressed = vec![0u8; buffer_len(key_block_size)];
        f.read_exact(&mut key_block_compressed)?;
        let key_list = self.decode_key_block(&key_block_compressed, &key_block_info_list)?;
        self.record_block_offset = f.stream_position()?;
        Ok(key_list)
    }

    fn decode_key_block(
        &self,
        key_block_compressed: &[u8],
        key_block_info_list: &[(u64, u64)],
    ) -> Result<Vec<(u64, Vec<u8>)>> {
        let mut key_list = Vec::new();
        let mut rest = key_block_compressed;
        for &(compressed_size, decompressed_size) in key_block_info_list {
            let (compressed, remaining) = rest.split_at(buffer_len(compressed_size));
            let key_block = self.decode_block(compressed, decompressed_size)?;
            key_list.extend(self.split_key_block(&key_block)?);
            rest = remaining;
        }
        Ok(key_list)
    }

    fn treat_record_data(&self, data: &[u8]) -> Result<Vec<u8>> {
        if self.kind == FileKind::Resource {
            return Ok(data.to_vec());
        }

        let decoded = decode_text(data, &self.encoding)?;
        let text = decoded.trim_matches('\0').as_bytes();
        if self.substyle && !self.stylesheet.is_empty() {
            Ok(self.substitute_stylesheet(text))
        } else {
            Ok(text.to_vec())
        }
    }

    fn substitute_stylesheet(&self, text: &[u8]) -> Vec<u8> {
        static MARKER: LazyLock<BytesRegex> =
            LazyLock::new(|| BytesRegex::new(r"\x60[0-9]+\x60").unwrap());
        let mut markers = MARKER.find_iter(text).peekable();
        let mut styled = Vec::with_capacity(text.len());
        let mut end = 0;
        while let Some(marker) = markers.next() {
            styled.extend_from_slice(&text[end..marker.start()]);
            let tag = marker.as_bytes();
            let (start_tag, end_tag) = &self.stylesheet[&tag[1..tag.len() - 1]];
            let next = markers.peek().map_or(text.len(), |next| next.start());
            styled.extend_from_slice(start_tag);
            styled.extend_from_slice(&text[marker.end()..next]);
            styled.extend_from_slice(end_tag);
            end = next;
        }
        styled.extend_from_slice(&text[end..]);
        styled
    }

    fn decode_key_block_info(&self, key_block_info: &[u8]) -> Result<Vec<(u64, u64)>> {
        let mut block_info = key_block_info.to_vec();
        if self.version >= 2.0 {
            if !block_info.starts_with(b"\x02\x00\x00\x00") {
                return Err(Error::format("invalid key block info marker"));
            }
            if block_info.len() < 8 {
                return Err(Error::format("key block info is too short"));
            }
            if self.encrypt & 0x02 != 0 {
                let mut key = block_info[4..8].to_vec();
                key.extend_from_slice(&[0x95, 0x36, 0x00, 0x00]); // Directly use the constant
                key = ripemd128(&key);
                let mut new_block_info = block_info[..8].to_vec();
                new_block_info.extend(fast_decrypt(&block_info[8..], &key));
                block_info = new_block_info;
            }
            let adler2 = BigEndian::read_u32(&block_info[4..8]);
            block_info = zlib_decompress(&block_info[8..])?;
            if adler2 != adler32_slice(&block_info) {
                return Err(Error::format("key block info checksum mismatch"));
            }
        }

        let (byte_format, text_term) = if self.version >= 2.0 {
            (NumberFormat::BH, 1)
        } else {
            (NumberFormat::BB, 0)
        };

        let mut key_block_info_list = Vec::new();
        let mut cursor = Cursor::new(&block_info);

        while cursor.position() < block_info.len() as u64 {
            key_block_info_list.push(self.get_key_compressed_size(
                &byte_format,
                text_term,
                &mut cursor,
            )?);
        }

        Ok(key_block_info_list)
    }

    fn get_key_compressed_size<R: Read + Seek>(
        &self,
        byte_format: &NumberFormat,
        text_term: i64,
        mut cursor: &mut R,
    ) -> std::result::Result<(u64, u64), std::io::Error> {
        // number of entries in current key block
        self.number_format.read(&mut cursor)?;

        let text_head_size = byte_format.read(&mut cursor)? as i64;

        if self.encoding == "UTF-16" {
            cursor.seek(SeekFrom::Current((text_head_size + text_term) * 2))?;
        } else {
            cursor.seek(SeekFrom::Current(text_head_size + text_term))?;
        }
        let text_tail_size = byte_format.read(&mut cursor)? as i64;
        if self.encoding == "UTF-16" {
            cursor.seek(SeekFrom::Current((text_tail_size + text_term) * 2))?;
        } else {
            cursor.seek(SeekFrom::Current(text_tail_size + text_term))?;
        }
        let block_compressed_size = self.number_format.read(&mut cursor)?;
        let block_decompressed_size = self.number_format.read(&mut cursor)?;
        Ok((block_compressed_size, block_decompressed_size))
    }

    fn split_key_block(&self, mut key_block: &[u8]) -> Result<Vec<(u64, Vec<u8>)>> {
        let mut keys = Vec::new();
        let width = if self.encoding == "UTF-16" { 2 } else { 1 };
        while !key_block.is_empty() {
            let key_id = self.number_format.read(&mut key_block)?;
            let key_end = key_block
                .chunks_exact(width)
                .position(|chunk| chunk == &b"\0\0"[..width])
                .ok_or_else(|| Error::format("missing key terminator"))?
                * width;
            let decoded = decode_text(&key_block[..key_end], &self.encoding)?;
            let key = decoded.trim_matches(|c| matches!(c, '\t'..='\r' | ' '));
            keys.push((key_id, key.as_bytes().to_vec()));
            key_block = &key_block[key_end + width..];
        }
        Ok(keys)
    }

    fn decode_block(&self, block_data: &[u8], decompressed_size: u64) -> Result<Vec<u8>> {
        let mut cursor = std::io::Cursor::new(block_data);

        let info = cursor.read_i32::<LittleEndian>()?;
        let compression_method = info & 0xf;
        let encryption_method = (info >> 4) & 0xf;
        let encryption_size = ((info >> 8) & 0xff) as usize;

        let adler32 = cursor.read_u32::<BigEndian>()?;
        let encrypted_key = match &self.encrypted_key {
            Some(key) => key.clone(),
            None => ripemd128(&block_data[4..8]),
        };

        let data = block_data[8..].to_vec();
        let encryption_size = encryption_size.min(data.len());

        let decrypted_block = match encryption_method {
            0 => data,
            1 => {
                let mut block = fast_decrypt(&data[..encryption_size], &encrypted_key);
                block.extend_from_slice(&data[encryption_size..]);
                block
            }
            2 => {
                let mut block = salsa_decrypt(&data[..encryption_size], &encrypted_key);
                block.extend_from_slice(&data[encryption_size..]);
                block
            }
            _ => {
                return Err(Error::unsupported(format!(
                    "encryption method {encryption_method}"
                )))
            }
        };

        if self.version >= 3.0 && adler32 != adler32_slice(&decrypted_block) {
            return Err(Error::format("record block checksum mismatch"));
        }

        let decompressed_block = match compression_method {
            0 => decrypted_block,
            1 => lzo_decompress(&decrypted_block, buffer_len(decompressed_size))?,
            2 => zlib_decompress(&decrypted_block)?,
            _ => {
                return Err(Error::unsupported(format!(
                    "compression method {compression_method}"
                )))
            }
        };

        if self.version < 3.0 && adler32 != adler32_slice(&decompressed_block) {
            return Err(Error::format("record block checksum mismatch"));
        }

        Ok(decompressed_block)
    }
}
