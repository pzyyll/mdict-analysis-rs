mod common;

use common::{block, dictionary_header, dictionary_v1_v2, dictionary_v3, fixture, RecordBlock};
use mdict_analysis::{MDict, MDD, MDX};

#[test]
fn v1_preserves_a_leading_f0_in_lzo_payloads() {
    let definition = [b'x'; 223];
    // LZO1X literal run of 223 bytes followed by the end marker.
    let compressed = [&[0xf0], definition.as_slice(), &[0x11, 0, 0]].concat();
    let contents = dictionary_v1_v2(
        1,
        b"",
        &[(0, b"word")],
        &[RecordBlock {
            data: block(1, &definition, &compressed),
            decoded_len: definition.len(),
        }],
    );
    let dir = tempfile::tempdir().unwrap();
    let path = fixture(&dir, "literal.mdx", &contents);
    let dict = MDict::new(&path, None, None, None);

    assert_eq!(
        dict.items().collect::<Vec<_>>(),
        [(b"word".to_vec(), definition.to_vec())]
    );
}

#[test]
fn v2_without_passcode_matches_the_full_block_marker() {
    use mdict_analysis::pure_salsa20::Salsa20;

    let attributes = b" Encrypted=\"Yes\"";
    let record = b"definition\0";
    let mut contents = dictionary_v1_v2(
        2,
        attributes,
        &[(0, b"wd")],
        &[RecordBlock {
            data: block(0, record, record),
            decoded_len: record.len(),
        }],
    );
    let header_len = dictionary_header(2, attributes).len();
    let numbers = &mut contents[header_len..header_len + 5 * 8];
    let mut salsa = Salsa20::new(Some(&[7; 16]), Some(&[0; 8]), 8);
    numbers.copy_from_slice(&salsa.encrypt_bytes(numbers));
    let dir = tempfile::tempdir().unwrap();
    let path = fixture(&dir, "encrypted.mdx", &contents);
    let dict = MDict::new(&path, None, None, None);

    assert_eq!(
        dict.items().collect::<Vec<_>>(),
        [(b"wd".to_vec(), b"definition".to_vec())]
    );
}

#[test]
fn v3_yields_later_records_after_skipping_a_damaged_block() {
    let contents = dictionary_v3(
        b"",
        &[(0, b"first"), (6, b"last")],
        &[(b"FIRST\0", false), (b"SKIP\0", true), (b"LAST\0", false)],
    );
    let dir = tempfile::tempdir().unwrap();
    let path = fixture(&dir, "damaged.mdx", &contents);
    let dict = MDict::new(&path, None, None, None);

    assert_eq!(
        dict.items().collect::<Vec<_>>(),
        [
            (b"first".to_vec(), b"FIRST".to_vec()),
            (b"last".to_vec(), b"LAST".to_vec())
        ],
    );
}

#[test]
fn v2_record_offset_at_four_gib_does_not_alias_the_start() {
    let record = b"unreferenced\0";
    let contents = dictionary_v1_v2(
        2,
        b"",
        &[(1 << 32, b"word")],
        &[RecordBlock {
            data: block(0, record, record),
            decoded_len: record.len(),
        }],
    );
    let dir = tempfile::tempdir().unwrap();
    let path = fixture(&dir, "offset.mdx", &contents);
    let dict = MDict::new(&path, None, None, None);

    assert_eq!(dict.keys().collect::<Vec<_>>(), [b"word".to_vec()]);
    assert_eq!(dict.items().next(), None);
}

#[test]
fn record_end_past_the_block_is_clamped_like_a_python_slice() {
    let contents = dictionary_v3(
        b"",
        &[(0, b"first"), (7, b"last")],
        &[(b"FIRST\0", false), (b"\0LAST\0", false)],
    );
    let dir = tempfile::tempdir().unwrap();
    let path = fixture(&dir, "padding.mdx", &contents);
    let dict = MDict::new(&path, None, None, None);

    assert_eq!(
        dict.items().collect::<Vec<_>>(),
        [
            (b"first".to_vec(), b"FIRST".to_vec()),
            (b"last".to_vec(), b"LAST".to_vec())
        ],
    );
}

#[test]
fn multiline_header_and_stylesheet_keep_embedded_line_endings() {
    let contents = dictionary_v3(
        b" Title=\"first\nsecond\" StyleSheet=\"1\r\n<b>\r\n</b>\"",
        &[(0, b"word")],
        &[(b"42 `1`value\r\n\0", false)],
    );
    let dir = tempfile::tempdir().unwrap();
    let path = fixture(&dir, "styled.mdx", &contents);
    let dict = MDict::new(&path, None, None, Some(true));

    assert_eq!(dict.header().get("Title").unwrap(), "first\nsecond");
    assert_eq!(dict.items().next().unwrap().1, b"42 <b>value\r\n</b>");
}

#[test]
fn text_decode_discards_malformed_bytes_but_keeps_unicode_whitespace_and_replacement_characters() {
    let key = " \u{a0}word\u{a0}\x0b";
    let record = b"A\xffB\xef\xbf\xbd\0";
    let contents = dictionary_v3(b"", &[(0, key.as_bytes())], &[(record, false)]);
    let dir = tempfile::tempdir().unwrap();
    let path = fixture(&dir, "encoding.mdx", &contents);
    let dict = MDict::new(&path, None, None, None);

    assert_eq!(
        dict.items().next(),
        Some((
            "\u{a0}word\u{a0}".as_bytes().to_vec(),
            "AB\u{fffd}".as_bytes().to_vec()
        )),
    );
}

#[test]
fn mdx_exposes_length_iteration_exact_header_bytes_and_encoding_override() {
    let record = b"A\x80\xff\0";
    let contents = dictionary_v1_v2(
        2,
        b" Title=\"\xff &amp; text\"",
        &[(0, b"word")],
        &[RecordBlock {
            data: block(0, record, record),
            decoded_len: record.len(),
        }],
    );
    let dir = tempfile::tempdir().unwrap();
    let path = fixture(&dir, "dictionary.data", &contents);
    let dict = MDX::new(&path, Some("latin_1"), false, None);

    assert_eq!(dict.len(), 1);
    assert!(!dict.is_empty());
    assert_eq!((&dict).into_iter().collect::<Vec<_>>(), [b"word".to_vec()]);
    assert_eq!(
        dict.header_bytes().get(b"Title".as_slice()).unwrap(),
        b"\xff & text"
    );
    assert_eq!(dict.items().next().unwrap().1, "A\u{80}ÿ".as_bytes());
}

#[test]
fn mdd_reads_binary_resources_independent_of_filename_case() {
    let raw = b"\0\xff\0";
    let contents = dictionary_v3(b"", &[(0, b"\\image.png")], &[(raw, false)]);
    let dir = tempfile::tempdir().unwrap();
    let path = fixture(&dir, "resource.MDD", &contents);
    let typed = MDD::new(&path, None);
    let generic = MDict::new(&path, None, None, None);

    assert_eq!((&typed).into_iter().next().unwrap(), b"\\image.png");
    assert_eq!(typed.items().next().unwrap().1, raw);
    assert_eq!(generic.items().next().unwrap().1, raw);
}
