mod common;

use common::{block, dictionary_v1_v2, dictionary_v3, fixture, RecordBlock};
use mdict_analysis::{Error, MDict, MDX};

#[test]
fn lookup_returns_the_same_record_as_iteration() {
    let dictionary = MDict::new(r"tests/demov2.mdx", None, None, None);
    let (key, record) = dictionary.items().next().expect("no entries");
    let (found_key, found_record) = dictionary
        .lookup_bytes(&key)
        .expect("lookup failed")
        .expect("key not found");
    assert_eq!(found_key, key);
    assert_eq!(found_record, record);
}

#[test]
fn lookup_finds_every_key_in_order() {
    let dictionary = MDict::new(r"tests/demov2.mdx", None, None, None);
    for (key, record) in dictionary.items() {
        let found = dictionary
            .lookup_bytes(&key)
            .expect("lookup failed")
            .expect("key not found");
        assert_eq!(found.1, record);
    }
}

#[test]
fn lookup_returns_none_for_an_unknown_key() {
    let dictionary = MDict::new(r"tests/demov2.mdx", None, None, None);
    assert!(dictionary.lookup("no-such-entry").unwrap().is_none());
}

#[test]
fn lookup_reads_mdd_resources() {
    let archive = MDict::new(r"tests/demov2.mdd", None, None, None);
    let (key, data) = archive.items().next().expect("no resources");
    let found = archive
        .lookup_bytes(&key)
        .expect("lookup failed")
        .expect("resource not found");
    assert_eq!(found.1, data);
}

#[test]
fn lookup_matches_iteration_for_engine_v3() {
    let dictionary = MDict::new(r"tests/test.mdx", None, None, None);
    let entries: Vec<_> = dictionary.items().collect();
    assert!(!entries.is_empty(), "the fixture has no entries");
    for (key, record) in entries {
        let found = dictionary
            .lookup_bytes(&key)
            .expect("lookup failed")
            .expect("key not found");
        assert_eq!(found.1, record, "key {:?}", String::from_utf8_lossy(&key));
    }
}

#[test]
fn lookup_reads_a_key_from_a_later_record_block() {
    let first = b"first definition\0";
    let second = b"second definition\0";
    let contents = dictionary_v1_v2(
        2,
        b"",
        &[(0, b"alpha"), (first.len() as u64, b"beta")],
        &[
            RecordBlock {
                data: block(0, first, first),
                decoded_len: first.len(),
            },
            RecordBlock {
                data: block(0, second, second),
                decoded_len: second.len(),
            },
        ],
    );
    let dir = tempfile::tempdir().unwrap();
    let path = fixture(&dir, "two-blocks.mdx", &contents);
    let dictionary = MDict::new(&path, None, None, None);

    let found = dictionary.lookup("beta").unwrap().expect("beta not found");
    assert_eq!(found.1, b"second definition");
}

#[test]
fn lookup_reads_a_key_from_a_later_v3_block() {
    let contents = dictionary_v3(
        b"",
        &[(0, b"alpha"), (6, b"beta")],
        &[(b"ALPHA\0", false), (b"BETA\0", false)],
    );
    let dir = tempfile::tempdir().unwrap();
    let path = fixture(&dir, "two-blocks-v3.mdx", &contents);
    let dictionary = MDict::new(&path, None, None, None);

    let found = dictionary.lookup("beta").unwrap().expect("beta not found");
    assert_eq!(found.1, b"BETA");
}

#[test]
fn try_new_opens_a_valid_dictionary() {
    let dictionary = MDict::try_new(r"tests/demov2.mdx", None, None, None).expect("open");
    assert_eq!(dictionary.len(), 7);
}

#[test]
fn try_new_reports_a_missing_file() {
    let result = MDX::try_new(r"tests/does-not-exist.mdx", None, false, None);
    assert!(matches!(
        result,
        Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound
    ));
}

#[test]
fn try_new_rejects_an_unknown_extension() {
    let result = MDict::try_new(r"tests/demov2.txt", None, None, None);
    assert!(matches!(result, Err(Error::Unsupported(_))));
}

#[test]
fn try_new_reports_a_corrupt_file() {
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("broken.mdx");
    std::fs::write(&path, b"not an mdict file").expect("write fixture");
    let result = MDX::try_new(&path, None, false, None);
    assert!(matches!(result, Err(Error::Format(_))));
}
