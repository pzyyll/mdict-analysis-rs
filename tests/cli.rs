#![cfg(feature = "cli")]

mod common;

use std::{fs, process::Command};

use common::{block, dictionary_v1_v2, dictionary_v3, fixture, RecordBlock};

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_mdict-analysis"))
}

#[test]
fn extracts_glossary_stylesheet_and_numbered_companions() {
    let dir = tempfile::tempdir().unwrap();
    let definition = b"42 `1`entry\xff\0";
    let dictionary = dictionary_v1_v2(
        2,
        b" StyleSheet=\"1\r\n<b>\r\n</b>\"",
        &[(0, b"word")],
        &[RecordBlock {
            data: block(0, definition, definition),
            decoded_len: definition.len(),
        }],
    );
    let mdx = fixture(&dir, "alpha.demo.mdx", &dictionary);
    for (filename, key, payload) in [
        (
            "alpha.demo.mdd",
            b"\\images\\first.png".as_slice(),
            b"\0\xff".as_slice(),
        ),
        ("alpha.demo.1.mdd", b"\\second.ogg", b"sound"),
        ("alpha.demo.3.mdd", b"\\after-gap.ogg", b"no"),
    ] {
        fixture(
            &dir,
            filename,
            &dictionary_v3(b"", &[(0, key)], &[(payload, false)]),
        );
    }

    let output = cli()
        .args(["-xs", "-e", "latin_1", "--datafolder", "resources"])
        .arg(&mdx)
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Number of Entries : 1"));
    assert!(stdout.contains("alpha.demo.1.mdd"));
    let out = dir.path();
    assert_eq!(
        fs::read(out.join("alpha.demo.txt")).unwrap(),
        b"word\r\n42 <b>entry\xc3\xbf</b>\r\n</>\r\n"
    );
    assert_eq!(
        fs::read(out.join("alpha.demo_style.txt")).unwrap(),
        b"1\r\n<b>\r\n</b>"
    );
    assert_eq!(
        fs::read(out.join("resources/images/first.png")).unwrap(),
        b"\0\xff"
    );
    assert_eq!(
        fs::read(out.join("resources/second.ogg")).unwrap(),
        b"sound"
    );
    assert!(!out.join("resources/after-gap.ogg").exists());
}

#[test]
fn reads_a_registered_dictionary_in_info_only_mode() {
    let dir = tempfile::tempdir().unwrap();
    let source = include_bytes!("test_regcode.mdx");
    let mut cmd = cli();
    let path = fixture(&dir, "registered.MDX", source);
    let output = cmd
        .args([
            "--passcode",
            "366BC489F522542A8976ED39060E7D87,pzyyll@gmail.com",
        ])
        .arg(&path)
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("Number of Entries : 14"));
    assert!(!path.with_extension("txt").exists());
}

#[test]
fn rejects_resource_names_that_escape_the_export_directory() {
    let dir = tempfile::tempdir().unwrap();
    let contents = dictionary_v3(b"", &[(0, b"\\..\\outside.bin")], &[(b"data", false)]);
    let archive = fixture(&dir, "resource.mdd", &contents);

    let output = cli().arg("--extract").arg(archive).output().unwrap();

    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Invalid resource path"));
    assert!(!dir.path().join("outside.bin").exists());
}
