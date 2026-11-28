# mdict-analysis-rs

Read and extract MDict dictionary (`.mdx`) and resource (`.mdd`) files for engines v1, v2, and v3. This project ports [mdict-analysis at `927f91a`](https://bitbucket.org/xwang/mdict-analysis/src/927f91a5746b5de763aeffb54919647634e8099a/).

## Command line

```sh
cargo run --locked -- dictionary.mdx
cargo run --locked -- -x -s -d data dictionary.mdx
```

The first command reports the entry count and header fields. The second exports `dictionary.txt`, `dictionary_style.txt` if present, and resources from `dictionary.mdd`, `dictionary.1.mdd`, and subsequent files. The search stops at the first missing companion file. You can also open an MDD file directly.

| Option | Effect |
| --- | --- |
| `-x`, `--extract` | Export dictionary entries, the stylesheet, and resource files. |
| `-s`, `--substyle` | Apply the stylesheet to the exported entries. |
| `-d`, `--datafolder` | Set the resource directory. The default is `data` next to the input file. |
| `-e`, `--encoding` | Set the MDX text encoding. Engine v3 always uses UTF-8. |
| `-p`, `--passcode` | Supply a hexadecimal registration code and a user ID as `REGCODE,USERID`. |

Omit the input path to select a file in a desktop file dialog and extract it. On Linux, the file dialog uses the desktop portal. Resource paths cannot point outside the output directory.

## Rust library

```rust
use mdict_analysis::{MDD, MDX};

let mdx = MDX::new("dictionary.mdx", None, false, None);
println!("{} entries", mdx.len());
for key in &mdx {
    println!("{}", String::from_utf8_lossy(&key));
}

let mdd = MDD::new("dictionary.mdd", None);
for (filename, data) in mdd.items() {
    println!("{:?}: {} bytes", filename, data.len());
}
```

Use `items()` to read records in key order. MDX records use UTF-8. MDD records keep their original bytes. Use `header_bytes()` to read header values without conversion. `readmdict::MDict::new` still selects the file type from its extension.

Use `try_new` for a fallible open: `MDX::try_new(path, encoding, substyle, passcode)` and `MDD::try_new(path, passcode)` return `Result<_, mdict_analysis::Error>` instead of panicking, and `MDict::try_new` selects the file type from the extension. `new` keeps its panicking signature.

`lookup` returns the record for an exact key:

```rust
let entry = mdx.lookup("ask")?;
// Result<Option<(Vec<u8>, Vec<u8>)>>
```

Keys are compared as UTF-8 bytes, so the key must use the same form the dictionary stores; an MDD resource keeps its backslash-separated path. A lookup scans the key list, so its cost grows with the entry count.

Use `default-features = false` to build the library without the command-line tool and file dialog. The encoding override supports MDict text encodings and the labels supported by `encoding_rs`, not all Python codecs.
