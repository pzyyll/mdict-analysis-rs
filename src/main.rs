use std::{
    ffi::OsString,
    fs::{self, File},
    io::{self, BufWriter, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

use cap_std::{ambient_authority, fs::Dir};
use clap::Parser;
use mdict_analysis::{MDict, Passcode, MDD, MDX};

#[derive(Clone)]
struct Registration {
    code: Vec<u8>,
    user_id: String,
}

impl Registration {
    fn parse(value: &str) -> Result<Self, &'static str> {
        let (code, user_id) = value
            .split_once(',')
            .filter(|(_, id)| !id.contains(','))
            .ok_or("Passcode must be regcode,userid")?;
        let code =
            hex::decode(code).map_err(|_| "Registration code must be a hexadecimal string")?;
        Ok(Self {
            code,
            user_id: user_id.to_owned(),
        })
    }

    fn as_passcode(&self) -> Passcode<'_> {
        (&self.code, self.user_id.as_bytes())
    }
}

#[derive(Parser)]
#[command(
    name = "mdict-analysis",
    about = "Read and extract MDict dictionaries and resources"
)]
struct Args {
    /// Extract text, stylesheet, and resource files.
    #[arg(short = 'x', long)]
    extract: bool,

    /// Apply stylesheet tags to dictionary records.
    #[arg(short, long)]
    substyle: bool,

    /// Directory for extracted resources, relative to the input file by default.
    #[arg(short, long, default_value = "data")]
    datafolder: PathBuf,

    /// Override the MDX text encoding.
    #[arg(short, long)]
    encoding: Option<String>,

    /// Registration code and user ID, separated by a comma.
    #[arg(short, long, value_parser = Registration::parse, value_name = "REGCODE,USERID")]
    passcode: Option<Registration>,

    /// MDX or MDD file. Omit it to select a file and extract it.
    filename: Option<PathBuf>,
}

fn main() -> ExitCode {
    if let Err(error) = run(Args::parse()) {
        eprintln!("mdict-analysis: {error}");
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn run(args: Args) -> io::Result<()> {
    let missing_filename = args.filename.is_none();
    let path = match args.filename {
        Some(path) => path,
        None => match select_file()? {
            Some(path) => path,
            None => return Ok(()),
        },
    };
    if !path.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("File not found: {}", path.display()),
        ));
    }

    let extension = path.extension().unwrap_or_default();
    let is_mdx = extension.eq_ignore_ascii_case("mdx");
    if !is_mdx && !extension.eq_ignore_ascii_case("mdd") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected an MDX or MDD file",
        ));
    }
    let passcode = args.passcode.as_ref().map(Registration::as_passcode);
    let mdx = is_mdx.then(|| MDX::new(&path, args.encoding.as_deref(), args.substyle, passcode));
    if let Some(dict) = &mdx {
        print_info(&path, dict);
    }

    let mut archives = Vec::new();
    for index in 0.. {
        let candidate = if !is_mdx && index == 0 {
            path.clone()
        } else {
            let suffix = if index == 0 {
                ".mdd".to_owned()
            } else {
                format!(".{index}.mdd")
            };
            with_stem_suffix(&path, &suffix)
        };
        if !candidate.try_exists()? {
            break;
        }
        let archive = MDD::new(&candidate, passcode);
        print_info(&candidate, &archive);
        archives.push(archive);
    }

    if args.extract || missing_filename {
        if let Some(dict) = &mdx {
            extract_glossary(&path, dict)?;
        }
        if !archives.is_empty() {
            let root = path
                .parent()
                .unwrap_or_else(|| Path::new(""))
                .join(args.datafolder);
            fs::create_dir_all(&root)?;
            let root = Dir::open_ambient_dir(&root, ambient_authority())?;
            for archive in archives {
                extract_resources(&root, &archive)?;
            }
        }
    }

    Ok(())
}

fn select_file() -> io::Result<Option<PathBuf>> {
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "windows",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        Ok(rfd::FileDialog::new()
            .add_filter("MDict files", &["mdx", "mdd"])
            .pick_file())
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "windows",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    )))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "No file picker on this platform. Specify a filename.",
        ))
    }
}

fn with_stem_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = OsString::from(path.file_stem().expect("Missing file stem"));
    name.push(suffix);
    path.with_file_name(name)
}

fn print_info(path: &Path, dict: &MDict) {
    println!("======== {} ========", path.display());
    println!("  Number of Entries : {}", dict.len());
    let mut fields: Vec<_> = dict.header().iter().collect();
    fields.sort_unstable_by(|a, b| a.0.cmp(b.0));
    for (key, value) in fields {
        println!("  {key} : {value}");
    }
}

fn extract_glossary(path: &Path, dict: &MDX) -> io::Result<()> {
    let mut file = BufWriter::new(File::create(path.with_extension("txt"))?);
    for (key, value) in dict.items() {
        file.write_all(&key)?;
        file.write_all(b"\r\n")?;
        file.write_all(&value)?;
        if !value.ends_with(b"\n") {
            file.write_all(b"\r\n")?;
        }
        file.write_all(b"</>\r\n")?;
    }
    file.flush()?;

    let mut lines = dict.stylesheet_lines();
    if let Some(first) = lines.next() {
        let mut file = BufWriter::new(File::create(with_stem_suffix(path, "_style.txt"))?);
        file.write_all(first)?;
        for line in lines {
            file.write_all(b"\r\n")?;
            file.write_all(line)?;
        }
        file.flush()?;
    }
    Ok(())
}

fn extract_resources(root: &Dir, archive: &MDD) -> io::Result<()> {
    for (key, data) in archive.items() {
        let name = std::str::from_utf8(&key).map_err(io::Error::other)?;
        let relative = name.strip_prefix(['\\', '/']).unwrap_or(name);
        let mut path = PathBuf::new();
        for part in relative.split(['\\', '/']) {
            if part.is_empty() || matches!(part, "." | "..") || part.contains([':', '\0']) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Invalid resource path: {name:?}"),
                ));
            }
            path.push(part);
        }
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            root.create_dir_all(parent)?;
        }
        root.create(path)?.write_all(&data)?;
    }
    Ok(())
}
