//! safe file io for sealed envelopes.
//!
//! seal first, then touch the filesystem. write to a temp file in the same
//! directory, sync it, and rename it into place. the default open is
//! no-clobber (O_EXCL); `force` truncates instead. on unix the file is 0600
//! and a dev/ino check refuses to overwrite the input or key file.
//!
//! run: cargo run --example safe_file_io

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process;

use wcp_core::{KeyPair, info, open, seal};

fn main() -> io::Result<()> {
    let dir = env::temp_dir();
    let tag = format!("wcp-safe-file-io-{}", process::id());
    let key_path = dir.join(format!("{tag}.key"));
    let in_path = dir.join(format!("{tag}.in"));
    let out_path = dir.join(format!("{tag}.env"));

    // start clean so reruns are deterministic.
    let _ = fs::remove_file(&out_path);
    let _ = fs::remove_file(temp_path(&out_path));

    // demo only: a real key file is secret and needs its own protection.
    fs::write(&key_path, b"demo public key")?;
    fs::write(&in_path, b"demo payload")?;

    let result = run(&key_path, &in_path, &out_path);

    // leave the temp tree tidy, even on failure.
    let tmp_path = temp_path(&out_path);
    for path in [&key_path, &in_path, &out_path, &tmp_path] {
        let _ = fs::remove_file(path);
    }

    result
}

fn run(key_path: &Path, in_path: &Path, out_path: &Path) -> io::Result<()> {
    // demo only: fixed ikm, never use this for real keys.
    let keys = KeyPair::from_ikm(&[0x42; 32]).map_err(io::Error::other)?;
    let ctx = info(b"myapp/files", b"record-1").map_err(io::Error::other)?;

    let payload = fs::read(in_path)?;

    // seal first: on failure no file has been opened or truncated.
    let envelope = seal(&ctx, keys.public(), &payload, b"version=1").map_err(io::Error::other)?;

    // first write: the no-clobber open succeeds because the output is new.
    write_envelope(out_path, &envelope, false, &[key_path, in_path])?;
    let saved = fs::read(out_path)?;

    // second write without force must fail and leave the output untouched.
    let refused = write_envelope(out_path, b"other", false, &[key_path, in_path]);
    println!("no-clobber write: {:?}", refused.as_ref().err());
    assert_eq!(fs::read(out_path)?, saved, "failed write changed output");

    // force replaces the output atomically through a temp file.
    write_envelope(out_path, &envelope, true, &[key_path, in_path])?;

    // unix only: the dev/ino guard refuses to write over the key file.
    #[cfg(unix)]
    {
        let same = write_envelope(key_path, b"boom", true, &[key_path]);
        println!("same-file guard: {:?}", same.as_ref().err());
        assert!(same.is_err());
        assert_eq!(fs::read(key_path)?, b"demo public key");
    }

    // read the envelope back and open it.
    let bytes = fs::read(out_path)?;
    let plain = open(&ctx, keys.private(), &bytes, b"version=1").map_err(io::Error::other)?;
    assert_eq!(plain, payload);

    println!("wrote {} bytes to {}", bytes.len(), out_path.display());
    Ok(())
}

fn write_envelope(out: &Path, bytes: &[u8], force: bool, guards: &[&Path]) -> io::Result<()> {
    // no mkdir: a missing parent is an error for the caller to handle.
    if let Some(parent) = out.parent()
        && !parent.as_os_str().is_empty()
        && !parent.is_dir()
    {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("missing parent: {}", parent.display()),
        ));
    }

    // never overwrite the input or the key.
    check_not_same(out, guards)?;

    // no-clobber by default; force opts into replacing.
    if !force && out.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("output exists: {}", out.display()),
        ));
    }

    let tmp = temp_path(out);
    let mut opts = OpenOptions::new();
    opts.write(true);
    if force {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let written = opts.open(&tmp).and_then(|mut file| {
        file.write_all(bytes)?;
        file.sync_all()
    });
    if let Err(err) = written {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }

    // rename replaces the output atomically on unix.
    if let Err(err) = fs::rename(&tmp, out) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

fn check_not_same(out: &Path, guards: &[&Path]) -> io::Result<()> {
    #[cfg(unix)]
    {
        for guard in guards {
            if same_file(out, guard)? {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("refusing to overwrite {}", guard.display()),
                ));
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (out, guards);
        eprintln!("note: same-file check uses dev/ino and is unix-only; skipped");
    }
    Ok(())
}

#[cfg(unix)]
fn same_file(a: &Path, b: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;

    let (Some(ma), Some(mb)) = (meta(a)?, meta(b)?) else {
        return Ok(false);
    };
    Ok(ma.dev() == mb.dev() && ma.ino() == mb.ino())
}

#[cfg(unix)]
fn meta(path: &Path) -> io::Result<Option<std::fs::Metadata>> {
    match fs::metadata(path) {
        Ok(md) => Ok(Some(md)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

fn temp_path(out: &Path) -> PathBuf {
    let name = out
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "out".to_string());
    out.with_file_name(format!(".{name}.tmp.{}", process::id()))
}
