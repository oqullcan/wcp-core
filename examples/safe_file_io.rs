//! safe file io for sealed envelopes.
//!
//! seal first, then touch the filesystem. the envelope is written to a freshly
//! created temp file in the same directory, synced, then put in place:
//!
//! - default (no-clobber): hard-link the temp file to the output. linking is
//!   atomic and fails if the output already exists, on unix and on
//!   windows/ntfs. the temp name is removed afterwards.
//! - `force`: rename the temp file over the output. rename replaces the
//!   target atomically on unix; on windows it is replace-semantics as well.
//!
//! the temp file is always opened with create_new (O_EXCL / CREATE_NEW), so a
//! pre-existing symlink at the temp path is never followed. a stale regular
//! temp file is removed and another suffix is tried; a symlink is refused.
//!
//! after linking or renaming, the parent directory is fsynced on unix so the
//! new entry is durable. windows has no directory fsync through std: the file
//! data is synced, the directory update is left to the filesystem.
//!
//! permissions: on unix the file is created 0600 (owner read/write). on
//! windows that mode is advisory only; the file inherits the directory ACLs,
//! so protect the directory and the key file yourself.
//!
//! same-file guard: refuses to write over the input or key. on unix it
//! compares dev/ino, which catches hard links and different paths to one
//! inode. elsewhere it falls back to canonicalized path comparison, which is
//! weaker: hard links, case aliases or reparse points may go undetected. if a
//! guard path cannot be inspected, `force` is refused.
//!
//! not guaranteed: plaintext confidentiality before sealing, metadata hiding,
//! protection from another process with write access to the directory, or
//! durability on filesystems that ignore fsync. the no-clobber path needs
//! hard-link support; use `force` or another directory where it is missing.
//!
//! run: cargo run --example safe_file_io

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process;

use wcp_core::{KeyPair, info, open, seal};

// how many temp suffixes to try before giving up.
const MAX_TEMP_ATTEMPTS: u32 = 16;

fn main() -> io::Result<()> {
    let dir = env::temp_dir();
    let tag = format!("wcp-safe-file-io-{}", process::id());
    let key_path = dir.join(format!("{tag}.key"));
    let in_path = dir.join(format!("{tag}.in"));
    let out_path = dir.join(format!("{tag}.env"));

    // start clean so reruns are deterministic.
    let _ = fs::remove_file(&out_path);
    for attempt in 0..MAX_TEMP_ATTEMPTS {
        let _ = fs::remove_file(temp_path(&out_path, attempt));
    }

    // demo only: a real key file is secret and needs its own protection.
    fs::write(&key_path, b"demo public key")?;
    fs::write(&in_path, b"demo payload")?;

    let result = run(&key_path, &in_path, &out_path);

    // leave the temp tree tidy, even on failure.
    let mut paths = vec![key_path.clone(), in_path.clone(), out_path.clone()];
    paths.extend((0..MAX_TEMP_ATTEMPTS).map(|attempt| temp_path(&out_path, attempt)));
    for path in &paths {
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

    // first write: no-clobber succeeds because the output is new.
    write_envelope(out_path, &envelope, false, &[key_path, in_path])?;
    let saved = fs::read(out_path)?;

    // second write without force must fail and leave the output untouched.
    let refused = write_envelope(out_path, b"other", false, &[key_path, in_path]);
    println!("no-clobber write: {:?}", refused.as_ref().err());
    assert_eq!(fs::read(out_path)?, saved, "failed write changed output");

    // force replaces the output atomically through a temp file.
    write_envelope(out_path, &envelope, true, &[key_path, in_path])?;

    // the guard refuses to write over the key file. unix uses dev/ino,
    // other platforms compare canonicalized paths.
    let same = write_envelope(key_path, b"boom", true, &[key_path]);
    println!("same-file guard: {:?}", same.as_ref().err());
    assert!(same.is_err());
    assert_eq!(fs::read(key_path)?, b"demo public key");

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
    check_not_same(out, guards, force)?;

    // always create_new: a pre-existing symlink at the temp path is refused.
    let (tmp, mut file) = create_temp(out)?;

    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = written {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }

    // put it in place. hard_link is the atomic no-clobber step; rename
    // replaces for force.
    let placed = if force {
        fs::rename(&tmp, out)
    } else {
        fs::hard_link(&tmp, out)
    };
    if let Err(err) = placed {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if !force {
        // the output now holds the data; the temp name is just an extra link.
        let _ = fs::remove_file(&tmp);
    }

    // make the directory entry durable where std can do it.
    sync_parent(out)?;
    Ok(())
}

fn create_temp(out: &Path) -> io::Result<(PathBuf, fs::File)> {
    for attempt in 0..MAX_TEMP_ATTEMPTS {
        let path = temp_path(out, attempt);
        match open_temp(&path) {
            Ok(file) => return Ok((path, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                match fs::symlink_metadata(&path) {
                    // never reuse or remove a symlink: refuse loudly.
                    Ok(md) if md.file_type().is_symlink() => {
                        return Err(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            format!("refusing symlinked temp path: {}", path.display()),
                        ));
                    }
                    // a stale regular temp file: remove only a regular file
                    // (never a symlink) and try the next suffix.
                    Ok(md) if md.is_file() => {
                        fs::remove_file(&path)?;
                    }
                    Ok(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            format!("temp path is not a regular file: {}", path.display()),
                        ));
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => return Err(err),
                }
            }
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not create a unique temp file",
    ))
}

fn open_temp(path: &Path) -> io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn check_not_same(out: &Path, guards: &[&Path], force: bool) -> io::Result<()> {
    for guard in guards {
        match same_file(out, guard) {
            Ok(true) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("refusing to overwrite {}", guard.display()),
                ));
            }
            Ok(false) => {}
            // a guard we cannot inspect is unsafe for force; the no-clobber
            // path cannot replace an existing output anyway.
            Err(err) if force => {
                return Err(io::Error::new(
                    err.kind(),
                    format!("cannot inspect {}: {err}", guard.display()),
                ));
            }
            Err(_) => {}
        }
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

// weaker than dev/ino: compares resolved paths, not file identity.
#[cfg(not(unix))]
fn same_file(a: &Path, b: &Path) -> io::Result<bool> {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => Ok(ca == cb),
        (Err(err), _) | (_, Err(err)) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        (Err(err), _) | (_, Err(err)) => Err(err),
    }
}

fn sync_parent(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let parent = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        fs::File::open(parent)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        // windows: std has no directory fsync; rename is replace-semantics
        // and the directory update is left to the filesystem.
        let _ = path;
    }
    Ok(())
}

fn temp_path(out: &Path, attempt: u32) -> PathBuf {
    let name = out
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "out".to_string());
    out.with_file_name(format!(".{name}.tmp.{}.{attempt}", process::id()))
}
