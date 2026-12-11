//! passphrase to psk, with the host/library split.
//!
//! the library does no i/o. the host reads the passphrase from one source
//! (pinentry, tty, `WCP_PASSPHRASE` or `WCP_PASSPHRASE_FD`), caps its length,
//! derives a key with a bounded work factor and builds a [`Psk`]; the library
//! only seals and opens.

use hpke::kdf::{Kdf, KdfShake128};
use std::{
    env,
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use wcp_core::{KeyPair, Psk, info, open_psk_owned, seal_psk};
use zeroize::Zeroizing;

const ID: &[u8] = b"passphrase-v1";
const SALT: &[u8] = b"example salt: store it next to the envelope";

/// hard cap on any passphrase source, in bytes (1 MiB).
const MAX_LEN: usize = 1 << 20;

/// default kdf work factor (log2 rounds) when encrypting.
const ENCRYPT_WORK: u32 = 18;
/// highest kdf work factor a decrypt accepts.
const DECRYPT_MAX_WORK: u32 = 22;

/// where a passphrase comes from.
enum Source {
    Pinentry,
    Tty,
    Env,
    Fd,
}

impl Source {
    fn read(self, prompt: &str, timeout: Duration) -> Entry {
        match self {
            Source::Env => env_passphrase(),
            Source::Fd => fd_passphrase(),
            Source::Tty => match tty(prompt, timeout) {
                Some(Ok(pass)) => Entry::Pass(pass),
                Some(Err(err)) => Entry::Error(err),
                None => Entry::Unavailable,
            },
            // pinentry first, then the controlling terminal.
            Source::Pinentry => match pinentry(prompt, timeout) {
                Some(Ok(pass)) => Entry::Pass(pass),
                Some(Err(err)) => Entry::Error(err),
                None => Source::Tty.read(prompt, timeout),
            },
        }
    }
}

/// result of one prompt.
enum Entry {
    /// the entered bytes; empty means autogenerate on encrypt, cancel on
    /// decrypt.
    Pass(Zeroizing<Vec<u8>>),
    /// the user cancelled, timed out or mistyped the confirmation.
    Cancel,
    /// no pinentry and no tty: a non-interactive host has nothing to ask.
    Unavailable,
    /// a source was misconfigured or could not be read.
    Error(String),
}

/// ask once, confirm when non-empty, and compare in constant time.
fn read_confirmed(prompt: &str, timeout: Duration) -> Entry {
    let first = match read_passphrase(prompt, timeout) {
        Entry::Pass(first) => first,
        other => return other,
    };
    if first.is_empty() {
        return Entry::Pass(first);
    }
    // env and fd are read once; only typed input needs confirmation.
    if matches!(source(), Ok(Source::Env) | Ok(Source::Fd)) {
        return Entry::Pass(first);
    }
    match read_passphrase("confirm passphrase: ", timeout) {
        Entry::Pass(again) if ct_eq(&first, &again) => Entry::Pass(first),
        Entry::Pass(_) => {
            eprintln!("passphrases do not match");
            Entry::Cancel
        }
        other => other,
    }
}

fn read_passphrase(prompt: &str, timeout: Duration) -> Entry {
    match source() {
        Ok(source) => source.read(prompt, timeout),
        Err(err) => Entry::Error(err),
    }
}

/// pick the source. an interactive host tries pinentry, then tty.
///
/// `WCP_PASSPHRASE` and `WCP_PASSPHRASE_FD` are mutually exclusive.
fn source() -> Result<Source, String> {
    match (
        env::var_os("WCP_PASSPHRASE").is_some(),
        env::var_os("WCP_PASSPHRASE_FD").is_some(),
    ) {
        (true, true) => {
            Err("WCP_PASSPHRASE and WCP_PASSPHRASE_FD are mutually exclusive; set one".to_string())
        }
        (true, false) => Ok(Source::Env),
        (false, true) => Ok(Source::Fd),
        (false, false) => Ok(Source::Pinentry),
    }
}

fn env_passphrase() -> Entry {
    let raw = match env::var("WCP_PASSPHRASE") {
        Ok(raw) => raw,
        Err(_) => return Entry::Error("WCP_PASSPHRASE is not valid unicode".to_string()),
    };
    bounded(Zeroizing::new(raw.into_bytes()))
}

fn fd_passphrase() -> Entry {
    let raw = match env::var("WCP_PASSPHRASE_FD") {
        Ok(raw) => raw,
        Err(_) => return Entry::Error("WCP_PASSPHRASE_FD is not valid unicode".to_string()),
    };
    let fd = match raw.parse::<i32>() {
        Ok(fd) => fd,
        Err(_) => return Entry::Error(format!("WCP_PASSPHRASE_FD is not a number: {raw}")),
    };
    // reopen the descriptor through procfs: no unsafe, no ownership change.
    let file = match File::open(format!("/proc/self/fd/{fd}")) {
        Ok(file) => file,
        Err(err) => return Entry::Error(format!("cannot open fd {fd}: {err}")),
    };
    let mut data = Zeroizing::new(Vec::<u8>::new());
    if let Err(err) = file.take(MAX_LEN as u64 + 1).read_to_end(&mut data) {
        return Entry::Error(format!("cannot read fd {fd}: {err}"));
    }
    bounded(data)
}

/// enforce the cap, then strip one trailing line ending.
fn bounded(data: Zeroizing<Vec<u8>>) -> Entry {
    if data.len() > MAX_LEN {
        return Entry::Error(format!("passphrase exceeds the {MAX_LEN} byte cap"));
    }
    Entry::Pass(trim_eol(data))
}

/// strip one trailing line ending (crlf, lf or a lone cr); never other
/// whitespace.
fn trim_eol(mut data: Zeroizing<Vec<u8>>) -> Zeroizing<Vec<u8>> {
    let len = data.len();
    if data.ends_with(b"\r\n") {
        data.truncate(len - 2);
    } else if data.ends_with(b"\n") || data.ends_with(b"\r") {
        data.truncate(len - 1);
    }
    data
}

/// ask a pinentry program, if one is installed and answers in time.
fn pinentry(prompt: &str, timeout: Duration) -> Option<Result<Zeroizing<Vec<u8>>, String>> {
    let program = env::var("PINENTRY_PROGRAM").unwrap_or_else(|_| "pinentry".to_string());
    let mut child = Command::new(program)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdin = child.stdin.take()?;
    let stdout = child.stdout.take()?;

    // a blocked pipe read cannot be cancelled, so read on a thread and bound
    // the wait on this side.
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = Vec::new();
        while let Ok(n) = reader.read_until(b'\n', &mut line) {
            if n == 0 || tx.send(line).is_err() {
                break;
            }
            line = Vec::new();
        }
    });

    send(&mut stdin, "SETTITLE wcp-core")?;
    send(&mut stdin, &format!("SETPROMPT {prompt}"))?;
    send(&mut stdin, "GETPIN")?;

    let deadline = Instant::now() + timeout;
    let mut pin = None;
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        let line = match rx.recv_timeout(left) {
            Ok(line) => Zeroizing::new(line),
            Err(_) => break,
        };
        let line = line.strip_suffix(b"\n").unwrap_or(&line);
        if let Some(data) = line.strip_prefix(b"D ") {
            pin = Some(unescape(data));
            break;
        }
        if line.starts_with(b"ERR") {
            break;
        }
    }

    let _ = send(&mut stdin, "BYE");
    drop(stdin);
    if pin.is_none() {
        let _ = child.kill();
    }
    let _ = child.wait();
    match pin {
        Some(pin) if pin.len() > MAX_LEN => {
            Some(Err(format!("passphrase exceeds the {MAX_LEN} byte cap")))
        }
        Some(pin) => Some(Ok(trim_eol(pin))),
        None => None,
    }
}

fn send(stdin: &mut impl Write, cmd: &str) -> Option<()> {
    writeln!(stdin, "{cmd}").ok()?;
    stdin.flush().ok()
}

/// pinentry escapes `%`, crlf and non-printable bytes as `%XX`.
fn unescape(data: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(data.len()));
    let mut i = 0;
    while i < data.len() {
        if let Some(byte) = pct(data, i) {
            out.push(byte);
            i += 3;
            continue;
        }
        out.push(data[i]);
        i += 1;
    }
    out
}

fn pct(data: &[u8], i: usize) -> Option<u8> {
    if data.get(i) != Some(&b'%') {
        return None;
    }
    let hi = hex(*data.get(i + 1)?)?;
    let lo = hex(*data.get(i + 2)?)?;
    Some(hi << 4 | lo)
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// fall back to the controlling terminal. a real host also disables echo
/// (termios or console mode); std has no portable way to do that.
fn tty(prompt: &str, timeout: Duration) -> Option<Result<Zeroizing<Vec<u8>>, String>> {
    let path = if cfg!(windows) { "CONIN$" } else { "/dev/tty" };
    let mut input = OpenOptions::new().read(true).open(path).ok()?;

    eprint!("{prompt}");
    std::io::stderr().flush().ok()?;

    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        let mut result = Ok(());
        while let Ok(1) = input.read(&mut byte) {
            if byte[0] == b'\n' {
                break;
            }
            if line.len() == MAX_LEN {
                result = Err(format!("passphrase exceeds the {MAX_LEN} byte cap"));
                break;
            }
            line.push(byte[0]);
        }
        let _ = tx.send((Zeroizing::new(line), result));
    });

    let (line, result) = rx.recv_timeout(timeout).ok()?;
    Some(result.map(|()| trim_eol(line)))
}

/// length and contents are compared without an early return.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = (a.len() ^ b.len()) as u8;
    for i in 0..a.len().max(b.len()) {
        diff |= a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0);
    }
    std::hint::black_box(diff) == 0
}

/// resolve the kdf work factor (log2 rounds) before any kdf work.
///
/// `WCP_KDF_WORK_FACTOR` overrides the encrypt default of 18. an encrypt is
/// clamped to the decrypt maximum of 22; a decrypt above it is an error.
fn work_factor(decrypting: bool) -> Result<u32, String> {
    let requested = match env::var("WCP_KDF_WORK_FACTOR") {
        Ok(raw) => raw
            .parse::<u32>()
            .map_err(|_| format!("WCP_KDF_WORK_FACTOR is not a number: {raw}"))?,
        Err(_) => ENCRYPT_WORK,
    };
    if decrypting && requested > DECRYPT_MAX_WORK {
        return Err(format!(
            "work factor {requested} exceeds the decrypt maximum {DECRYPT_MAX_WORK}"
        ));
    }
    Ok(requested.min(DECRYPT_MAX_WORK))
}

/// placeholder kdf: iterated shake128 with a round count standing in for a
/// work factor. use a real memory-hard KDF (argon2id) in production.
fn derive_key(passphrase: &[u8], salt: &[u8], work: u32) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    <KdfShake128 as Kdf>::extract_and_expand(passphrase, b"wcp-passphrase-v1", salt, &mut *key)
        .expect("32 bytes is a valid kdf output");
    for i in 0..(1u32 << work) {
        let mut next = Zeroizing::new([0u8; 32]);
        <KdfShake128 as Kdf>::extract_and_expand(
            &*key,
            b"wcp-passphrase-v1",
            &i.to_le_bytes(),
            &mut *next,
        )
        .expect("32 bytes is a valid kdf output");
        *key = *next;
    }
    key
}

fn main() {
    let keys = KeyPair::generate();
    // bind the mode and suite in the info prefix.
    let ctx = info(b"wcp-psk-v1:myapp", b"record-1").unwrap();

    let timeout = Duration::from_secs(60);
    let passphrase = match read_confirmed("passphrase: ", timeout) {
        Entry::Pass(pass) if !pass.is_empty() => pass,
        Entry::Pass(_) => {
            eprintln!("empty input: autogenerate on encrypt, cancel on decrypt");
            return;
        }
        Entry::Cancel => {
            eprintln!("cancelled");
            return;
        }
        Entry::Unavailable => {
            eprintln!("no pinentry or tty; using the demo passphrase");
            Zeroizing::new(b"correct horse battery staple".to_vec())
        }
        Entry::Error(err) => {
            eprintln!("{err}");
            return;
        }
    };

    // resolve both bounds before running the kdf.
    let work = match work_factor(false) {
        Ok(work) => work,
        Err(err) => {
            eprintln!("{err}");
            return;
        }
    };
    if let Err(err) = work_factor(true) {
        eprintln!("{err}");
        return;
    }

    let key = derive_key(&passphrase, SALT, work);
    // the psk borrows key; key outlives it.
    let psk = Psk::new(&key[..], ID).unwrap();

    let env = seal_psk(&ctx, keys.public(), &psk, b"payload", b"aad").unwrap();
    let plain = open_psk_owned(&ctx, keys.private(), &psk, &env, b"aad").unwrap();
    assert_eq!(&*plain, b"payload");
    println!(
        "sealed {} bytes, opened {} bytes (work factor {work})",
        env.len(),
        plain.len()
    );

    // psk, key, passphrase and plaintext are all zeroized on drop.
}
