//! passphrase to psk, with the host/library split.
//!
//! the library does no i/o. the host reads the passphrase (pinentry first,
//! then a tty, both bounded by a timeout), confirms it in constant time,
//! derives a key and builds a [`Psk`]; the library only seals and opens.

use hpke::kdf::{Kdf, KdfShake128};
use std::{
    env,
    fs::OpenOptions,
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
const ROUNDS: u32 = 100_000;

/// result of one prompt.
enum Entry {
    /// the entered bytes; empty means autogenerate on encrypt, cancel on
    /// decrypt.
    Pass(Zeroizing<Vec<u8>>),
    /// the user cancelled, timed out or mistyped the confirmation.
    Cancel,
    /// no pinentry and no tty: a non-interactive host has nothing to ask.
    Unavailable,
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
    if let Some(pass) = pinentry(prompt, timeout) {
        return Entry::Pass(pass);
    }
    match tty(prompt, timeout) {
        Some(pass) => Entry::Pass(pass),
        None => Entry::Unavailable,
    }
}

/// ask a pinentry program, if one is installed and answers in time.
fn pinentry(prompt: &str, timeout: Duration) -> Option<Zeroizing<Vec<u8>>> {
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
    pin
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
fn tty(prompt: &str, timeout: Duration) -> Option<Zeroizing<Vec<u8>>> {
    let path = if cfg!(windows) { "CONIN$" } else { "/dev/tty" };
    let mut input = OpenOptions::new().read(true).open(path).ok()?;

    eprint!("{prompt}");
    std::io::stderr().flush().ok()?;

    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        while let Ok(1) = input.read(&mut byte) {
            if byte[0] == b'\n' {
                break;
            }
            line.push(byte[0]);
        }
        let _ = tx.send(line);
    });

    let mut line = Zeroizing::new(rx.recv_timeout(timeout).ok()?);
    while matches!(line.last(), Some(b'\r' | b'\n')) {
        line.pop();
    }
    Some(line)
}

/// length and contents are compared without an early return.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = (a.len() ^ b.len()) as u8;
    for i in 0..a.len().max(b.len()) {
        diff |= a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0);
    }
    std::hint::black_box(diff) == 0
}

/// placeholder kdf: iterated shake128 with a round count standing in for a
/// work factor. use a real memory-hard KDF (argon2id) in production.
fn derive_key(passphrase: &[u8], salt: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    <KdfShake128 as Kdf>::extract_and_expand(passphrase, b"wcp-passphrase-v1", salt, &mut *key)
        .expect("32 bytes is a valid kdf output");
    for i in 0..ROUNDS {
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
    };

    let key = derive_key(&passphrase, SALT);
    // the psk borrows key; key outlives it.
    let psk = Psk::new(&key[..], ID).unwrap();

    let env = seal_psk(&ctx, keys.public(), &psk, b"payload", b"aad").unwrap();
    let plain = open_psk_owned(&ctx, keys.private(), &psk, &env, b"aad").unwrap();
    assert_eq!(&*plain, b"payload");
    println!("sealed {} bytes, opened {} bytes", env.len(), plain.len());

    // psk, key, passphrase and plaintext are all zeroized on drop.
}
