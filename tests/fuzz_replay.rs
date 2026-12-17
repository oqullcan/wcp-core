#![cfg(feature = "std")]

// replay committed fuzz corpus files as named regression cases outside
// libfuzzer. every seed is fed to the public api surface its target exercises.
// a panic in one seed is caught and recorded, so it cannot hide the rest.

use std::fmt::{self, Write as _};
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};

use wcp_core::{Envelope, Error, HEADER_LEN, PrivateKey, PublicKey, TAG_LEN, VERSION, open_capped};

#[cfg(feature = "armor")]
use wcp_core::armor;
#[cfg(feature = "sig")]
use wcp_core::sig;
#[cfg(feature = "text")]
use wcp_core::text;

const TARGETS: &[&str] = &[
    "parse", "open", "envelope", "capped", "keys", "psk", "armor", "text", "sig",
];

const SK_SEED: [u8; 64] = [0x5a; 64];
const CAP: usize = 64;

fn corpus_dir(target: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz")
        .join("corpus")
        .join(target)
}

fn seeds(target: &str) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(corpus_dir(target)) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_file())
        .collect();
    paths.sort();
    paths
}

// parse, metadata and capped open over an arbitrary envelope.
fn replay_envelope(seed: &[u8]) {
    match Envelope::parse(seed) {
        Ok(env) => {
            assert_eq!(env.version(), VERSION, "wire version");
            assert!(env.ct().len() >= TAG_LEN, "ciphertext shorter than tag");

            let meta = env.metadata();
            assert_eq!(meta.version, env.version(), "metadata.version");
            assert_eq!(meta.suite, env.suite(), "metadata.suite");
            assert_eq!(meta.enc_len, env.enc().len(), "metadata.enc_len");
            assert_eq!(meta.ct_len, env.ct().len(), "metadata.ct_len");
            assert_eq!(
                meta.payload_len,
                env.ct().len().saturating_sub(TAG_LEN),
                "metadata.payload_len"
            );
            assert_eq!(
                meta.overhead,
                HEADER_LEN + env.enc().len() + TAG_LEN,
                "metadata.overhead"
            );
            assert_eq!(meta.total, seed.len(), "metadata.total");
            assert_eq!(
                meta.overhead + meta.payload_len,
                meta.total,
                "metadata sizes"
            );
            assert_eq!(env.encode(), seed, "encode roundtrip");
        }
        Err(err) => assert!(
            matches!(err, Error::BadVersion | Error::BadSuite | Error::BadLength),
            "undocumented parse error: {err:?}"
        ),
    }

    let sk = PrivateKey::from_seed(&SK_SEED).expect("fixed test key must parse");
    let _ = open_capped(b"", &sk, seed, b"", CAP);
}

fn replay_keys(seed: &[u8]) {
    if let Ok(pk) = PublicKey::from_bytes(seed) {
        assert_eq!(
            PublicKey::from_bytes(pk.as_bytes()).expect("public key must reparse"),
            pk
        );
    }
    if let Ok(sk) = PrivateKey::from_seed(seed) {
        assert_eq!(
            PrivateKey::from_seed(sk.as_seed())
                .expect("seed must reparse")
                .as_seed(),
            sk.as_seed()
        );
    }
}

fn replay_psk(seed: &[u8]) {
    let split = if seed.is_empty() {
        0
    } else {
        seed[0] as usize % seed.len()
    };
    let (key, id) = seed.split_at(split);
    let _ = wcp_core::Psk::new(key, id);
}

#[cfg(feature = "armor")]
fn replay_armor(seed: &[u8]) {
    let out_len = armor::max_decoded_len(seed.len()).min(4096);
    let mut out = vec![0u8; out_len];
    let _ = armor::dearmor_into(seed, &mut out);
}

#[cfg(feature = "text")]
fn replay_text(seed: &[u8]) {
    let lossy = String::from_utf8_lossy(seed);
    let text = lossy.as_ref();
    let _ = PublicKey::from_text(text);
    let _ = PrivateKey::from_text(text);
    let _ = text::parse_many(text);
    let _ = text::parse_many_at(text);
}

#[cfg(feature = "sig")]
fn replay_sig(seed: &[u8]) {
    let keys = sig::KeyPair::from_seed(&[0x42; 32]).expect("fixed seed must parse");
    let vk = keys.verifying_key();
    let _ = sig::verify(&vk, seed, seed);
    let _ = sig::verify_with_context(&vk, seed, seed, seed);
}

fn active(target: &str) -> bool {
    match target {
        "armor" => cfg!(feature = "armor"),
        "text" => cfg!(feature = "text"),
        "sig" => cfg!(feature = "sig"),
        _ => true,
    }
}

fn replay(target: &str, seed: &[u8]) {
    match target {
        "parse" | "open" | "envelope" | "capped" => replay_envelope(seed),
        "keys" => replay_keys(seed),
        "psk" => replay_psk(seed),
        "armor" => {
            #[cfg(feature = "armor")]
            replay_armor(seed);
        }
        "text" => {
            #[cfg(feature = "text")]
            replay_text(seed);
        }
        "sig" => {
            #[cfg(feature = "sig")]
            replay_sig(seed);
        }
        other => panic!("unknown fuzz target {other:?}"),
    }
}

struct Failure {
    target: &'static str,
    seed: String,
    message: String,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}: {}", self.target, self.seed, self.message)
    }
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_owned()
    }
}

#[test]
fn fuzz_seeds() {
    // keep a seed panic recorded, not printed to stderr.
    let previous_hook = panic::take_hook();
    panic::set_hook(Box::new(|_| {}));

    let mut failures = Vec::new();
    let mut counts = Vec::new();

    for &target in TARGETS {
        let paths = seeds(target);
        counts.push((target, paths.len()));
        for path in paths {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("<invalid name>")
                .to_owned();
            let bytes = match std::fs::read(&path) {
                Ok(bytes) => bytes,
                Err(err) => {
                    failures.push(Failure {
                        target,
                        seed: name,
                        message: format!("read failed: {err}"),
                    });
                    continue;
                }
            };
            match panic::catch_unwind(AssertUnwindSafe(|| replay(target, &bytes))) {
                Ok(()) => {}
                Err(payload) => failures.push(Failure {
                    target,
                    seed: name,
                    message: format!("panicked: {}", panic_message(payload.as_ref())),
                }),
            }
        }
    }

    panic::set_hook(previous_hook);

    let total: usize = counts.iter().map(|(_, n)| *n).sum();
    let mut summary = format!("fuzz seed replay: {total} seed(s)");
    for (target, count) in &counts {
        let gated = if active(target) { "" } else { " (gated off)" };
        let _ = write!(summary, "\n  {target}: {count}{gated}");
    }
    eprintln!("{summary}");

    assert!(total > 0, "no committed fuzz seeds found under fuzz/corpus");

    if !failures.is_empty() {
        let mut report = format!("{} fuzz seed failure(s):", failures.len());
        for failure in &failures {
            report.push_str("\n  ");
            report.push_str(&failure.to_string());
        }
        panic!("{report}");
    }
}
