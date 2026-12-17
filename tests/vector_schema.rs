#![cfg(feature = "std")]

// machine-check the shape of the committed text vectors in tests/data/, so a
// truncated field or an unknown key cannot slip past the value tests.

mod support;

use support::field;

// the hash manifest sits beside the suite it covers and cannot hash itself.
const HASH_MANIFEST: &str = "SUITE.sha256";
// the only suite member stored outside tests/data/.
const UPSTREAM_JSON: &str = "pq-mlkem768-hkdfsha256-aes128gcm.json";

// every file in tests/data/ must be consumed by a known check or explicitly
// listed as unhandled, so a new vector file cannot be silently ignored.
const HANDLED: &[(&str, &str)] = &[
    (
        "SUITE.md",
        "tests/vector_schema.rs (suite_manifest_names_every_data_file)",
    ),
    (
        "SUITE.sha256",
        "tests/vector_schema.rs (suite_hashes_match)",
    ),
    ("env.txt", "env_vector_schema"),
    ("psk.txt", "psk_vector_schema"),
    ("kat-base.txt", "tests/kat.rs"),
    ("negative.txt", "tests/corpus.rs"),
];
const UNHANDLED: &[&str] = &[];

// sorted basenames of every file in tests/data/.
fn data_files() -> Vec<String> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data");
    let mut found: Vec<String> = std::fs::read_dir(dir)
        .expect("tests/data is readable")
        .map(|entry| {
            entry
                .expect("readable dir entry")
                .file_name()
                .into_string()
                .expect("utf-8 file name")
        })
        .collect();
    found.sort();
    found
}

// suite members in tests/data/; the hash manifest is not a suite member, it
// records the digests of the others and cannot contain its own.
fn suite_data_files() -> Vec<String> {
    data_files()
        .into_iter()
        .filter(|name| name != HASH_MANIFEST)
        .collect()
}

// files consumed only when a feature is on: (file, check, feature enabled).
// they are always accounted for, and required to exist when the feature is on.
fn gated_handled() -> &'static [(&'static str, &'static str, bool)] {
    &[
        (
            "hybrid.txt",
            "hybrid_vector_schema",
            cfg!(feature = "hybrid"),
        ),
        (
            "kat-hybrid.txt",
            "tests/kat.rs (feature hybrid)",
            cfg!(feature = "hybrid"),
        ),
    ]
}

#[test]
fn every_data_file_is_accounted_for() {
    let found = data_files();

    for name in &found {
        let handled = HANDLED.iter().any(|(file, _)| file == name)
            || gated_handled().iter().any(|(file, _, _)| file == name);
        assert!(
            handled || UNHANDLED.contains(&name.as_str()),
            "tests/data/{name} is neither consumed by a schema check nor listed as unhandled"
        );
    }
    for (name, _) in HANDLED {
        assert!(
            found.iter().any(|file| file == name),
            "tests/data/{name} is listed as handled but missing"
        );
    }
    for (name, _, enabled) in gated_handled() {
        if *enabled {
            assert!(
                found.iter().any(|file| file == name),
                "tests/data/{name} is gated on an enabled feature but missing"
            );
        }
    }
}

// the suite manifest must exist and name every suite member in tests/data/ by
// basename, so a new vector cannot ship without an inventory entry. the hash
// manifest is a companion to SUITE.md, not an inventoried vector.
#[test]
fn suite_manifest_names_every_data_file() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/SUITE.md");
    let manifest = std::fs::read_to_string(path).expect("tests/data/SUITE.md is readable");

    for name in suite_data_files() {
        assert!(
            manifest.contains(&name),
            "tests/data/{name} is not named in SUITE.md"
        );
    }
}

// the content-addressed companion to SUITE.md must cover exactly the suite
// members and no others, and every recorded digest must match the file on disk.
// a provenance-bearing file cannot change without this test failing.
#[test]
fn suite_hashes_match() {
    use sha2::{Digest, Sha256};

    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/SUITE.sha256");
    let manifest = std::fs::read_to_string(path).expect("tests/data/SUITE.sha256 is readable");

    let mut listed: Vec<(&str, &str)> = Vec::new();
    for (n, line) in manifest.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let hash = fields
            .next()
            .unwrap_or_else(|| panic!("line {} has no digest", n + 1));
        let name = fields
            .next()
            .unwrap_or_else(|| panic!("line {} has no basename", n + 1));
        assert!(fields.next().is_none(), "line {} has extra fields", n + 1);
        assert_eq!(hash.len(), 64, "line {} is not a sha-256 hex digest", n + 1);
        assert!(
            !name.contains('/'),
            "line {} lists a path instead of a basename",
            n + 1
        );
        assert!(
            !listed.iter().any(|(_, seen)| *seen == name),
            "line {} lists {name} twice",
            n + 1
        );
        listed.push((hash, name));
    }

    let mut expected = suite_data_files();
    expected.push(UPSTREAM_JSON.to_string());
    expected.sort();
    let mut got: Vec<String> = listed.iter().map(|(_, name)| (*name).to_string()).collect();
    got.sort();
    assert_eq!(
        got, expected,
        "SUITE.sha256 file set drifted from the suite"
    );

    for (hash, name) in listed {
        let dir = if name == UPSTREAM_JSON {
            "vectors"
        } else {
            "data"
        };
        let full = format!("{}/tests/{dir}/{name}", env!("CARGO_MANIFEST_DIR"));
        let bytes = std::fs::read(&full).unwrap_or_else(|e| panic!("{full} is readable: {e}"));
        let actual = hex::encode(Sha256::digest(&bytes));
        assert_eq!(
            actual, hash,
            "sha-256 of tests/{dir}/{name} does not match SUITE.sha256"
        );
    }
}

// every line must be empty, a comment, or a `key=value`. unknown keys are
// ignored for forward compatibility; known keys must be unique.
fn assert_known_lines(data: &str, known: &[&str]) {
    let mut seen: Vec<&str> = Vec::new();
    for (n, line) in data.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, _) = line
            .split_once('=')
            .unwrap_or_else(|| panic!("line {} is not key=value: {line}", n + 1));
        if !known.contains(&key) {
            continue;
        }
        assert!(
            !seen.contains(&key),
            "duplicate key {key} on line {}",
            n + 1
        );
        seen.push(key);
        // field decodes the whole value, so trailing junk after the hex is rejected.
        let _ = field(data, key);
    }
}

#[test]
fn env_vector_schema() {
    use wcp_core::{ENC_LEN, Envelope, PRIVATE_SEED_LEN, PUBLIC_LEN, SUITE, TAG_LEN, VERSION};

    let data = include_str!("data/env.txt");
    let sk = field(data, "sk");
    let pk = field(data, "pk");
    let pt = field(data, "pt");
    let bytes = field(data, "enc");

    // info and aad are variable-length; decoding them is the check.
    let _ = field(data, "info");
    let _ = field(data, "aad");

    assert_eq!(sk.len(), PRIVATE_SEED_LEN);
    assert_eq!(pk.len(), PUBLIC_LEN);

    let env = Envelope::parse(&bytes).unwrap();
    assert_eq!(env.version(), VERSION);
    assert_eq!(env.suite(), SUITE);
    assert_eq!(env.enc().len(), ENC_LEN);
    assert_eq!(env.ct().len(), pt.len() + TAG_LEN);

    assert_known_lines(data, &["sk", "pk", "info", "pt", "aad", "enc"]);
}

#[test]
fn psk_vector_schema() {
    use wcp_core::{ENC_LEN, Envelope, PRIVATE_SEED_LEN, PUBLIC_LEN, SUITE, TAG_LEN, VERSION};

    let data = include_str!("data/psk.txt");
    let sk = field(data, "sk");
    let pk = field(data, "pk");
    let key = field(data, "psk");
    let id = field(data, "psk_id");
    let pt = field(data, "pt");
    let bytes = field(data, "enc");

    // info and aad are variable-length; decoding them is the check.
    let _ = field(data, "info");
    let _ = field(data, "aad");

    assert_eq!(sk.len(), PRIVATE_SEED_LEN);
    assert_eq!(pk.len(), PUBLIC_LEN);
    assert_eq!(key.len(), 32);
    assert!(!id.is_empty());

    let env = Envelope::parse(&bytes).unwrap();
    assert_eq!(env.version(), VERSION);
    assert_eq!(env.suite(), SUITE);
    assert_eq!(env.enc().len(), ENC_LEN);
    assert_eq!(env.ct().len(), pt.len() + TAG_LEN);

    assert_known_lines(
        data,
        &["sk", "pk", "psk", "psk_id", "info", "aad", "pt", "enc"],
    );
}

#[cfg(feature = "hybrid")]
#[test]
fn hybrid_vector_schema() {
    use wcp_core::{
        Envelope, HEADER_LEN, TAG_LEN, VERSION,
        hybrid::{ENC_LEN, PRIVATE_SEED_LEN, PUBLIC_LEN, SUITE, open_inout},
    };

    let data = include_str!("data/hybrid.txt");
    let sk = field(data, "SK");
    let pk = field(data, "PK");
    let info = field(data, "INFO");
    let bytes = field(data, "ENV");

    assert_eq!(sk.len(), PRIVATE_SEED_LEN);
    assert_eq!(pk.len(), PUBLIC_LEN);

    let env = Envelope::parse(&bytes).unwrap();
    assert_eq!(env.version(), VERSION);
    assert_eq!(env.suite(), SUITE);
    assert_eq!(env.enc().len(), ENC_LEN);

    // the file carries no plaintext, so take the length from open_inout.
    let sk = wcp_core::hybrid::PrivateKey::from_seed(&sk).unwrap();
    let mut aad_buf = [0u8; HEADER_LEN];
    let mut out = vec![0u8; env.ct().len() - TAG_LEN];
    let n = open_inout(&info, &sk, &bytes, b"", &mut aad_buf, &mut out).unwrap();
    assert_eq!(env.ct().len(), n + TAG_LEN);

    assert_known_lines(data, &["SK", "PK", "INFO", "ENV"]);
}
