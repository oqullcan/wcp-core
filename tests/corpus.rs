#![cfg(feature = "std")]

// drive one committed corpus through every public envelope api, with an
// expected outcome per case. the file format is documented in
// tests/vectors/README.md.
//
// failures are collected across every case and surface, then reported in one
// panic at the end. a case that panics is recorded and the run continues.

mod support;

use std::fmt;
use std::panic::{self, AssertUnwindSafe};

use sha2::{Digest, Sha256};
use wcp_core::{Envelope, Error, HEADER_LEN, PrivateKey, TAG_LEN, open, open_inout};

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Expect {
    BadVersion,
    BadSuite,
    BadLength,
    Crypto,
    Ok,
}

impl Expect {
    fn parse(value: &str) -> Self {
        match value {
            "bad_version" => Self::BadVersion,
            "bad_suite" => Self::BadSuite,
            "bad_length" => Self::BadLength,
            "crypto" => Self::Crypto,
            "ok" => Self::Ok,
            other => panic!("unknown expect {other:?}"),
        }
    }

    fn error(self) -> Option<Error> {
        match self {
            Self::BadVersion => Some(Error::BadVersion),
            Self::BadSuite => Some(Error::BadSuite),
            Self::BadLength => Some(Error::BadLength),
            Self::Crypto | Self::Ok => None,
        }
    }
}

struct Case {
    name: String,
    bytes: Option<Vec<u8>>,
    sk: Option<Vec<u8>>,
    info: Option<Vec<u8>>,
    aad: Option<Vec<u8>>,
    expect: Option<Expect>,
    payload: Option<String>,
}

fn parse_corpus(data: &str) -> Vec<Case> {
    let mut cases: Vec<Case> = Vec::new();
    let mut format: Option<u32> = None;
    for (n, raw) in data.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .unwrap_or_else(|| panic!("line {}: expected key=value, got {line:?}", n + 1));

        if key == "format" {
            assert!(format.is_none(), "line {}: duplicate format", n + 1);
            let parsed: u32 = value
                .parse()
                .unwrap_or_else(|_| panic!("line {}: format is not a number: {value:?}", n + 1));
            assert_eq!(parsed, 1, "line {}: unknown format {parsed}", n + 1);
            format = Some(parsed);
            continue;
        }

        if key == "case" {
            assert!(!value.is_empty(), "line {}: empty case name", n + 1);
            assert!(
                !cases.iter().any(|c| c.name == value),
                "line {}: duplicate case {value}",
                n + 1
            );
            cases.push(Case {
                name: value.to_owned(),
                bytes: None,
                sk: None,
                info: None,
                aad: None,
                expect: None,
                payload: None,
            });
            continue;
        }

        // forward-compatible: an unknown key is ignored, in or out of a group.
        let Some(case) = cases.last_mut() else {
            match key {
                "bytes" | "sk" | "info" | "aad" | "expect" | "payload" => {
                    panic!("line {}: {key} before the first case", n + 1)
                }
                _ => continue,
            }
        };
        let decoded = || {
            hex::decode(value).unwrap_or_else(|e| panic!("line {}: {key} is not hex: {e}", n + 1))
        };

        match key {
            "bytes" => {
                assert!(case.bytes.is_none(), "case {}: duplicate bytes", case.name);
                case.bytes = Some(decoded());
            }
            "sk" => {
                assert!(case.sk.is_none(), "case {}: duplicate sk", case.name);
                case.sk = Some(decoded());
            }
            "info" => {
                assert!(case.info.is_none(), "case {}: duplicate info", case.name);
                case.info = Some(decoded());
            }
            "aad" => {
                assert!(case.aad.is_none(), "case {}: duplicate aad", case.name);
                case.aad = Some(decoded());
            }
            "expect" => {
                assert!(
                    case.expect.is_none(),
                    "case {}: duplicate expect",
                    case.name
                );
                case.expect = Some(Expect::parse(value));
            }
            "payload" => {
                assert!(
                    case.payload.is_none(),
                    "case {}: duplicate payload",
                    case.name
                );
                assert!(
                    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()),
                    "case {}: payload is not a sha-256 hex digest",
                    case.name
                );
                case.payload = Some(value.to_ascii_lowercase());
            }
            _ => {}
        }
    }

    assert_eq!(format, Some(1), "missing format=1 metadata");

    for case in &cases {
        assert!(case.bytes.is_some(), "case {}: missing bytes", case.name);
        assert!(case.expect.is_some(), "case {}: missing expect", case.name);
    }
    cases
}

// one failed check: which case, which surface, and what was wanted vs seen.
struct Failure {
    case: String,
    surface: &'static str,
    expected: String,
    got: String,
}

impl Failure {
    fn new(
        case: &str,
        surface: &'static str,
        expected: impl Into<String>,
        got: impl Into<String>,
    ) -> Self {
        Self {
            case: case.to_owned(),
            surface,
            expected: expected.into(),
            got: got.into(),
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {}: expected {}, got {}",
            self.case, self.surface, self.expected, self.got
        )
    }
}

fn check<T: fmt::Debug + PartialEq>(
    failures: &mut Vec<Failure>,
    case: &str,
    surface: &'static str,
    expected: &T,
    got: T,
) {
    if &got != expected {
        failures.push(Failure::new(
            case,
            surface,
            format!("{expected:?}"),
            format!("{got:?}"),
        ));
    }
}

fn check_metadata(case: &str, env: &Envelope<'_>, bytes: &[u8], failures: &mut Vec<Failure>) {
    let meta = env.metadata();
    check(
        failures,
        case,
        "metadata.version",
        &env.version(),
        meta.version,
    );
    check(failures, case, "metadata.suite", &env.suite(), meta.suite);
    check(
        failures,
        case,
        "metadata.enc_len",
        &env.enc().len(),
        meta.enc_len,
    );
    check(
        failures,
        case,
        "metadata.ct_len",
        &env.ct().len(),
        meta.ct_len,
    );
    check(
        failures,
        case,
        "metadata.payload_len",
        &env.ct().len().saturating_sub(TAG_LEN),
        meta.payload_len,
    );
    check(
        failures,
        case,
        "metadata.overhead",
        &(HEADER_LEN + env.enc().len() + TAG_LEN),
        meta.overhead,
    );
    check(failures, case, "metadata.total", &bytes.len(), meta.total);
}

fn run(case: &Case, default_sk: &PrivateKey) -> Vec<Failure> {
    let mut failures = Vec::new();
    let bytes = case.bytes.as_deref().expect("validated");
    let expect = case.expect.expect("validated");
    let owned_sk = match case.sk.as_deref() {
        Some(seed) => match PrivateKey::from_seed(seed) {
            Ok(key) => Some(key),
            Err(e) => {
                failures.push(Failure::new(
                    &case.name,
                    "PrivateKey::from_seed",
                    "Ok",
                    format!("Err({e:?})"),
                ));
                return failures;
            }
        },
        None => None,
    };
    let sk = owned_sk.as_ref().unwrap_or(default_sk);
    let info = case.info.as_deref().unwrap_or(b"");
    let aad = case.aad.as_deref().unwrap_or(b"");

    let parsed = Envelope::parse(bytes);

    if let Some(want) = expect.error() {
        check(
            &mut failures,
            &case.name,
            "Envelope::parse",
            &Err(want),
            parsed.map(|_| ()),
        );
        check(
            &mut failures,
            &case.name,
            "open",
            &Err(want),
            open(info, sk, bytes, aad).map(|_| ()),
        );
        check(
            &mut failures,
            &case.name,
            "open_inout",
            &Err(want),
            open_inout(info, sk, bytes, aad, &mut [], &mut []).map(|_| ()),
        );
        return failures;
    }

    let env = match parsed {
        Ok(env) => env,
        Err(e) => {
            failures.push(Failure::new(
                &case.name,
                "Envelope::parse",
                "Ok",
                format!("Err({e:?})"),
            ));
            return failures;
        }
    };
    check_metadata(&case.name, &env, bytes, &mut failures);

    let encoded = env.encode();
    if encoded != bytes {
        let at = encoded
            .iter()
            .zip(bytes)
            .position(|(a, b)| a != b)
            .unwrap_or(encoded.len().min(bytes.len()));
        failures.push(Failure::new(
            &case.name,
            "Envelope::encode",
            format!("{} bytes (corpus)", bytes.len()),
            format!(
                "{} bytes (encoded), first difference at offset {at}",
                encoded.len()
            ),
        ));
    }

    let out_len = env.ct().len().saturating_sub(TAG_LEN);

    if expect == Expect::Crypto {
        check(
            &mut failures,
            &case.name,
            "open",
            &Err(Error::Crypto),
            open(info, sk, bytes, aad).map(|_| ()),
        );

        let mut out = vec![0xaa; out_len];
        let mut aad_buf = vec![0u8; HEADER_LEN + aad.len()];
        check(
            &mut failures,
            &case.name,
            "open_inout",
            &Err(Error::Crypto),
            open_inout(info, sk, bytes, aad, &mut aad_buf, &mut out).map(|_| ()),
        );
        if !out.iter().all(|&b| b == 0) {
            failures.push(Failure::new(
                &case.name,
                "open_inout",
                "out zeroized",
                "plaintext left in out",
            ));
        }
        // payload is the digest of the plaintext released to the caller, which
        // on a failed open is the zeroized buffer.
        if let Some(want) = &case.payload {
            check(&mut failures, &case.name, "payload", want, digest(&out));
        }
        return failures;
    }

    let pt = match open(info, sk, bytes, aad) {
        Ok(pt) => Some(pt),
        Err(e) => {
            failures.push(Failure::new(
                &case.name,
                "open",
                "Ok",
                format!("Err({e:?})"),
            ));
            None
        }
    };

    let mut out = vec![0xaa; out_len];
    let mut aad_buf = vec![0u8; HEADER_LEN + aad.len()];
    match open_inout(info, sk, bytes, aad, &mut aad_buf, &mut out) {
        Ok(n) => {
            if let Some(pt) = &pt {
                check(&mut failures, &case.name, "open_inout len", &pt.len(), n);
                if n == pt.len() && out[..n] != pt[..] {
                    failures.push(Failure::new(
                        &case.name,
                        "open_inout plaintext",
                        "matches open",
                        "different plaintext",
                    ));
                }
            }
        }
        Err(e) => failures.push(Failure::new(
            &case.name,
            "open_inout",
            "Ok",
            format!("Err({e:?})"),
        )),
    }

    if let (Some(want), Some(pt)) = (&case.payload, &pt) {
        check(&mut failures, &case.name, "payload", want, digest(pt));
    }

    failures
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
fn negative_corpus() {
    let cases = parse_corpus(include_str!("data/negative.txt"));
    assert!(!cases.is_empty());

    // cases that reach open use the committed suite-1 seed from env.txt unless
    // they carry their own sk.
    let default_sk =
        PrivateKey::from_seed(&support::field(include_str!("data/env.txt"), "sk")).unwrap();

    // keep the output readable: a case panic is recorded, not printed.
    let previous_hook = panic::take_hook();
    panic::set_hook(Box::new(|_| {}));

    let mut failures = Vec::new();
    for case in &cases {
        // suite 2 is only parsed when hybrid-inout is enabled; with the
        // feature on this case has no single expected outcome.
        if case.name == "cross_suite" && cfg!(feature = "hybrid-inout") {
            continue;
        }
        match panic::catch_unwind(AssertUnwindSafe(|| run(case, &default_sk))) {
            Ok(case_failures) => failures.extend(case_failures),
            Err(payload) => failures.push(Failure::new(
                &case.name,
                "case",
                "no panic",
                format!("panicked: {}", panic_message(payload.as_ref())),
            )),
        }
    }

    panic::set_hook(previous_hook);

    if !failures.is_empty() {
        let mut report = format!("{} corpus failure(s):", failures.len());
        for failure in &failures {
            report.push_str("\n  ");
            report.push_str(&failure.to_string());
        }
        panic!("{report}");
    }
}
