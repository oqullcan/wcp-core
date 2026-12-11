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
use wcp_core::{
    Envelope, Error, HEADER_LEN, PrivateKey, Psk, TAG_LEN, open, open_inout, open_psk,
    open_psk_exact, open_psk_owned,
};

#[cfg(feature = "hybrid-inout")]
use wcp_core::hybrid;

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Mode {
    Base,
    Psk,
    Hybrid,
}

impl Mode {
    fn parse(value: &str) -> Self {
        match value {
            "base" => Self::Base,
            "psk" => Self::Psk,
            "hybrid" => Self::Hybrid,
            other => panic!("unknown mode {other:?}"),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Expect {
    BadVersion,
    BadSuite,
    BadLength,
    BadArmor,
    Crypto,
    Ok,
}

impl Expect {
    fn parse(value: &str) -> Self {
        match value {
            "bad_version" => Self::BadVersion,
            "bad_suite" => Self::BadSuite,
            "bad_length" => Self::BadLength,
            "bad_armor" => Self::BadArmor,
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
            // bad_armor fails before an envelope is parsed.
            Self::BadArmor | Self::Crypto | Self::Ok => None,
        }
    }
}

struct Case {
    name: String,
    mode: Option<Mode>,
    bytes: Option<Vec<u8>>,
    sk: Option<Vec<u8>>,
    psk: Option<Vec<u8>>,
    psk_id: Option<Vec<u8>>,
    info: Option<Vec<u8>>,
    aad: Option<Vec<u8>>,
    expect: Option<Expect>,
    payload: Option<String>,
    armor: Option<bool>,
    file_key: Option<Vec<u8>>,
    only_without: Option<String>,
}

impl Case {
    fn mode(&self) -> Mode {
        self.mode.unwrap_or(Mode::Base)
    }

    fn armored(&self) -> bool {
        self.armor.unwrap_or(false)
    }

    // `only_without=<feature>` keeps a case for builds where the feature is
    // off, e.g. a suite-2 rejection that changes once suite 2 parses.
    fn skipped_by_feature(&self) -> bool {
        match self.only_without.as_deref() {
            None => false,
            Some("hybrid-inout") => cfg!(feature = "hybrid-inout"),
            Some(other) => panic!("unknown only_without feature {other:?}"),
        }
    }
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
                mode: None,
                bytes: None,
                sk: None,
                psk: None,
                psk_id: None,
                info: None,
                aad: None,
                expect: None,
                payload: None,
                armor: None,
                file_key: None,
                only_without: None,
            });
            continue;
        }

        // forward-compatible: an unknown key is ignored, in or out of a group.
        let Some(case) = cases.last_mut() else {
            match key {
                "bytes" | "sk" | "psk" | "psk_id" | "info" | "aad" | "expect" | "payload"
                | "mode" | "armor" | "file_key" | "only_without" => {
                    panic!("line {}: {key} before the first case", n + 1)
                }
                _ => continue,
            }
        };
        let decoded = || {
            hex::decode(value).unwrap_or_else(|e| panic!("line {}: {key} is not hex: {e}", n + 1))
        };

        match key {
            "mode" => {
                assert!(case.mode.is_none(), "case {}: duplicate mode", case.name);
                case.mode = Some(Mode::parse(value));
            }
            "bytes" => {
                assert!(case.bytes.is_none(), "case {}: duplicate bytes", case.name);
                case.bytes = Some(decoded());
            }
            "sk" => {
                assert!(case.sk.is_none(), "case {}: duplicate sk", case.name);
                case.sk = Some(decoded());
            }
            "psk" => {
                assert!(case.psk.is_none(), "case {}: duplicate psk", case.name);
                case.psk = Some(decoded());
            }
            "psk_id" => {
                assert!(
                    case.psk_id.is_none(),
                    "case {}: duplicate psk_id",
                    case.name
                );
                case.psk_id = Some(decoded());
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
            "armor" => {
                assert!(case.armor.is_none(), "case {}: duplicate armor", case.name);
                assert_eq!(value, "yes", "case {}: armor must be yes", case.name);
                case.armor = Some(true);
            }
            "file_key" => {
                assert!(
                    case.file_key.is_none(),
                    "case {}: duplicate file_key",
                    case.name
                );
                case.file_key = Some(decoded());
            }
            "only_without" => {
                assert!(
                    case.only_without.is_none(),
                    "case {}: duplicate only_without",
                    case.name
                );
                case.only_without = Some(value.to_owned());
            }
            _ => {}
        }
    }

    assert_eq!(format, Some(1), "missing format=1 metadata");

    for case in &cases {
        assert!(case.bytes.is_some(), "case {}: missing bytes", case.name);
        assert!(case.expect.is_some(), "case {}: missing expect", case.name);
        if case.expect == Some(Expect::BadArmor) {
            assert!(
                case.armored(),
                "case {}: bad_armor needs armor=yes",
                case.name
            );
        }
        match case.mode() {
            Mode::Base => {}
            Mode::Psk => {
                assert!(case.sk.is_some(), "case {}: psk mode needs sk", case.name);
                assert!(case.psk.is_some(), "case {}: psk mode needs psk", case.name);
                assert!(
                    case.psk_id.is_some(),
                    "case {}: psk mode needs psk_id",
                    case.name
                );
            }
            Mode::Hybrid => {
                assert!(
                    case.sk.is_some(),
                    "case {}: hybrid mode needs a 32-byte sk",
                    case.name
                );
            }
        }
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

fn check_encode(case: &Case, env: &Envelope<'_>, bytes: &[u8], failures: &mut Vec<Failure>) {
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
}

// an output buffer prefilled with a sentinel, so a failed open leaving
// plaintext behind is visible.
fn out_buffer(len: usize) -> Vec<u8> {
    let mut out = support::padded(&[], len);
    out.fill(0xaa);
    out
}

fn aad_buffer(aad: &[u8]) -> Vec<u8> {
    support::padded(&[], HEADER_LEN + aad.len())
}

fn check_payload(case: &Case, pt: &[u8], failures: &mut Vec<Failure>) {
    if let Some(want) = &case.payload {
        check(failures, &case.name, "payload", want, digest(pt));
    }
    if let Some(key) = &case.file_key {
        let found = !key.is_empty() && pt.windows(key.len()).any(|window| window == key);
        if !found {
            failures.push(Failure::new(
                &case.name,
                "file_key",
                format!("present in plaintext ({})", hex::encode(key)),
                "not found",
            ));
        }
    }
}

fn psk_of<'a>(case: &'a Case) -> Result<Psk<'a>, Error> {
    Psk::new(
        case.psk.as_deref().expect("validated"),
        case.psk_id.as_deref().expect("validated"),
    )
}

// base-mode open surfaces on a parsed envelope.
#[allow(clippy::too_many_arguments)]
fn open_base_surfaces(
    case: &Case,
    sk: &PrivateKey,
    bytes: &[u8],
    info: &[u8],
    aad: &[u8],
    env: &Envelope<'_>,
    expect: Expect,
    failures: &mut Vec<Failure>,
) {
    let out_len = env.ct().len().saturating_sub(TAG_LEN);

    if expect == Expect::Crypto {
        check(
            failures,
            &case.name,
            "open",
            &Err(Error::Crypto),
            open(info, sk, bytes, aad).map(|_| ()),
        );

        let mut out = out_buffer(out_len);
        let mut aad_buf = aad_buffer(aad);
        check(
            failures,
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
            check(failures, &case.name, "payload", want, digest(&out));
        }
        return;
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

    let mut out = out_buffer(out_len);
    let mut aad_buf = aad_buffer(aad);
    match open_inout(info, sk, bytes, aad, &mut aad_buf, &mut out) {
        Ok(n) => {
            if let Some(pt) = &pt {
                check(failures, &case.name, "open_inout len", &pt.len(), n);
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

    if let Some(pt) = &pt {
        check_payload(case, pt, failures);
    }
}

// psk open surfaces. there is no public psk inout api; open_psk, open_psk_exact
// and open_psk_owned are the observable psk entry points.
#[allow(clippy::too_many_arguments)]
fn open_psk_surfaces(
    case: &Case,
    sk: &PrivateKey,
    bytes: &[u8],
    info: &[u8],
    aad: &[u8],
    env: &Envelope<'_>,
    expect: Expect,
    failures: &mut Vec<Failure>,
) {
    let psk = match psk_of(case) {
        Ok(psk) => psk,
        Err(e) => {
            failures.push(Failure::new(
                &case.name,
                "Psk::new",
                "Ok",
                format!("Err({e:?})"),
            ));
            return;
        }
    };
    let out_len = env.ct().len().saturating_sub(TAG_LEN);

    if expect == Expect::Crypto {
        check(
            failures,
            &case.name,
            "open_psk",
            &Err(Error::Crypto),
            open_psk(info, sk, &psk, bytes, aad).map(|_| ()),
        );
        check(
            failures,
            &case.name,
            "open_psk_exact",
            &Err(Error::Crypto),
            open_psk_exact(info, sk, &psk, bytes, aad, out_len).map(|_| ()),
        );
        check(
            failures,
            &case.name,
            "open_psk_owned",
            &Err(Error::Crypto),
            open_psk_owned(info, sk, &psk, bytes, aad).map(|_| ()),
        );
        return;
    }

    let pt = match open_psk(info, sk, &psk, bytes, aad) {
        Ok(pt) => Some(pt),
        Err(e) => {
            failures.push(Failure::new(
                &case.name,
                "open_psk",
                "Ok",
                format!("Err({e:?})"),
            ));
            None
        }
    };
    if let Some(pt) = &pt {
        check_payload(case, pt, failures);
    }
}

// hybrid open surfaces. only compiled with the hybrid-inout feature; the
// corpus skips hybrid cases otherwise.
#[cfg(feature = "hybrid-inout")]
#[allow(clippy::too_many_arguments)]
fn open_hybrid_surfaces(
    case: &Case,
    sk: &hybrid::PrivateKey,
    bytes: &[u8],
    info: &[u8],
    aad: &[u8],
    env: &Envelope<'_>,
    expect: Expect,
    failures: &mut Vec<Failure>,
) {
    let out_len = env.ct().len().saturating_sub(TAG_LEN);

    if expect == Expect::Crypto {
        check(
            failures,
            &case.name,
            "hybrid::open",
            &Err(Error::Crypto),
            hybrid::open(info, sk, bytes, aad).map(|_| ()),
        );

        let mut out = out_buffer(out_len);
        let mut aad_buf = aad_buffer(aad);
        check(
            failures,
            &case.name,
            "hybrid::open_inout",
            &Err(Error::Crypto),
            hybrid::open_inout(info, sk, bytes, aad, &mut aad_buf, &mut out).map(|_| ()),
        );
        if !out.iter().all(|&b| b == 0) {
            failures.push(Failure::new(
                &case.name,
                "hybrid::open_inout",
                "out zeroized",
                "plaintext left in out",
            ));
        }
        return;
    }

    let pt = match hybrid::open(info, sk, bytes, aad) {
        Ok(pt) => Some(pt),
        Err(e) => {
            failures.push(Failure::new(
                &case.name,
                "hybrid::open",
                "Ok",
                format!("Err({e:?})"),
            ));
            None
        }
    };

    let mut out = out_buffer(out_len);
    let mut aad_buf = aad_buffer(aad);
    match hybrid::open_inout(info, sk, bytes, aad, &mut aad_buf, &mut out) {
        Ok(n) => {
            if let Some(pt) = &pt {
                check(failures, &case.name, "hybrid::open_inout len", &pt.len(), n);
                if n == pt.len() && out[..n] != pt[..] {
                    failures.push(Failure::new(
                        &case.name,
                        "hybrid::open_inout plaintext",
                        "matches hybrid::open",
                        "different plaintext",
                    ));
                }
            }
        }
        Err(e) => failures.push(Failure::new(
            &case.name,
            "hybrid::open_inout",
            "Ok",
            format!("Err({e:?})"),
        )),
    }

    if let Some(pt) = &pt {
        check_payload(case, pt, failures);
    }
}

fn run(case: &Case, default_sk: &PrivateKey) -> Vec<Failure> {
    let mut failures = Vec::new();
    let expect = case.expect.expect("validated");
    let raw = case.bytes.as_deref().expect("validated");

    // an armored case carries the armor text as bytes: dearmor it first and
    // drive the decoded envelope.
    #[allow(unused_variables)]
    let decoded: Vec<u8>;
    let bytes = if case.armored() {
        #[cfg(feature = "armor")]
        {
            let text = std::str::from_utf8(raw).expect("armor text is utf-8");
            match wcp_core::armor::from_armor(text) {
                Ok(value) => {
                    if expect == Expect::BadArmor {
                        failures.push(Failure::new(&case.name, "dearmor", "Err(BadArmor)", "Ok"));
                        return failures;
                    }
                    decoded = value;
                    decoded.as_slice()
                }
                Err(e) => {
                    if expect == Expect::BadArmor {
                        check(
                            &mut failures,
                            &case.name,
                            "dearmor",
                            &Err::<Vec<u8>, Error>(Error::BadArmor),
                            Err::<Vec<u8>, Error>(e),
                        );
                    } else {
                        failures.push(Failure::new(
                            &case.name,
                            "dearmor",
                            "Ok",
                            format!("Err({e:?})"),
                        ));
                    }
                    return failures;
                }
            }
        }
        #[cfg(not(feature = "armor"))]
        {
            return failures;
        }
    } else {
        raw
    };

    // the sk override is a suite-1 seed except in hybrid mode, where it is a
    // 32-byte hybrid seed built below.
    let owned_sk = match case.sk.as_deref() {
        Some(seed) if case.mode() != Mode::Hybrid => match PrivateKey::from_seed(seed) {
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
        _ => None,
    };
    let sk = owned_sk.as_ref().unwrap_or(default_sk);
    let info = case.info.as_deref().unwrap_or(b"");
    let aad = case.aad.as_deref().unwrap_or(b"");

    #[cfg(feature = "hybrid-inout")]
    let hybrid_sk = match (case.mode(), case.sk.as_deref()) {
        (Mode::Hybrid, Some(seed)) => match hybrid::PrivateKey::from_seed(seed) {
            Ok(key) => Some(key),
            Err(e) => {
                failures.push(Failure::new(
                    &case.name,
                    "hybrid::PrivateKey::from_seed",
                    "Ok",
                    format!("Err({e:?})"),
                ));
                return failures;
            }
        },
        _ => None,
    };

    let parsed = Envelope::parse(bytes);

    if let Some(want) = expect.error() {
        check(
            &mut failures,
            &case.name,
            "Envelope::parse",
            &Err(want),
            parsed.map(|_| ()),
        );
        match case.mode() {
            Mode::Base => {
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
            }
            Mode::Psk => match psk_of(case) {
                Ok(psk) => {
                    check(
                        &mut failures,
                        &case.name,
                        "open_psk",
                        &Err(want),
                        open_psk(info, sk, &psk, bytes, aad).map(|_| ()),
                    );
                    check(
                        &mut failures,
                        &case.name,
                        "open_psk_owned",
                        &Err(want),
                        open_psk_owned(info, sk, &psk, bytes, aad).map(|_| ()),
                    );
                }
                Err(e) => failures.push(Failure::new(
                    &case.name,
                    "Psk::new",
                    "Ok",
                    format!("Err({e:?})"),
                )),
            },
            Mode::Hybrid => {
                #[cfg(feature = "hybrid-inout")]
                {
                    let sk = hybrid_sk.as_ref().expect("validated");
                    check(
                        &mut failures,
                        &case.name,
                        "hybrid::open",
                        &Err(want),
                        hybrid::open(info, sk, bytes, aad).map(|_| ()),
                    );
                    check(
                        &mut failures,
                        &case.name,
                        "hybrid::open_inout",
                        &Err(want),
                        hybrid::open_inout(info, sk, bytes, aad, &mut [], &mut []).map(|_| ()),
                    );
                }
            }
        }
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
    check_encode(case, &env, bytes, &mut failures);

    match case.mode() {
        Mode::Base => open_base_surfaces(case, sk, bytes, info, aad, &env, expect, &mut failures),
        Mode::Psk => open_psk_surfaces(case, sk, bytes, info, aad, &env, expect, &mut failures),
        Mode::Hybrid => {
            #[cfg(feature = "hybrid-inout")]
            open_hybrid_surfaces(
                case,
                hybrid_sk.as_ref().expect("validated"),
                bytes,
                info,
                aad,
                &env,
                expect,
                &mut failures,
            );
        }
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
    let keys = support::keypair_from(&support::field(include_str!("data/env.txt"), "sk"));
    let default_sk = keys.private();

    // keep the output readable: a case panic is recorded, not printed.
    let previous_hook = panic::take_hook();
    panic::set_hook(Box::new(|_| {}));

    let mut failures = Vec::new();
    for case in &cases {
        // cases that only hold while a feature is off say so in the corpus.
        if case.skipped_by_feature() {
            continue;
        }
        // hybrid cases need the hybrid-inout api; armor cases need armor.
        if case.mode() == Mode::Hybrid && !cfg!(feature = "hybrid-inout") {
            continue;
        }
        if case.armored() && !cfg!(feature = "armor") {
            continue;
        }
        match panic::catch_unwind(AssertUnwindSafe(|| run(case, default_sk))) {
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
