#![cfg(feature = "std")]

// drive one committed corpus through every public envelope api, with an
// expected outcome per case. the file format is documented in
// tests/vectors/README.md.

mod support;

use wcp_core::{Envelope, Error, HEADER_LEN, PrivateKey, TAG_LEN, open, open_inout};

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
}

fn parse_corpus(data: &str) -> Vec<Case> {
    let mut cases: Vec<Case> = Vec::new();
    for (n, raw) in data.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .unwrap_or_else(|| panic!("line {}: expected key=value, got {line:?}", n + 1));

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
            });
            continue;
        }

        let case = cases
            .last_mut()
            .unwrap_or_else(|| panic!("line {}: {key} before the first case", n + 1));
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
            other => panic!("line {}: unknown key {other}", n + 1),
        }
    }

    for case in &cases {
        assert!(case.bytes.is_some(), "case {}: missing bytes", case.name);
        assert!(case.expect.is_some(), "case {}: missing expect", case.name);
    }
    cases
}

fn check_metadata(name: &str, env: &Envelope<'_>, bytes: &[u8]) {
    let meta = env.metadata();
    assert_eq!(meta.version, env.version(), "{name}: metadata version");
    assert_eq!(meta.suite, env.suite(), "{name}: metadata suite");
    assert_eq!(meta.enc_len, env.enc().len(), "{name}: metadata enc_len");
    assert_eq!(meta.ct_len, env.ct().len(), "{name}: metadata ct_len");
    assert_eq!(
        meta.payload_len,
        env.ct().len().saturating_sub(TAG_LEN),
        "{name}: metadata payload_len"
    );
    assert_eq!(
        meta.overhead,
        HEADER_LEN + env.enc().len() + TAG_LEN,
        "{name}: metadata overhead"
    );
    assert_eq!(meta.total, bytes.len(), "{name}: metadata total");
}

fn run(case: &Case, default_sk: &PrivateKey) {
    let bytes = case.bytes.as_deref().expect("validated");
    let expect = case.expect.expect("validated");
    let owned_sk = case.sk.as_deref().map(|seed| {
        PrivateKey::from_seed(seed).unwrap_or_else(|e| panic!("{}: bad sk: {e:?}", case.name))
    });
    let sk = owned_sk.as_ref().unwrap_or(default_sk);
    let info = case.info.as_deref().unwrap_or(b"");
    let aad = case.aad.as_deref().unwrap_or(b"");

    let parsed = Envelope::parse(bytes);

    if let Some(want) = expect.error() {
        assert_eq!(
            parsed.map(|_| ()),
            Err(want),
            "{}: Envelope::parse",
            case.name
        );
        assert_eq!(open(info, sk, bytes, aad), Err(want), "{}: open", case.name);
        assert_eq!(
            open_inout(info, sk, bytes, aad, &mut [], &mut []),
            Err(want),
            "{}: open_inout",
            case.name
        );
        return;
    }

    let env = parsed.unwrap_or_else(|e| panic!("{}: Envelope::parse: {e:?}", case.name));
    check_metadata(&case.name, &env, bytes);
    assert_eq!(env.encode(), bytes, "{}: Envelope::encode", case.name);

    if expect == Expect::Crypto {
        assert_eq!(
            open(info, sk, bytes, aad),
            Err(Error::Crypto),
            "{}: open",
            case.name
        );

        let mut out = vec![0xaa; env.ct().len() - TAG_LEN];
        let mut aad_buf = vec![0u8; HEADER_LEN + aad.len()];
        assert_eq!(
            open_inout(info, sk, bytes, aad, &mut aad_buf, &mut out),
            Err(Error::Crypto),
            "{}: open_inout",
            case.name
        );
        assert!(
            out.iter().all(|&b| b == 0),
            "{}: open_inout left plaintext in out",
            case.name
        );
        return;
    }

    let pt = open(info, sk, bytes, aad).unwrap_or_else(|e| panic!("{}: open: {e:?}", case.name));
    let mut out = vec![0xaa; env.ct().len() - TAG_LEN];
    let mut aad_buf = vec![0u8; HEADER_LEN + aad.len()];
    let n = open_inout(info, sk, bytes, aad, &mut aad_buf, &mut out)
        .unwrap_or_else(|e| panic!("{}: open_inout: {e:?}", case.name));
    assert_eq!(n, pt.len(), "{}: open_inout len", case.name);
    assert_eq!(
        &out[..n],
        pt.as_slice(),
        "{}: open_inout plaintext",
        case.name
    );
}

#[test]
fn negative_corpus() {
    let cases = parse_corpus(include_str!("data/negative.txt"));
    assert!(!cases.is_empty());

    // cases that reach open use the committed suite-1 seed from env.txt unless
    // they carry their own sk.
    let default_sk =
        PrivateKey::from_seed(&support::field(include_str!("data/env.txt"), "sk")).unwrap();

    for case in &cases {
        // suite 2 is only parsed when hybrid-inout is enabled; with the
        // feature on this case has no single expected outcome.
        if case.name == "cross_suite" && cfg!(feature = "hybrid-inout") {
            continue;
        }
        run(case, &default_sk);
    }
}
