#![cfg(feature = "std")]

//! keep the markdown docs honest: local links must resolve and every
//! `--features` name used in a command must exist in Cargo.toml.

use std::collections::BTreeSet;
use std::path::Path;

const DOCS: &[&str] = &[
    "README.md",
    "SPEC.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "RELEASE.md",
    "ROADMAP.md",
    "CHANGELOG.md",
    "tests/vectors/README.md",
    "supply-chain/README.md",
    "fuzz/README.md",
];

const REPO: &str = "https://github.com/oqullcan/wcp-core";

fn url_at(line: &str, start: usize) -> Option<&str> {
    let rest = &line[start..];
    let end = rest.find(')')?;
    Some(&rest[..end])
}

fn markdown_urls(line: &str) -> Vec<&str> {
    let mut urls = Vec::new();
    let mut from = 0;
    while let Some(pos) = line[from..].find("](") {
        let at = from + pos + 2;
        if let Some(url) = url_at(line, at) {
            urls.push(url);
        }
        from = at;
    }
    urls
}

fn local_path(url: &str) -> Option<String> {
    // strip an anchor and any query
    let url = url.split('#').next().unwrap_or(url);
    if let Some(path) = url.strip_prefix(REPO).and_then(|rest| {
        rest.strip_prefix("/blob/main/")
            .or(rest.strip_prefix("/tree/main/"))
    }) {
        return Some(path.to_owned());
    }
    if url.starts_with("http://") || url.starts_with("https://") || url.starts_with("mailto:") {
        return None;
    }
    if url.is_empty() || url.starts_with('#') {
        return None;
    }
    Some(url.to_owned())
}

#[test]
fn local_doc_links_resolve() {
    let mut bad = Vec::new();
    for doc in DOCS {
        let text =
            std::fs::read_to_string(doc).unwrap_or_else(|e| panic!("cannot read doc {doc}: {e}"));
        let dir = Path::new(doc).parent().unwrap_or(Path::new("."));
        for (n, line) in text.lines().enumerate() {
            for url in markdown_urls(line) {
                let Some(path) = local_path(url) else {
                    continue;
                };
                let path = path.split('#').next().unwrap_or(&path).to_owned();
                let from_doc = dir.join(&path);
                let from_root = Path::new(&path);
                if !from_doc.exists() && !from_root.exists() {
                    bad.push(format!("{doc}:{}: {url}", n + 1));
                }
            }
        }
    }
    assert!(bad.is_empty(), "unresolved doc links:\n{}", bad.join("\n"));
}

#[test]
fn documented_features_exist() {
    let manifest = std::fs::read_to_string("Cargo.toml").unwrap();
    let mut features = BTreeSet::new();
    let mut in_features = false;
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_features = line == "[features]";
            continue;
        }
        if in_features && let Some((name, _)) = line.split_once('=') {
            features.insert(name.trim().to_owned());
        }
    }
    assert!(!features.is_empty());

    let mut bad = Vec::new();
    for doc in DOCS {
        let text =
            std::fs::read_to_string(doc).unwrap_or_else(|e| panic!("cannot read doc {doc}: {e}"));
        for (n, line) in text.lines().enumerate() {
            let mut from = 0;
            while let Some(pos) = line[from..].find("--features ") {
                let at = from + pos + "--features ".len();
                let rest = line[at..].trim_start_matches(['\'', '"']);
                let end = rest
                    .find(|c: char| c.is_whitespace() || c == '\'' || c == '"')
                    .unwrap_or(rest.len());
                for name in rest[..end].split(',') {
                    // a feature may be quoted or followed by a backtick/period.
                    let name = name.trim_matches(|c: char| {
                        !(c.is_ascii_alphanumeric() || c == '-' || c == '_')
                    });
                    if !name.is_empty() && !features.contains(name) {
                        bad.push(format!("{doc}:{}: unknown feature {name:?}", n + 1));
                    }
                }
                from = at;
            }
        }
    }
    assert!(
        bad.is_empty(),
        "unknown features in docs:\n{}",
        bad.join("\n")
    );
}
