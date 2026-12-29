//! The vendored contract is the one of the hub, byte for byte, and a test reads every vector.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// The number of cases in each vector file. A contract that brings more changes this table.
const VECTORS: [(&str, usize); 15] = [
    ("core/testcases/discovery.json", 17),
    ("core/testcases/jwks-cache.json", 7),
    ("core/testcases/jwt-verify.json", 16),
    ("pkce/testcases/authorize-url.json", 8),
    ("pkce/testcases/basic-auth.json", 3),
    ("pkce/testcases/begin-login-redirect-uri.json", 9),
    ("pkce/testcases/pkce-challenge.json", 3),
    ("pkce/testcases/pkce-flow.json", 3),
    ("pkce/testcases/redirect-uri.json", 14),
    ("pkce/testcases/sign-out-url.json", 3),
    ("pkce/testcases/token-response.json", 23),
    ("pkce/testcases/web-redirect-uri.json", 18),
    ("verify/testcases/access-token.json", 28),
    ("verify/testcases/authz-check.json", 15),
    ("verify/testcases/id-token.json", 30),
];

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn files_below(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files_below(&path, found);
        } else if !path.ends_with(".DS_Store") {
            found.push(path);
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn every_file_matches_its_checksum_and_none_is_missing_or_extra() {
    let contract = root().join("contract");
    let sums = std::fs::read_to_string(contract.join("SHA256SUMS")).unwrap();
    let want: BTreeMap<String, String> = sums
        .lines()
        .map(|line| {
            let (sum, file) = line.split_once("  ").expect("<sum>  <file>");
            (file.to_string(), sum.to_string())
        })
        .collect();
    assert!(!want.is_empty());

    let mut files = vec![];
    files_below(&contract.join("auth"), &mut files);
    let got: BTreeMap<String, String> = files
        .into_iter()
        .map(|path| {
            let name = path.strip_prefix(&contract).unwrap().to_str().unwrap();
            let sum = hex(&Sha256::digest(std::fs::read(&path).unwrap()));
            (name.to_string(), sum)
        })
        .collect();
    assert_eq!(got, want, "contract/auth is not what SHA256SUMS names");
}

#[test]
fn the_hub_commit_is_recorded() {
    let raw = std::fs::read_to_string(root().join("contract/HUB_COMMIT")).unwrap();
    let commit = raw.trim();
    let commit = commit.strip_suffix("-dirty").unwrap_or(commit);
    assert_eq!(commit.len(), 40);
    assert!(commit.bytes().all(|b| b.is_ascii_hexdigit()));
}

#[test]
fn every_vector_file_is_known_and_read_by_a_test() {
    let auth = root().join("contract/auth");
    let mut files = vec![];
    files_below(&auth, &mut files);
    let found: BTreeSet<String> = files
        .iter()
        .filter(|path| path.extension().is_some_and(|e| e == "json"))
        .map(|path| {
            let name = path.strip_prefix(&auth).unwrap();
            name.to_str().unwrap().to_string()
        })
        .collect();
    let vectors: BTreeMap<&str, usize> = VECTORS.into_iter().collect();
    let known: BTreeSet<String> = vectors.keys().map(|k| k.to_string()).collect();
    assert_eq!(found, known);

    let mut sources = vec![];
    files_below(&root().join("src"), &mut sources);
    let code: String = sources
        .iter()
        .map(|path| std::fs::read_to_string(path).unwrap())
        .collect();
    for (file, count) in vectors {
        let raw = std::fs::read_to_string(auth.join(file)).unwrap();
        let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let cases = value.get("cases").unwrap_or(&value).as_array().unwrap();
        assert_eq!(cases.len(), count, "{file}");
        assert!(
            code.contains(&format!("(\"{file}\")")),
            "no test reads {file}"
        );
    }
}
