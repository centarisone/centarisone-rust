//! Reads the vendored vectors of `contract/auth/`.

use serde::de::DeserializeOwned;
use std::path::{Path, PathBuf};

pub(crate) fn vector_path(file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("contract/auth")
        .join(file)
}

pub(crate) fn vectors<T: DeserializeOwned>(file: &str) -> T {
    let raw = std::fs::read_to_string(vector_path(file)).expect("read the vector file");
    serde_json::from_str(&raw).expect("parse the vector file")
}
