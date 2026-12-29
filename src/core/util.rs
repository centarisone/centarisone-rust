use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use subtle::ConstantTimeEq;
use url::{Host, Url};

use super::CoreError;

/// For `state` and `nonce`: the time it takes tells nothing about where the two differ.
pub(crate) fn ct_str_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

pub(crate) fn now_secs() -> i64 {
    unix_secs() as i64
}

pub(super) fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before unix epoch")
        .as_secs()
}

/// serde reads a struct from a JSON list too; the contract names objects.
pub(crate) fn json_object<T: DeserializeOwned>(json: &str) -> Result<T, serde_json::Error> {
    let object: Map<String, Value> = serde_json::from_str(json)?;
    serde_json::from_value(Value::Object(object))
}

/// A caller that panicked leaves no half-written state behind these locks.
pub(super) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A failed fetch. For one second it is the answer to everyone who needs the same fetch.
pub(super) struct Failure {
    error: CoreError,
    at: Instant,
}

impl Failure {
    pub(super) fn new(error: &CoreError) -> Self {
        Self {
            error: error.clone(),
            at: Instant::now(),
        }
    }

    pub(super) fn error(&self) -> CoreError {
        self.error.clone()
    }

    pub(super) fn still_counts(&self) -> Option<CoreError> {
        (self.at.elapsed() < Duration::from_secs(1)).then(|| self.error.clone())
    }
}

/// The address as the parser reads it, when it is `https`, or `http` on `127.0.0.1`, `[::1]` or
/// `localhost`, and has no user name. What a parser would repair is refused.
pub(crate) fn https_or_local(address: &str) -> Option<Url> {
    if !address.contains("://") || !address.bytes().all(|b| b.is_ascii_graphic() && b != b'\\') {
        return None;
    }
    let url = Url::parse(address).ok()?;
    let host_is_ours = match (url.scheme(), url.host()) {
        ("https", host) => host.is_some(),
        ("http", Some(Host::Ipv4(ip))) => ip == Ipv4Addr::LOCALHOST,
        ("http", Some(Host::Ipv6(ip))) => ip == Ipv6Addr::LOCALHOST,
        ("http", Some(Host::Domain(name))) => name == "localhost",
        _ => false,
    };
    (host_is_ours && url.username().is_empty() && url.password().is_none()).then_some(url)
}
