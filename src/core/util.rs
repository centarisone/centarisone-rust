use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use subtle::ConstantTimeEq;
use url::{Host, Url};

/// For `state` and `nonce`: the time it takes tells nothing about where the two differ.
pub(crate) fn ct_str_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

pub(crate) fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before unix epoch")
        .as_secs() as i64
}

/// serde reads a struct from a JSON list too; the contract names objects.
pub(crate) fn json_object<T: DeserializeOwned>(json: &str) -> Result<T, serde_json::Error> {
    let object: Map<String, Value> = serde_json::from_str(json)?;
    serde_json::from_value(Value::Object(object))
}

/// A caller that panicked leaves no half-written state behind these locks.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `https`, or `http` on `127.0.0.1`, `[::1]` or `localhost`, and no user name.
pub(crate) fn is_https_or_local(address: &str) -> bool {
    // The parser accepts and repairs these; an address with them is a mistake or a trick.
    if address.contains(|c: char| c == '\\' || c.is_whitespace() || c.is_control()) {
        return false;
    }
    let Ok(url) = Url::parse(address) else {
        return false;
    };
    let host_is_ours = match (url.scheme(), url.host()) {
        ("https", host) => host.is_some(),
        ("http", Some(Host::Ipv4(ip))) => ip == Ipv4Addr::LOCALHOST,
        ("http", Some(Host::Ipv6(ip))) => ip == Ipv6Addr::LOCALHOST,
        ("http", Some(Host::Domain(name))) => name == "localhost",
        _ => false,
    };
    host_is_ours && address.contains("://") && url.username().is_empty() && url.password().is_none()
}
