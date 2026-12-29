//! Loopback redirect URI matching, mirroring `centarisone`'s own server-side rule so this client
//! never builds a request centarisone would then reject. Contract:
//! `contract/auth/pkce/redirect-uri.md`.

use std::net::{Ipv4Addr, Ipv6Addr};

use url::{Host, Url};

/// `requested` is allowed against `registered` for a public client: identical, or both `http`
/// to the same loopback IP literal differing only in port. The literal hostname `localhost`
/// gets no such exception (RFC 8252 §8.3).
pub fn allows_redirect(registered: &str, requested: &str) -> bool {
    registered == requested || same_loopback(registered, requested)
}

/// `registered` is `requested` but for the port, and both are `http` to a loopback IP literal.
fn same_loopback(registered: &str, requested: &str) -> bool {
    match (without_port(registered), without_port(requested)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

fn without_port(s: &str) -> Option<Url> {
    let mut u = Url::parse(s).ok()?;
    let loopback = match u.host() {
        Some(Host::Ipv4(ip)) => ip == Ipv4Addr::LOCALHOST,
        Some(Host::Ipv6(ip)) => ip == Ipv6Addr::LOCALHOST,
        _ => false,
    };
    if u.scheme() != "http" || !loopback || u.fragment().is_some() {
        return None;
    }
    u.set_port(None).ok()?;
    Some(u)
}

/// `true` if `uri`'s host is the literal hostname `localhost` — may not resolve to loopback
/// (RFC 8252 §8.3).
pub fn is_literal_localhost(uri: &str) -> bool {
    Url::parse(uri)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.eq_ignore_ascii_case("localhost")))
        .unwrap_or(false)
}

/// `true` only for a redirect URI this crate's own authorize request may legitimately build: `http`
/// to the literal loopback IP (`127.0.0.1` or `::1`), any port, no fragment, no user name. It is
/// the allowlist a caller's own `redirect_uri` must satisfy before `begin_login` uses it. **Not**
/// satisfied by the hostname `localhost` (use [`is_literal_localhost`] to explain that specific
/// rejection) and **not** satisfied by any non-loopback host, including a fully remote one.
pub fn is_loopback_http_uri(uri: &str) -> bool {
    without_port(uri).is_some_and(|u| u.username().is_empty() && u.password().is_none())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::vector_path;
    use std::fs;

    #[derive(serde::Deserialize)]
    struct Case {
        name: String,
        registered: String,
        requested: String,
        allowed: bool,
    }

    #[test]
    fn matches_spec_fixture() {
        let path = vector_path("pkce/testcases/redirect-uri.json");
        let raw = fs::read_to_string(&path).expect("read pkce/testcases/redirect-uri.json");
        let cases: Vec<Case> = serde_json::from_str(&raw).expect("parse fixture");
        assert!(!cases.is_empty());

        for case in &cases {
            assert_eq!(
                allows_redirect(&case.registered, &case.requested),
                case.allowed,
                "case {:?}",
                case.name
            );
        }
    }

    #[test]
    fn only_the_two_addresses_of_the_contract_are_loopback() {
        assert!(!is_loopback_http_uri("http://127.0.0.2:5000/callback"));
        assert!(!is_loopback_http_uri("http://user@127.0.0.1:5000/callback"));
        assert!(!is_loopback_http_uri("http://127.0.0.1:5000/callback#x"));
    }

    #[test]
    fn literal_localhost_is_detected() {
        assert!(is_literal_localhost("http://localhost:0/callback"));
        assert!(!is_literal_localhost("http://127.0.0.1:0/callback"));
        assert!(!is_literal_localhost("http://[::1]:0/callback"));
    }
}
