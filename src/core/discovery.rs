//! Parsing a centarisone OIDC discovery document. Contract: `contract/auth/core/discovery.md`.

use serde::Deserialize;
use url::Url;

use super::{CoreError, json_object};

/// The fields a client needs out of `/.well-known/openid-configuration`. Unknown fields in the
/// source document are ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    /// Never hardcoded by a caller (e.g. as `/oauth/v2/keys`) — always read from here, since
    /// centarisone may move it.
    pub jwks_uri: String,
    pub revocation_endpoint: Option<String>,
    pub end_session_endpoint: Option<String>,
}

/// Mirrors the wire shape; every field required here is required in [`Discovery`]. `#[serde(deny_unknown_fields)]`
/// is deliberately NOT set — a future discovery field must not break an older client.
#[derive(Deserialize)]
struct Raw {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    #[serde(default)]
    revocation_endpoint: Option<String>,
    #[serde(default)]
    end_session_endpoint: Option<String>,
}

/// Parses a discovery document. Fails if the JSON is not an object, any of the four required
/// fields is missing or not a string, or an endpoint is not on the origin of `issuer`: codes,
/// refresh tokens and client secrets go to these addresses.
pub fn parse_discovery(json: &str) -> Result<Discovery, CoreError> {
    let raw: Raw = json_object(json).map_err(|e| CoreError::Discovery(e.to_string()))?;
    let issuer =
        Url::parse(&raw.issuer).map_err(|_| CoreError::Discovery("issuer is not a URL".into()))?;
    let endpoints = [
        ("authorization_endpoint", Some(&raw.authorization_endpoint)),
        ("token_endpoint", Some(&raw.token_endpoint)),
        ("jwks_uri", Some(&raw.jwks_uri)),
        ("revocation_endpoint", raw.revocation_endpoint.as_ref()),
        ("end_session_endpoint", raw.end_session_endpoint.as_ref()),
    ];
    for (name, endpoint) in endpoints {
        if endpoint.is_some_and(|e| !on_origin_of(&issuer, e)) {
            return Err(CoreError::Discovery(format!(
                "{name} is not on the origin of the issuer"
            )));
        }
    }
    Ok(Discovery {
        issuer: raw.issuer,
        authorization_endpoint: raw.authorization_endpoint,
        token_endpoint: raw.token_endpoint,
        jwks_uri: raw.jwks_uri,
        revocation_endpoint: raw.revocation_endpoint,
        end_session_endpoint: raw.end_session_endpoint,
    })
}

fn on_origin_of(issuer: &Url, endpoint: &str) -> bool {
    Url::parse(endpoint).is_ok_and(|e| {
        e.origin() == issuer.origin() && e.username().is_empty() && e.password().is_none()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::vector_path;
    use serde_json::Value;
    use std::fs;

    #[derive(serde::Deserialize)]
    struct Case {
        name: String,
        document: Value,
        #[serde(default)]
        error: bool,
        issuer: Option<String>,
        authorization_endpoint: Option<String>,
        token_endpoint: Option<String>,
        jwks_uri: Option<String>,
        revocation_endpoint: Option<String>,
        end_session_endpoint: Option<String>,
    }

    fn fixture_path() -> std::path::PathBuf {
        vector_path("core/testcases/discovery.json")
    }

    #[test]
    fn matches_spec_fixture() {
        let raw = fs::read_to_string(fixture_path()).expect("read core/testcases/discovery.json");
        let cases: Vec<Case> = serde_json::from_str(&raw).expect("parse fixture");
        assert!(!cases.is_empty(), "fixture must not be empty");

        for case in cases {
            let doc = case.document.to_string();
            let result = parse_discovery(&doc);
            if case.error {
                assert!(
                    result.is_err(),
                    "case {:?} should have failed to parse",
                    case.name
                );
                continue;
            }
            let d = result.unwrap_or_else(|e| panic!("case {:?} should parse: {e}", case.name));
            assert_eq!(d.issuer, case.issuer.unwrap(), "case {:?}", case.name);
            assert_eq!(
                d.authorization_endpoint,
                case.authorization_endpoint.unwrap(),
                "case {:?}",
                case.name
            );
            assert_eq!(
                d.token_endpoint,
                case.token_endpoint.unwrap(),
                "case {:?}",
                case.name
            );
            assert_eq!(d.jwks_uri, case.jwks_uri.unwrap(), "case {:?}", case.name);
            assert_eq!(
                (d.revocation_endpoint, d.end_session_endpoint),
                (case.revocation_endpoint, case.end_session_endpoint),
                "case {:?}",
                case.name
            );
        }
    }

    #[test]
    fn a_list_and_an_endpoint_with_a_user_name_are_refused() {
        let list = r#"["https://a.example","https://a.example/a","https://a.example/t","https://a.example/k",null,null]"#;
        assert!(parse_discovery(list).is_err());
        let user = r#"{"issuer":"https://a.example","authorization_endpoint":"https://a.example/a",
            "token_endpoint":"https://x:y@a.example/t","jwks_uri":"https://a.example/k"}"#;
        assert!(parse_discovery(user).is_err());
    }
}
