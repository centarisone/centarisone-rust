//! A thin client for `POST /api/v1/authz/check`. Contract: `contract/auth/verify/authz-check.md`.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

use crate::core::{CoreError, HttpFetch, issuer_base, json_object};

/// `reason` the response gives for an allow/deny decision (`contract/auth/verify/authz-check.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Reason {
    Role,
    Policy,
    DeniedByPolicy,
    NoGrant,
}

/// A denial is a `Decision` too: read `allowed`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
#[non_exhaustive]
pub struct Decision {
    pub allowed: bool,
    pub reason: Reason,
    /// The role key or policy name, when `reason` is `role`, `policy` or `denied_by_policy`.
    /// For a log or a message; it can be absent.
    pub by: Option<String>,
}

#[derive(Debug, Clone, Error)]
#[non_exhaustive]
pub enum CheckError {
    /// HTTP 401, or a token that cannot be sent: it is empty or not visible ASCII.
    #[error("the access token is invalid or expired")]
    Unauthorized,
    /// HTTP 403: no organization selected, or access to it has ended.
    #[error("no organization selected, or access to it has ended")]
    Forbidden,
    /// Anything else: a status this client doesn't know how to read as a decision, or a 200
    /// whose body isn't the envelope this client expects.
    #[error("unexpected response (status {status}): {detail}")]
    Unexpected { status: u16, detail: String },
    #[error(transparent)]
    Core(#[from] CoreError),
}

/// The thing that the permission is about.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Resource<'a> {
    pub kind: &'a str,
    pub id: &'a str,
    /// Passed through untouched; the policies of the project read them.
    pub attributes: Value,
}

impl<'a> Resource<'a> {
    pub fn new(kind: &'a str, id: &'a str) -> Self {
        Self::with_attributes(kind, id, Value::Object(Map::new()))
    }

    pub fn with_attributes(kind: &'a str, id: &'a str, attributes: Value) -> Self {
        Self {
            kind,
            id,
            attributes,
        }
    }
}

#[derive(Deserialize)]
struct DataEnvelope {
    allowed: bool,
    reason: Reason,
    #[serde(default)]
    by: Value,
}

#[derive(Deserialize)]
struct ResponseEnvelope {
    r#type: String,
    code: String,
    data: Map<String, Value>,
}

/// POSTs to `<issuer_url>/api/v1/authz/check`. Leave out `resource` and `context` when the
/// permission needs none.
///
/// Give it an `http` of its own. With the one of a [`Verifier`](super::Verifier) or a sign-in
/// client, permission checks that hang take up the requests that those need.
pub fn check_permission(
    http: &impl HttpFetch,
    issuer_url: &str,
    access_token: &str,
    permission: &str,
    resource: Option<&Resource<'_>>,
    context: Option<&Value>,
) -> Result<Decision, CheckError> {
    let url = format!("{}/api/v1/authz/check", issuer_base(issuer_url)?);
    if access_token.is_empty() || !access_token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(CheckError::Unauthorized);
    }
    let mut body = serde_json::json!({ "permission": permission });
    if let Some(resource) = resource {
        body["resource"] = serde_json::json!({
            "type": resource.kind,
            "id": resource.id,
            "attributes": resource.attributes,
        });
    }
    if let Some(context) = context {
        body["context"] = context.clone();
    }
    match http.post_json_bearer(&url, access_token, &body.to_string()) {
        Ok(resp) => decode_response(resp.status, &resp.body),
        Err(CoreError::AnswerTooLarge { status, .. }) => Err(CheckError::Unexpected {
            status,
            detail: "the answer is too large".into(),
        }),
        Err(e) => Err(e.into()),
    }
}

fn decode_response(status: u16, body: &str) -> Result<Decision, CheckError> {
    let detail = match status {
        401 => return Err(CheckError::Unauthorized),
        403 => return Err(CheckError::Forbidden),
        200 => "the body is not a decision",
        _ => "non-decision status",
    };
    let decision = (status == 200).then(|| read_decision(body)).flatten();
    decision.ok_or_else(|| CheckError::Unexpected {
        status,
        detail: detail.into(),
    })
}

fn read_decision(body: &str) -> Option<Decision> {
    let envelope: ResponseEnvelope = json_object(body).ok()?;
    if envelope.r#type != "success" || envelope.code != "success" {
        return None;
    }
    let data: DataEnvelope = serde_json::from_value(Value::Object(envelope.data)).ok()?;
    let allows = matches!(data.reason, Reason::Role | Reason::Policy);
    (data.allowed == allows).then(|| Decision {
        allowed: allows,
        reason: data.reason,
        by: data.by.as_str().map(str::to_string),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::vector_path;
    use std::fs;

    #[derive(serde::Deserialize)]
    struct Case {
        name: String,
        status: u16,
        body: String,
        outcome: String,
        #[serde(default)]
        allowed: Option<bool>,
        #[serde(default)]
        reason: Option<String>,
        #[serde(default)]
        by: Option<String>,
    }

    fn fixture() -> Vec<Case> {
        let path = vector_path("verify/testcases/authz-check.json");
        let raw = fs::read_to_string(&path).expect("read verify/testcases/authz-check.json");
        serde_json::from_str(&raw).expect("parse authz-check.json fixture")
    }

    fn decision_reason(s: &str) -> Reason {
        match s {
            "role" => Reason::Role,
            "policy" => Reason::Policy,
            "denied_by_policy" => Reason::DeniedByPolicy,
            "no_grant" => Reason::NoGrant,
            other => panic!("unknown reason {other:?}"),
        }
    }

    #[test]
    fn matches_spec_fixture() {
        let cases = fixture();
        assert!(!cases.is_empty());

        for case in &cases {
            let result = decode_response(case.status, &case.body);
            match case.outcome.as_str() {
                "decision" => {
                    let d = result
                        .unwrap_or_else(|e| panic!("case {:?} should decide: {e}", case.name));
                    assert_eq!(d.allowed, case.allowed.unwrap(), "case {:?}", case.name);
                    assert_eq!(
                        d.reason,
                        decision_reason(case.reason.as_deref().unwrap()),
                        "case {:?}",
                        case.name
                    );
                    assert_eq!(d.by, case.by, "case {:?}", case.name);
                }
                "rejected" => {
                    let err = result
                        .err()
                        .unwrap_or_else(|| panic!("case {:?} should be rejected", case.name));
                    match (case.reason.as_deref().unwrap(), &err) {
                        ("unauthorized", CheckError::Unauthorized) => {}
                        ("forbidden", CheckError::Forbidden) => {}
                        ("unexpected", CheckError::Unexpected { .. }) => {}
                        (reason, err) => {
                            panic!("case {:?}: reason {reason:?} got {err}", case.name)
                        }
                    }
                }
                other => panic!("unknown expected outcome {other:?} in case {:?}", case.name),
            }
        }
    }

    #[test]
    fn a_broken_decision_never_allows() {
        for data in [
            r#"{"allowed":"true","reason":"role"}"#,
            r#"{"allowed":1,"reason":"role"}"#,
            r#"{"allowed":null,"reason":"role"}"#,
            r#"{"reason":"role"}"#,
            r#"{"allowed":true}"#,
            r#"{"allowed":true,"reason":"another"}"#,
            "[true,\"role\"]",
            "null",
        ] {
            let got = decode_response(
                200,
                &format!(r#"{{"type":"success","code":"success","data":{data}}}"#),
            );
            assert!(matches!(got, Err(CheckError::Unexpected { .. })), "{data}");
        }
    }

    #[test]
    fn type_and_code_must_both_be_success() {
        for (kind, code) in [("api_error", "success"), ("success", "internal")] {
            let data = r#"{"allowed":true,"reason":"role"}"#;
            let body = format!(r#"{{"type":"{kind}","code":"{code}","data":{data}}}"#);
            let got = decode_response(200, &body);
            assert!(matches!(got, Err(CheckError::Unexpected { .. })), "{body}");
        }
    }
}
