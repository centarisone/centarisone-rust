use std::sync::Arc;
use std::time::{Duration, Instant};

use centarisone::core::{CoreError, MAX_ANSWER_BYTES, UreqFetch};
use centarisone::verify::{
    CheckError, RejectReason, Resource, Verifier, VerifyError, check_permission,
};
use serde_json::{Value, json};

use crate::issuer::*;

#[test]
fn an_api_checks_a_token_and_asks_for_a_permission() {
    let issuer = FakeIssuer::start();
    let verifier = Verifier::new(issuer.url(), PROJECT, UreqFetch::default()).unwrap();
    let token = issuer.access_token(PERSON);
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| assert_eq!(verifier.verify_access_token(&token).unwrap().sub, PERSON));
        }
    });
    assert_eq!(issuer.seen(KEYS).len(), 1);

    let http = UreqFetch::default();
    let outlet = Resource::new("outlet", "o1");
    let ask = || {
        check_permission(
            &http,
            issuer.url(),
            &token,
            "stock.read",
            Some(&outlet),
            None,
        )
    };
    assert!(ask().unwrap().allowed);
    let sent = &issuer.seen(AUTHZ)[0];
    assert_eq!(sent.authorization, Some(format!("Bearer {token}")));
    let body: Value = serde_json::from_str(&sent.body).unwrap();
    let resource = json!({"type": "outlet", "id": "o1", "attributes": {}});
    assert_eq!(
        body,
        json!({"permission": "stock.read", "resource": resource})
    );

    let elsewhere = FakeIssuer::start();
    let to = format!("{}{AUTHZ}", elsewhere.url());
    issuer.reply(AUTHZ, Reply::Redirect(307, to));
    assert!(matches!(
        ask(),
        Err(CheckError::Unexpected { status: 307, .. })
    ));
    assert!(elsewhere.seen(AUTHZ).is_empty());
}

#[test]
fn a_refused_token_and_keys_that_cannot_be_read_are_told_apart() {
    let issuer = FakeIssuer::start();
    let verifier = Verifier::new(issuer.url(), PROJECT, UreqFetch::default()).unwrap();
    issuer.reply(KEYS, Reply::Answer(503, String::new()));
    match verifier.verify_access_token(&issuer.access_token(PERSON)) {
        Err(VerifyError::Core(e)) => assert!(e.is_unavailable()),
        other => panic!("got {other:?}"),
    }
    let fetches = issuer.seen(KEYS).len();
    for token in ["", "a.b.c", "SENTINEL"] {
        assert!(matches!(
            verifier.verify_access_token(token),
            Err(VerifyError::Rejected(RejectReason::Signature))
        ));
    }
    assert_eq!(issuer.seen(KEYS).len(), fetches);
}

#[test]
fn a_verifier_is_made_without_a_request_and_works_once_the_issuer_is_back() {
    let issuer = FakeIssuer::start();
    issuer.reply(DISCOVERY, Reply::Answer(503, String::new()));
    let http = Arc::new(UreqFetch::default());
    let verifier = Verifier::new(issuer.url(), PROJECT, http).unwrap();
    assert!(issuer.seen(DISCOVERY).is_empty());
    let token = issuer.access_token(PERSON);
    let start = Instant::now();
    for _ in 0..3 {
        match verifier.verify_access_token(&token) {
            Err(VerifyError::Core(e)) => assert!(e.is_unavailable()),
            other => panic!("got {other:?}"),
        }
    }
    // A failure is shared for one second, and a slow machine may need more for three calls.
    let most = 1 + start.elapsed().as_secs() as usize;
    assert!(issuer.seen(DISCOVERY).len() <= most, "a failure is shared");
    issuer.answer_again(DISCOVERY);
    std::thread::sleep(Duration::from_millis(1100));
    assert!(verifier.verify_access_token(&token).is_ok());
}

#[test]
fn a_wrong_configuration_is_refused_and_its_password_is_not_shown() {
    let refused = [
        ("https://auth.example.com", ""),
        ("http://auth.example.com", PROJECT),
        ("https://person:SENTINEL@auth.example.com", PROJECT),
        ("https://auth.example.com?SENTINEL", PROJECT),
        ("SENTINEL", PROJECT),
    ];
    for (address, audience) in refused {
        let got = Verifier::new(address, audience, UreqFetch::default()).unwrap_err();
        assert!(matches!(
            got,
            VerifyError::Core(CoreError::InvalidConfig(_))
        ));
        assert!(!format!("{got} {got:?}").contains("SENTINEL"));
        if audience == PROJECT {
            let http = UreqFetch::default();
            let got = check_permission(&http, address, "t", "p", None, None).unwrap_err();
            assert!(matches!(got, CheckError::Core(CoreError::InvalidConfig(_))));
            assert!(!format!("{got} {got:?}").contains("SENTINEL"));
        }
    }
}

#[test]
fn a_token_that_cannot_be_sent_is_unauthorized_without_a_request() {
    let issuer = FakeIssuer::start();
    let http = UreqFetch::default();
    for token in ["", "a b", "a\r\nX: y", "\u{e9}", "a\t"] {
        let got = check_permission(&http, issuer.url(), token, "p", None, None);
        assert!(matches!(got, Err(CheckError::Unauthorized)), "{token:?}");
    }
    assert!(issuer.seen(AUTHZ).is_empty());
}

#[test]
fn a_document_of_another_issuer_says_nothing_about_the_token() {
    let issuer = FakeIssuer::start();
    let document = json!({
        "issuer": "https://evil.example.com",
        "authorization_endpoint": "https://evil.example.com/a",
        "token_endpoint": "https://evil.example.com/t",
        "jwks_uri": "https://evil.example.com/k",
    });
    issuer.reply(DISCOVERY, Reply::Answer(200, document.to_string()));
    let verifier = Verifier::new(issuer.url(), PROJECT, UreqFetch::default()).unwrap();
    match verifier.verify_access_token(&issuer.access_token(PERSON)) {
        Err(VerifyError::Core(e)) => assert!(e.is_unavailable()),
        other => panic!("got {other:?}"),
    }
}

#[test]
fn a_permission_answer_that_is_too_large_is_unexpected() {
    let issuer = FakeIssuer::start();
    let http = UreqFetch::default();
    issuer.reply(AUTHZ, Reply::Answer(200, "x".repeat(MAX_ANSWER_BYTES + 1)));
    let got = check_permission(&http, issuer.url(), "t", "p", None, None);
    assert!(matches!(
        got,
        Err(CheckError::Unexpected { status: 200, .. })
    ));
}
