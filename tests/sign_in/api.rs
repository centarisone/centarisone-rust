use centarisone::core::UreqFetch;
use centarisone::verify::{
    CheckError, RejectReason, Resource, Verifier, VerifyError, check_permission,
};
use serde_json::json;

use crate::issuer::*;

#[test]
fn an_api_checks_a_token_and_asks_for_a_permission() {
    let issuer = FakeIssuer::start();
    let verifier = Verifier::new(issuer.url(), PROJECT, UreqFetch).unwrap();
    let token = issuer.access_token(PERSON);
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| assert_eq!(verifier.verify_access_token(&token).unwrap().sub, PERSON));
        }
    });
    assert_eq!(issuer.seen(KEYS).len(), 1);

    let resource = || Resource {
        kind: "outlet",
        id: "o1",
        attributes: json!({}),
    };
    let ask = || {
        let url = issuer.url();
        check_permission(&UreqFetch, url, &token, "stock.read", resource(), json!({}))
    };
    assert!(ask().unwrap().allowed);
    let sent = &issuer.seen(AUTHZ)[0];
    assert_eq!(sent.authorization, Some(format!("Bearer {token}")));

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
    let verifier = Verifier::new(issuer.url(), PROJECT, UreqFetch).unwrap();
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
