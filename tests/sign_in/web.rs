use centarisone::core::{MAX_ANSWER_BYTES, UreqFetch};
use centarisone::verify::{IdTokenReason, RejectReason};
use centarisone::web::{
    LoginAttempt, LoginOptions, ServiceClient, ServiceConfig, SignIn, WebClient, WebError,
};
use serde_json::json;
use std::time::{Duration, Instant};

use crate::issuer::*;

fn start(client: &WebClient<UreqFetch>) -> LoginAttempt {
    client.begin_login(&LoginOptions::default()).unwrap()
}

fn sign_in(issuer: &FakeIssuer, client: &WebClient<UreqFetch>) -> Result<SignIn, WebError> {
    let attempt = start(client);
    let back = issuer.browser(&attempt.authorize_url);
    client.exchange_code(&attempt, &back.code, &back.state, Some(&back.iss))
}

#[test]
fn a_whole_sign_in_from_start_to_sign_out() {
    let issuer = FakeIssuer::start();
    let client = issuer.web_client();

    // The callback is another request: only what was stored is left of the attempt.
    let stored = serde_json::to_string(&start(&client)).unwrap();
    let attempt: LoginAttempt = serde_json::from_str(&stored).unwrap();
    let back = issuer.browser(&attempt.authorize_url);
    let signed_in = client
        .exchange_code(&attempt, &back.code, &back.state, Some(&back.iss))
        .unwrap();
    assert_eq!(signed_in.id_claims.sub, PERSON);
    assert_eq!(signed_in.id_claims.aud, CLIENT);
    assert_eq!(signed_in.access_claims.aud, PROJECT);
    assert_eq!(signed_in.expires_in, Some(900));
    let form = issuer.seen(TOKEN)[0].form();
    assert_eq!(form.len(), 4, "neither client_id nor secret is in the body");

    let first = signed_in.refresh_token.unwrap();
    let refreshed = client.refresh(&first).unwrap();
    assert_ne!(refreshed.refresh_token, first);
    assert_eq!(refreshed.access_claims.sub, PERSON);

    client.revoke(&refreshed.refresh_token).unwrap();
    let revoked = &issuer.seen(REVOKE)[0];
    assert!(revoked.authorization.is_some());
    assert_eq!(revoked.form()["token_type_hint"], "refresh_token");
    let again = client.refresh(&refreshed.refresh_token);
    assert!(matches!(again, Err(WebError::InvalidGrant)));

    let address = client
        .sign_out_url(
            Some(&signed_in.id_token),
            Some("https://app.example.com/"),
            None,
        )
        .unwrap();
    assert!(address.starts_with(&format!("{}/oidc/v1/end_session?client_id=", issuer.url())));
    assert_eq!(issuer.seen(KEYS).len(), 1, "the keys are cached");
}

#[test]
fn threads_share_one_client_and_one_key_fetch() {
    let issuer = FakeIssuer::start();
    let client = issuer.web_client();
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| sign_in(&issuer, &client).unwrap());
        }
    });
    assert_eq!(issuer.seen(KEYS).len(), 1);
}

#[test]
fn a_service_account_gets_its_own_token() {
    let issuer = FakeIssuer::start();
    let client = issuer.web_client();
    assert_eq!(
        client.client_credentials().unwrap().access_claims.sub,
        CLIENT
    );

    issuer.change_access_claims(|c| c["sub"] = json!(PERSON));
    assert!(matches!(
        client.client_credentials(),
        Err(WebError::AccessTokenRefused(RejectReason::WrongSubject))
    ));
}

#[test]
fn a_service_needs_no_redirect_address() {
    let issuer = FakeIssuer::start();
    let service = issuer.service_client();
    assert!(issuer.seen(DISCOVERY).is_empty());

    let token = service.client_credentials().unwrap();
    assert_eq!(token.access_claims.sub, CLIENT);
    assert_eq!(token.access_claims.client_id, CLIENT);
    assert_eq!(token.access_claims.aud, PROJECT);
    let sent = &issuer.seen(TOKEN)[0];
    assert!(sent.authorization.is_some());
    assert_eq!(sent.form().len(), 1);
    assert_eq!(sent.form()["grant_type"], "client_credentials");

    issuer.change_access_claims(|c| c["sub"] = json!(PERSON));
    assert!(matches!(
        service.client_credentials(),
        Err(WebError::AccessTokenRefused(RejectReason::WrongSubject))
    ));
}

#[test]
fn a_service_with_a_wrong_setting_is_refused() {
    let good = ["https://auth.example.com", CLIENT, "secret", PROJECT];
    for (at, wrong) in [(0, "http://auth.example.com"), (1, ""), (2, ""), (3, "123")] {
        let mut settings = good;
        settings[at] = wrong;
        let [issuer, client_id, client_secret, project_number] = settings;
        let config = ServiceConfig::new(issuer, client_id, client_secret, project_number);
        let got = ServiceClient::new(config, UreqFetch::default());
        assert!(matches!(got, Err(WebError::InvalidConfig(_))), "{wrong:?}");
    }
}

#[test]
fn no_request_goes_out_for_a_callback_that_is_not_ours() {
    let issuer = FakeIssuer::start();
    let client = issuer.web_client();
    let attempt = start(&client);
    let back = issuer.browser(&attempt.authorize_url);
    let good = Some(back.iss.as_str());
    let two_slashes = format!("{}//", back.iss);

    for state in ["", "another", &back.state[1..]] {
        let got = client.exchange_code(&attempt, &back.code, state, good);
        assert!(matches!(got, Err(WebError::StateMismatch)));
    }
    let evil = Some("https://evil.example.com");
    for iss in [None, Some(""), evil, Some(&*two_slashes)] {
        let got = client.exchange_code(&attempt, &back.code, &back.state, iss);
        assert!(matches!(got, Err(WebError::IssuerMismatch)));
        let got = client.check_callback(&attempt, &back.state, iss);
        assert!(matches!(got, Err(WebError::IssuerMismatch)));
    }
    let got = client.check_callback(&attempt, "another", good);
    assert!(matches!(got, Err(WebError::StateMismatch)));
    assert!(client.check_callback(&attempt, &back.state, good).is_ok());
    let changes: [fn(&mut LoginAttempt); 2] = [
        |a| a.issuer = "https://evil.example.com".into(),
        |a| a.client_id = "another".into(),
    ];
    for change in changes {
        let mut other = attempt.clone();
        change(&mut other);
        let got = client.exchange_code(&other, &back.code, &back.state, good);
        assert!(matches!(got, Err(WebError::AttemptMismatch)));
    }
    let got = client.exchange_code(&attempt, "", &back.state, good);
    assert!(matches!(got, Err(WebError::InvalidArgument(_))));
    assert!(matches!(
        client.refresh(""),
        Err(WebError::InvalidArgument(_))
    ));
    assert!(matches!(
        client.revoke(""),
        Err(WebError::InvalidArgument(_))
    ));
    let mut no_state = attempt.clone();
    no_state.state.clear();
    let got = client.exchange_code(&no_state, &back.code, "", good);
    assert!(matches!(got, Err(WebError::StateMismatch)));

    assert!(issuer.seen(TOKEN).is_empty());
    assert!(issuer.seen(REVOKE).is_empty());
    assert!(issuer.seen(KEYS).is_empty());
}

#[test]
fn one_slash_at_the_end_of_the_issuer_makes_no_difference() {
    let issuer = FakeIssuer::start();
    let mut config = issuer.config();
    config.issuer += "/";
    let client = WebClient::new(config, UreqFetch::default()).unwrap();
    for iss in [issuer.url().to_string(), format!("{}/", issuer.url())] {
        let attempt = start(&client);
        let back = issuer.browser(&attempt.authorize_url);
        let got = client.exchange_code(&attempt, &back.code, &back.state, Some(&iss));
        assert_eq!(got.unwrap().id_claims.iss, issuer.url());
    }
}

#[test]
fn a_new_signing_key_is_found_and_an_unknown_one_is_refused() {
    let issuer = FakeIssuer::start();
    let client = issuer.web_client();
    let keys = |kid: &str| {
        let key = json!({"kid": kid, "kty": "RSA", "n": public_modulus(), "e": "AQAB"});
        Reply::Answer(200, json!({"keys": [key]}).to_string())
    };
    issuer.reply(KEYS, keys("old"));
    assert!(matches!(
        sign_in(&issuer, &client),
        Err(WebError::IdTokenRefused(IdTokenReason::Signature))
    ));
    assert_eq!(
        issuer.seen(KEYS).len(),
        2,
        "one more fetch for the unknown kid"
    );

    issuer.reply(KEYS, keys("k1"));
    sign_in(&issuer, &client).unwrap();
    assert_eq!(issuer.seen(KEYS).len(), 3, "no pause for a new token");
}

#[test]
fn right_after_a_rotation_slow_keys_cost_nobody_a_code_or_refresh_token() {
    let issuer = FakeIssuer::start();
    let other = issuer.web_client();
    let refresh_token = || sign_in(&issuer, &other).unwrap().refresh_token.unwrap();
    let tokens = [refresh_token(), refresh_token()];

    let client = issuer.web_client();
    let old = json!({"kid": "old", "kty": "RSA", "n": public_modulus(), "e": "AQAB"});
    issuer.reply(KEYS, Reply::Answer(200, json!({"keys": [old]}).to_string()));
    assert!(client.client_credentials().is_err());
    let before = issuer.seen(KEYS).len();

    issuer.reply(KEYS, Reply::Late(Duration::from_secs(3)));
    std::thread::scope(|s| {
        for token in &tokens {
            s.spawn(|| client.refresh(token).unwrap());
        }
        for _ in 0..2 {
            s.spawn(|| sign_in(&issuer, &client).unwrap());
        }
    });
    assert_eq!(issuer.seen(KEYS).len(), before + 1);
}

#[test]
fn an_access_token_in_place_of_the_id_token_is_refused() {
    let issuer = FakeIssuer::start();
    let client = issuer.web_client();
    let token = issuer.access_token(PERSON);
    let body = json!({"access_token": token, "id_token": token, "token_type": "Bearer"});
    issuer.reply(TOKEN, Reply::Answer(200, body.to_string()));
    assert!(matches!(
        sign_in(&issuer, &client),
        Err(WebError::IdTokenRefused(IdTokenReason::WrongTyp))
    ));
}

#[test]
fn no_request_goes_out_for_wrong_options_or_a_wrong_configuration() {
    let issuer = FakeIssuer::start();
    let mut config = issuer.config();
    config.client_secret.clear();
    let got = WebClient::new(config, UreqFetch::default());
    assert!(matches!(got, Err(WebError::InvalidConfig(_))));
    assert!(issuer.seen(DISCOVERY).is_empty());

    let client = issuer.web_client();
    let mut options = LoginOptions::default();
    options.organization_number = Some("123".into());
    let got = client.begin_login(&options);
    assert!(matches!(got, Err(WebError::InvalidArgument(_))));
    let mut options = LoginOptions::default();
    options.scopes = Some(vec![]);
    let got = client.begin_login(&options);
    assert!(matches!(got, Err(WebError::InvalidArgument(_))));
    assert!(issuer.seen(DISCOVERY).is_empty());
    start(&client);
    start(&client);
    assert_eq!(issuer.seen(DISCOVERY).len(), 1);
    assert!(issuer.seen(TOKEN).is_empty());
}

#[test]
fn every_attempt_has_its_own_secrets() {
    let issuer = FakeIssuer::start();
    let client = issuer.web_client();
    let (a, b) = (start(&client), start(&client));
    assert_ne!(a.state, b.state);
    assert_ne!(a.nonce, b.nonce);
    assert_ne!(a.code_verifier, b.code_verifier);
}

#[test]
fn an_id_token_that_is_not_for_this_sign_in_is_refused() {
    let cases: [(Change, IdTokenReason); 5] = [
        (
            |c| c["iss"] = json!("https://x"),
            IdTokenReason::WrongIssuer,
        ),
        (|c| c["aud"] = json!(PROJECT), IdTokenReason::WrongAudience),
        (|c| c["exp"] = json!(now() - 1), IdTokenReason::Expired),
        (|c| c["nonce"] = json!("another"), IdTokenReason::WrongNonce),
        (|c| c["sub"] = json!(""), IdTokenReason::NoSubject),
    ];
    let issuer = FakeIssuer::start();
    let client = issuer.web_client();
    for (change, want) in cases {
        issuer.change_id_claims(change);
        match sign_in(&issuer, &client) {
            Err(WebError::IdTokenRefused(got)) => assert_eq!(got, want),
            other => panic!("want {want:?}, got {other:?}"),
        }
    }
}

#[test]
fn an_access_token_that_is_not_for_this_sign_in_is_refused() {
    let cases: [(Change, RejectReason); 5] = [
        (|c| c["iss"] = json!("https://x"), RejectReason::WrongIssuer),
        (|c| c["aud"] = json!(CLIENT), RejectReason::WrongAudience),
        (|c| c["exp"] = json!(now() - 1), RejectReason::Expired),
        (
            |c| c["client_id"] = json!("another"),
            RejectReason::WrongClient,
        ),
        (
            |c| c["sub"] = json!("1000000000000002"),
            RejectReason::WrongSubject,
        ),
    ];
    let issuer = FakeIssuer::start();
    let client = issuer.web_client();
    for (change, want) in cases {
        issuer.change_access_claims(change);
        match sign_in(&issuer, &client) {
            Err(WebError::AccessTokenRefused(got)) => assert_eq!(got, want),
            other => panic!("want {want:?}, got {other:?}"),
        }
    }
}

#[test]
fn a_refreshed_access_token_is_checked_too() {
    let issuer = FakeIssuer::start();
    let client = issuer.web_client();
    let signed_in = sign_in(&issuer, &client).unwrap();
    issuer.change_access_claims(|c| c["client_id"] = json!("another"));
    assert!(matches!(
        client.refresh(&signed_in.refresh_token.unwrap()),
        Err(WebError::AccessTokenRefused(RejectReason::WrongClient))
    ));
}

#[test]
fn an_answer_that_misses_a_token_is_unexpected() {
    let issuer = FakeIssuer::start();
    let client = issuer.web_client();
    let body = json!({"access_token": issuer.access_token(PERSON), "token_type": "Bearer"});
    issuer.reply(TOKEN, Reply::Answer(200, body.to_string()));
    let unexpected = |e: WebError| matches!(e, WebError::Unexpected { status: 200, .. });
    assert!(unexpected(sign_in(&issuer, &client).unwrap_err()));
    assert!(unexpected(client.refresh("r").unwrap_err()));
}

type Failure = (Reply, fn(&WebError) -> bool);

#[test]
fn a_code_or_refresh_token_is_sent_once_whatever_the_answer() {
    let elsewhere = FakeIssuer::start();
    let unavailable = |e: &WebError| {
        matches!(
            e,
            WebError::Unavailable {
                request_sent: true,
                ..
            }
        )
    };
    let answers: [Failure; 10] = [
        (Reply::HangUp, unavailable),
        (Reply::Answer(500, "x".into()), unavailable),
        (Reply::Answer(503, String::new()), unavailable),
        (Reply::Answer(429, String::new()), unavailable),
        (
            Reply::Answer(400, r#"{"error":"invalid_grant"}"#.into()),
            |e| matches!(e, WebError::InvalidGrant),
        ),
        (
            Reply::Answer(401, r#"{"error":"invalid_client"}"#.into()),
            |e| matches!(e, WebError::InvalidClient),
        ),
        (
            Reply::Redirect(302, format!("{}{TOKEN}", elsewhere.url())),
            |e| matches!(e, WebError::Unexpected { status: 302, .. }),
        ),
        (
            Reply::Redirect(307, format!("{}{TOKEN}", elsewhere.url())),
            |e| matches!(e, WebError::Unexpected { status: 307, .. }),
        ),
        (Reply::Redirect(308, TOKEN.into()), |e| {
            matches!(e, WebError::Unexpected { status: 308, .. })
        }),
        (Reply::Answer(200, "x".repeat(MAX_ANSWER_BYTES + 1)), |e| {
            matches!(e, WebError::Unexpected { status: 200, .. })
        }),
    ];
    for (at, (reply, expected)) in answers.into_iter().enumerate() {
        let issuer = FakeIssuer::start();
        let client = issuer.web_client();
        issuer.reply(TOKEN, reply.clone());
        issuer.reply(REVOKE, reply);
        let results = [
            sign_in(&issuer, &client).map(drop),
            client.refresh("SENTINEL-refresh").map(drop),
        ];
        for result in results {
            let err = result.unwrap_err();
            assert!(expected(&err), "answer {at}: {err:?}");
        }
        assert_eq!(issuer.seen(TOKEN).len(), 2, "answer {at}");
        // For `revoke` any 200 is a success, whatever its body.
        assert!(client.revoke("SENTINEL-refresh").is_err());
        assert_eq!(issuer.seen(REVOKE).len(), 1, "answer {at}");
    }
    assert!(elsewhere.seen(TOKEN).is_empty());
}

#[test]
fn a_used_code_and_a_wrong_secret_are_told_apart() {
    let issuer = FakeIssuer::start();
    let client = issuer.web_client();
    let attempt = start(&client);
    let back = issuer.browser(&attempt.authorize_url);
    let exchange = || client.exchange_code(&attempt, &back.code, &back.state, Some(&back.iss));
    exchange().unwrap();
    assert!(matches!(exchange(), Err(WebError::InvalidGrant)));

    let mut config = issuer.config();
    config.client_secret = "wrong".into();
    let wrong = WebClient::new(config, UreqFetch::default()).unwrap();
    let got = wrong.client_credentials();
    assert!(matches!(got, Err(WebError::InvalidClient)));
}

fn before_sending(e: &WebError) -> bool {
    matches!(
        e,
        WebError::Unavailable {
            request_sent: false,
            ..
        }
    )
}

#[test]
fn a_code_is_not_spent_when_the_keys_cannot_be_read() {
    let issuer = FakeIssuer::start();
    let client = issuer.web_client();
    issuer.reply(KEYS, Reply::Answer(503, String::new()));
    let attempt = start(&client);
    let back = issuer.browser(&attempt.authorize_url);
    let exchange = || client.exchange_code(&attempt, &back.code, &back.state, Some(&back.iss));
    assert!(before_sending(&exchange().unwrap_err()));
    assert!(before_sending(&client.refresh("r").unwrap_err()));
    assert!(issuer.seen(TOKEN).is_empty());

    issuer.answer_again(KEYS);
    std::thread::sleep(Duration::from_millis(1100));
    exchange().unwrap();
}

#[test]
fn a_refused_connection_uses_up_no_code_and_no_refresh_token() {
    let issuer = FakeIssuer::start();
    let client = issuer.web_client();
    let refresh_token = sign_in(&issuer, &client).unwrap().refresh_token.unwrap();
    let attempt = start(&client);
    let back = issuer.browser(&attempt.authorize_url);
    issuer.stop();
    let got = client.exchange_code(&attempt, &back.code, &back.state, Some(&back.iss));
    assert!(before_sending(&got.unwrap_err()));
    assert!(before_sending(&client.refresh(&refresh_token).unwrap_err()));
}

#[test]
fn keys_that_fail_after_the_code_went_out_are_told_apart() {
    let issuer = FakeIssuer::start();
    let client = issuer.web_client();
    let key = json!({"kid": "old", "kty": "RSA", "n": public_modulus(), "e": "AQAB"});
    issuer.reply(KEYS, Reply::Answer(200, json!({"keys": [key]}).to_string()));
    issuer.reply(TOKEN, Reply::Answer(503, String::new()));
    assert!(client.refresh("r").is_err());
    issuer.answer_again(TOKEN);
    issuer.reply(KEYS, Reply::Answer(503, String::new()));
    assert!(matches!(
        sign_in(&issuer, &client),
        Err(WebError::Unavailable {
            request_sent: true,
            ..
        })
    ));
}

#[test]
fn nothing_answers_at_the_issuer() {
    let mut config = FakeIssuer::start().config();
    config.issuer = "http://127.0.0.1:1".into();
    let client = WebClient::new(config, UreqFetch::default()).unwrap();
    let got = client.begin_login(&LoginOptions::default());
    assert!(before_sending(&got.unwrap_err()));
}

#[test]
fn a_discovery_document_of_another_issuer_or_behind_a_redirect_is_refused() {
    let issuer = FakeIssuer::start();
    let other = FakeIssuer::start();
    let begin = || {
        let client = issuer.web_client();
        client.begin_login(&LoginOptions::default())
    };
    let moved = format!("{}{DISCOVERY}", other.url());
    issuer.reply(DISCOVERY, Reply::Redirect(302, moved));
    assert!(before_sending(&begin().unwrap_err()));
    assert!(other.seen(DISCOVERY).is_empty());

    let document = json!({
        "issuer": "https://evil.example.com",
        "authorization_endpoint": "https://evil.example.com/a",
        "token_endpoint": "https://evil.example.com/t",
        "jwks_uri": "https://evil.example.com/k",
    });
    issuer.reply(DISCOVERY, Reply::Answer(200, document.to_string()));
    assert!(before_sending(&begin().unwrap_err()));
}

#[test]
fn a_refresh_that_brings_no_new_refresh_token_is_unexpected() {
    let issuer = FakeIssuer::start();
    let client = issuer.web_client();
    for token in [json!("old"), json!(""), json!(null)] {
        let body = json!({
            "access_token": issuer.access_token(PERSON), "token_type": "Bearer",
            "refresh_token": token,
        });
        issuer.reply(TOKEN, Reply::Answer(200, body.to_string()));
        let got = client.refresh("old");
        assert!(matches!(got, Err(WebError::Unexpected { status: 200, .. })));
    }
}

#[test]
fn revoke_and_sign_out_need_their_endpoint() {
    let issuer = FakeIssuer::start();
    let url = issuer.url();
    let document = json!({
        "issuer": url,
        "authorization_endpoint": format!("{url}/a"),
        "token_endpoint": format!("{url}{TOKEN}"),
        "jwks_uri": format!("{url}{KEYS}"),
    });
    issuer.reply(DISCOVERY, Reply::Answer(200, document.to_string()));
    let client = issuer.web_client();
    let missing = |e: WebError| matches!(e, WebError::MissingEndpoint(_));
    assert!(missing(client.revoke("r").unwrap_err()));
    assert!(missing(client.sign_out_url(None, None, None).unwrap_err()));
    assert!(issuer.seen(REVOKE).is_empty());
}

#[test]
fn is_available_asks_every_time_and_waits_three_seconds() {
    let issuer = FakeIssuer::start();
    let client = issuer.web_client();
    assert!(client.is_available());
    issuer.reply(DISCOVERY, Reply::Answer(503, String::new()));
    assert!(!client.is_available());
    issuer.reply(DISCOVERY, Reply::Answer(200, "<html>".into()));
    assert!(!client.is_available());
    assert_eq!(issuer.seen(DISCOVERY).len(), 3);

    issuer.reply(DISCOVERY, Reply::Late(Duration::from_secs(8)));
    let start = Instant::now();
    assert!(!client.is_available());
    assert!(start.elapsed() < Duration::from_millis(4500));

    issuer.stop();
    assert!(!client.is_available());
}

#[test]
fn many_callers_share_one_request_while_centarisone_hangs() {
    let issuer = FakeIssuer::start();
    let client = issuer.web_client();
    client.client_credentials().unwrap();
    issuer.reply(DISCOVERY, Reply::Late(Duration::from_secs(8)));
    std::thread::scope(|s| {
        let callers: Vec<_> = (0..70).map(|_| s.spawn(|| client.is_available())).collect();
        assert!(callers.into_iter().all(|c| !c.join().unwrap()));
    });
    assert_eq!(issuer.seen(DISCOVERY).len(), 2);
    client
        .client_credentials()
        .expect("the other calls still have room");
}
