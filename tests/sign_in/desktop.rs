use std::io::Write as _;
use std::time::Duration;

use centarisone::core::{TokenError, UreqFetch};
use centarisone::pkce::{
    LoginAttempt, PkceClient, PkceError, TokenSet, bind_loopback, wait_for_redirect,
};
use centarisone::verify::{IdClaims, IdTokenReason};
use serde_json::json;

use crate::issuer::*;

fn client(issuer: &FakeIssuer) -> PkceClient<UreqFetch> {
    PkceClient::new(issuer.url(), CLIENT, UreqFetch::default()).unwrap()
}

/// An attempt, and the callback that answers it.
fn come_back(issuer: &FakeIssuer, client: &PkceClient<UreqFetch>) -> (LoginAttempt, Callback) {
    let attempt = client
        .begin_login("http://127.0.0.1:5000/callback", None)
        .unwrap();
    let back = issuer.browser(&attempt.authorize_url);
    (attempt, back)
}

fn finish(
    client: &PkceClient<UreqFetch>,
    attempt: &LoginAttempt,
    back: &Callback,
) -> Result<(TokenSet, IdClaims), PkceError> {
    client.exchange_code(attempt, &back.code, &back.state, Some(&back.iss))
}

#[test]
fn a_whole_sign_in_through_the_loopback_listener() {
    let issuer = FakeIssuer::start();
    let client = client(&issuer);
    let (listener, redirect_uri) = bind_loopback("/callback").unwrap();
    let attempt = client.begin_login(&redirect_uri, None).unwrap();
    let back = issuer.browser(&attempt.authorize_url);

    let mut browser = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("code", &back.code),
            ("state", &back.state),
            ("iss", &back.iss),
        ])
        .finish();
    write!(browser, "GET /callback?{query} HTTP/1.1\r\n\r\n").unwrap();
    let redirected = wait_for_redirect(&listener, &attempt, Duration::from_secs(5)).unwrap();

    let exchange = || {
        let iss = redirected.iss.as_deref();
        client.exchange_code(&attempt, &redirected.code, &redirected.state, iss)
    };
    let (tokens, claims) = exchange().unwrap();
    assert_eq!(tokens.expires_in, Some(900));
    assert_eq!(claims.sub, PERSON);
    assert!(tokens.refresh_token.is_some());
    let sent = &issuer.seen(TOKEN)[0];
    assert!(sent.authorization.is_none());
    assert_eq!(sent.form()["client_id"], CLIENT);
    assert!(!sent.form().contains_key("client_secret"));

    assert!(matches!(
        exchange(),
        Err(PkceError::Token(TokenError::InvalidGrant))
    ));
}

#[test]
fn no_request_goes_out_for_a_callback_that_is_not_ours() {
    let issuer = FakeIssuer::start();
    let client = client(&issuer);
    let (attempt, back) = come_back(&issuer, &client);
    let iss = Some(back.iss.as_str());

    let got = client.exchange_code(&attempt, &back.code, "another", iss);
    assert!(matches!(got, Err(PkceError::StateMismatch)));
    let got = client.check_callback(&attempt, "another", iss);
    assert!(matches!(got, Err(PkceError::StateMismatch)));
    for iss in [None, Some("https://evil.example.com")] {
        let got = client.exchange_code(&attempt, &back.code, &back.state, iss);
        assert!(matches!(got, Err(PkceError::IssuerMismatch)));
        let got = client.check_callback(&attempt, &back.state, iss);
        assert!(matches!(got, Err(PkceError::IssuerMismatch)));
    }
    let got = client.exchange_code(&attempt, "", &back.state, iss);
    assert!(matches!(got, Err(PkceError::InvalidArgument(_))));
    let other = PkceClient::new(issuer.url(), "another", UreqFetch::default()).unwrap();
    let got = finish(&other, &attempt, &back);
    assert!(matches!(got, Err(PkceError::AttemptMismatch)));
    assert!(client.check_callback(&attempt, &back.state, iss).is_ok());

    assert!(issuer.seen(TOKEN).is_empty());
    assert!(issuer.seen(KEYS).is_empty());
}

#[test]
fn a_wrong_configuration_is_refused() {
    for (address, client_id) in [
        ("http://auth.example.com", CLIENT),
        ("https://a:b@auth.example.com", CLIENT),
        ("https://auth.example.com", ""),
    ] {
        let got = PkceClient::new(address, client_id, UreqFetch::default());
        assert!(matches!(got, Err(PkceError::InvalidConfig(_))));
    }
}

#[test]
fn the_scopes_have_a_default_and_must_hold_openid() {
    let issuer = FakeIssuer::start();
    let client = client(&issuer);
    let begin = |scopes| client.begin_login("http://127.0.0.1:5000/callback", scopes);
    for scopes in [&[][..], &["email"], &["openid2"]] {
        let got = begin(Some(scopes));
        assert!(matches!(got, Err(PkceError::InvalidArgument(_))));
    }
    assert!(issuer.seen(DISCOVERY).is_empty());
    let address = begin(None).unwrap().authorize_url;
    assert!(address.contains("scope=openid+email+profile+offline_access&"));
    assert!(begin(Some(&["openid"])).is_ok());
}

#[test]
fn an_answer_without_expires_in_is_accepted() {
    let issuer = FakeIssuer::start();
    let client = client(&issuer);
    let (attempt, back) = come_back(&issuer, &client);
    let id_token = json!({
        "iss": issuer.url(), "sub": PERSON, "aud": CLIENT, "nonce": attempt.nonce,
        "exp": now() + 900,
    });
    let body = json!({
        "access_token": "at", "token_type": "Bearer", "id_token": sign("JWT", &id_token),
    });
    issuer.reply(TOKEN, Reply::Answer(200, body.to_string()));
    let (tokens, _) = finish(&client, &attempt, &back).unwrap();
    assert_eq!((tokens.expires_in, tokens.refresh_token), (None, None));
}

#[test]
fn before_the_code_goes_out_the_call_can_be_made_again() {
    let issuer = FakeIssuer::start();
    let client = client(&issuer);
    let (attempt, back) = come_back(&issuer, &client);
    issuer.reply(KEYS, Reply::Answer(503, String::new()));
    let got = finish(&client, &attempt, &back);
    assert!(matches!(
        got,
        Err(PkceError::Token(TokenError::Unavailable {
            request_sent: false,
            ..
        }))
    ));
    assert!(issuer.seen(TOKEN).is_empty());
    issuer.answer_again(KEYS);
    std::thread::sleep(Duration::from_millis(1100));
    assert!(finish(&client, &attempt, &back).is_ok());
}

#[test]
fn the_id_token_gets_every_check() {
    let issuer = FakeIssuer::start();
    let client = client(&issuer);
    issuer.change_id_claims(|c| c["aud"] = json!("another"));
    let (attempt, back) = come_back(&issuer, &client);
    let got = finish(&client, &attempt, &back);
    assert!(matches!(
        got,
        Err(PkceError::IdTokenRefused(IdTokenReason::WrongAudience))
    ));
    issuer.change_id_claims(|c| c["exp"] = json!(now() - 1));
    let (attempt, back) = come_back(&issuer, &client);
    let got = finish(&client, &attempt, &back);
    assert!(matches!(
        got,
        Err(PkceError::IdTokenRefused(IdTokenReason::Expired))
    ));
}

#[test]
fn a_code_is_sent_once_whatever_the_answer() {
    let elsewhere = FakeIssuer::start();
    let answers = [
        (Reply::HangUp, true),
        (Reply::Answer(500, String::new()), true),
        (
            Reply::Redirect(307, format!("{}{TOKEN}", elsewhere.url())),
            false,
        ),
        (
            Reply::Redirect(302, format!("{}{TOKEN}", elsewhere.url())),
            false,
        ),
    ];
    for (reply, unavailable) in answers {
        let issuer = FakeIssuer::start();
        let client = client(&issuer);
        issuer.reply(TOKEN, reply);
        let (attempt, back) = come_back(&issuer, &client);
        let got = finish(&client, &attempt, &back);
        let Err(PkceError::Token(err)) = got else {
            panic!("want a token error, got {got:?}")
        };
        assert_eq!(
            matches!(
                err,
                TokenError::Unavailable {
                    request_sent: true,
                    ..
                }
            ),
            unavailable
        );
        assert_eq!(issuer.seen(TOKEN).len(), 1);
    }
    assert!(elsewhere.seen(TOKEN).is_empty());
}

#[test]
fn right_after_a_rotation_slow_keys_cost_nobody_a_code() {
    let issuer = FakeIssuer::start();
    let client = client(&issuer);
    let old = json!({"kid": "old", "kty": "RSA", "n": public_modulus(), "e": "AQAB"});
    issuer.reply(KEYS, Reply::Answer(200, json!({"keys": [old]}).to_string()));
    let (attempt, back) = come_back(&issuer, &client);
    let got = finish(&client, &attempt, &back);
    assert!(matches!(got, Err(PkceError::IdTokenInvalid)));
    let before = issuer.seen(KEYS).len();

    issuer.reply(KEYS, Reply::Late(Duration::from_secs(3)));
    std::thread::scope(|s| {
        for _ in 0..2 {
            s.spawn(|| {
                let (attempt, back) = come_back(&issuer, &client);
                finish(&client, &attempt, &back).unwrap();
            });
        }
    });
    assert_eq!(issuer.seen(KEYS).len(), before + 1);
}

#[test]
fn a_refused_connection_uses_up_no_code() {
    let issuer = FakeIssuer::start();
    let client = client(&issuer);
    let (attempt, back) = come_back(&issuer, &client);
    finish(&client, &attempt, &back).unwrap();
    let (attempt, back) = come_back(&issuer, &client);
    issuer.stop();
    assert!(matches!(
        finish(&client, &attempt, &back),
        Err(PkceError::Token(TokenError::Unavailable {
            request_sent: false,
            ..
        }))
    ));
}

#[test]
fn an_answer_that_misses_a_token_is_unexpected() {
    let issuer = FakeIssuer::start();
    let client = client(&issuer);
    for body in [
        json!({"access_token": "at", "token_type": "Bearer"}),
        json!({"id_token": "it", "token_type": "Bearer"}),
        json!("x"),
    ] {
        issuer.reply(TOKEN, Reply::Answer(200, body.to_string()));
        let (attempt, back) = come_back(&issuer, &client);
        assert!(matches!(
            finish(&client, &attempt, &back),
            Err(PkceError::Token(TokenError::Unexpected { status: 200, .. }))
        ));
    }
}
