use std::io::Write as _;
use std::time::Duration;

use centarisone::core::{TokenError, UreqFetch};
use centarisone::pkce::{PkceClient, PkceError, Redirected, bind_loopback, wait_for_redirect};
use centarisone::verify::IdTokenReason;
use serde_json::json;

use crate::issuer::*;

fn client(issuer: &FakeIssuer) -> PkceClient<UreqFetch> {
    PkceClient::new(issuer.url(), CLIENT, UreqFetch).unwrap()
}

/// An attempt, and the redirect that answers it.
fn come_back(
    issuer: &FakeIssuer,
    client: &PkceClient<UreqFetch>,
) -> (centarisone::pkce::LoginAttempt, Redirected) {
    let attempt = client
        .begin_login("http://127.0.0.1:5000/callback", &["openid"])
        .unwrap();
    let back = issuer.browser(&attempt.authorize_url);
    let redirected = Redirected {
        code: back.code,
        state: back.state,
        iss: Some(back.iss),
    };
    (attempt, redirected)
}

#[test]
fn a_whole_sign_in_through_the_loopback_listener() {
    let issuer = FakeIssuer::start();
    let client = client(&issuer);
    let (listener, redirect_uri) = bind_loopback("/callback").unwrap();
    let attempt = client.begin_login(&redirect_uri, &["openid"]).unwrap();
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
    let redirected = wait_for_redirect(&listener, Duration::from_secs(5)).unwrap();

    let (tokens, claims) = client.exchange_redirect(&attempt, &redirected).unwrap();
    assert_eq!(claims.sub, PERSON);
    assert!(tokens.refresh_token.is_some());
    let sent = &issuer.seen(TOKEN)[0];
    assert!(sent.authorization.is_none());
    assert_eq!(sent.form()["client_id"], CLIENT);
    assert!(!sent.form().contains_key("client_secret"));

    let again = client.exchange_code(&attempt, &redirected.code, &redirected.state);
    assert!(matches!(
        again,
        Err(PkceError::Token(TokenError::InvalidGrant))
    ));
}

#[test]
fn no_request_goes_out_for_a_callback_that_is_not_ours() {
    let issuer = FakeIssuer::start();
    let client = client(&issuer);
    let (attempt, good) = come_back(&issuer, &client);
    let wrong_state = Redirected {
        state: "another".into(),
        ..good.clone()
    };
    let got = client.exchange_redirect(&attempt, &wrong_state);
    assert!(matches!(got, Err(PkceError::StateMismatch)));
    let wrong_iss = Redirected {
        iss: Some("https://evil.example.com".into()),
        ..good
    };
    let got = client.exchange_redirect(&attempt, &wrong_iss);
    assert!(matches!(got, Err(PkceError::IssuerMismatch)));
    assert!(issuer.seen(TOKEN).is_empty());
    assert!(issuer.seen(KEYS).is_empty());
}

#[test]
fn the_issuer_must_be_https_or_local() {
    let got = PkceClient::new("http://auth.example.com", CLIENT, UreqFetch);
    assert!(matches!(got, Err(PkceError::InsecureIssuer)));
}

#[test]
fn the_id_token_gets_every_check() {
    let issuer = FakeIssuer::start();
    let client = client(&issuer);
    issuer.change_id_claims(|c| c["aud"] = json!("another"));
    let (attempt, redirected) = come_back(&issuer, &client);
    let got = client.exchange_redirect(&attempt, &redirected);
    assert!(matches!(
        got,
        Err(PkceError::IdTokenRefused(IdTokenReason::WrongAudience))
    ));
    issuer.change_id_claims(|c| c["exp"] = json!(now() - 1));
    let (attempt, redirected) = come_back(&issuer, &client);
    let got = client.exchange_code(&attempt, &redirected.code, &redirected.state);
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
        let (attempt, redirected) = come_back(&issuer, &client);
        let got = client.exchange_redirect(&attempt, &redirected);
        let Err(PkceError::Token(err)) = got else {
            panic!("want a token error, got {got:?}")
        };
        assert_eq!(matches!(err, TokenError::Unavailable(_)), unavailable);
        assert_eq!(issuer.seen(TOKEN).len(), 1);
    }
    assert!(elsewhere.seen(TOKEN).is_empty());
}
