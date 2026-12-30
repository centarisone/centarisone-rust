//! Marked secrets go through every call and every error, and none comes out in text.

use std::fmt::{Debug, Display};

use centarisone::core::{HttpFetch as _, HttpFetchBasic as _, UreqFetch};
use centarisone::pkce::PkceClient;
use centarisone::verify::{Resource, Verifier, check_permission};
use centarisone::web::{LoginAttempt, LoginOptions, ServiceConfig, WebClient};
use serde_json::json;

use crate::issuer::*;

struct Output {
    text: String,
    secrets: Vec<String>,
}

impl Output {
    fn debug(&mut self, value: &impl Debug) {
        self.text += &format!("{value:?}\n{value:#?}\n");
    }

    fn result<T: Debug, E: Debug + Display>(&mut self, result: &Result<T, E>) {
        self.debug(result);
        if let Err(e) = result {
            self.text += &format!("{e}\n{e:#}\n");
        }
    }

    fn attempt(&mut self, attempt: &LoginAttempt) {
        self.debug(attempt);
        self.secrets.extend([
            attempt.state.clone(),
            attempt.nonce.clone(),
            attempt.code_verifier.clone(),
        ]);
    }

    /// Of a token it is the signature that must not show: the claims are for the caller.
    fn token(&mut self, token: &str) {
        self.secrets.push(token.rsplit('.').next().unwrap().into());
    }
}

#[test]
fn no_error_and_no_debug_output_holds_a_secret() {
    let mut out = Output {
        text: String::new(),
        secrets: vec!["SENTINEL".into()],
    };
    let healthy = FakeIssuer::start();
    out.debug(&healthy.config());
    out.debug(&ServiceConfig::new(
        "https://x",
        CLIENT,
        "SENTINEL",
        PROJECT,
    ));

    // An answer that repeats what was sent, in each place that an error could copy.
    let echo =
        r#"{"error":"SENTINEL","error_description":"SENTINEL","data":{"reason":"SENTINEL"}}"#;
    let mut replies = vec![None, Some(Reply::HangUp)];
    for status in [200, 302, 400, 401, 403, 429, 500] {
        replies.push(Some(Reply::Answer(status, echo.into())));
        replies.push(Some(Reply::Answer(status, "SENTINEL".into())));
    }

    for reply in replies {
        let issuer = FakeIssuer::start();
        let web = issuer.web_client();
        let service = issuer.service_client();
        let desktop = PkceClient::new(issuer.url(), CLIENT, UreqFetch::default()).unwrap();
        let verifier = Verifier::new(issuer.url(), PROJECT, UreqFetch::default()).unwrap();
        out.debug(&web);
        out.debug(&service);
        out.debug(&desktop);
        out.debug(&verifier);
        if let Some(reply) = &reply {
            for path in [TOKEN, REVOKE, AUTHZ] {
                issuer.reply(path, reply.clone());
            }
        }

        let attempt = web.begin_login(&LoginOptions::default()).unwrap();
        out.attempt(&attempt);
        let back = issuer.browser(&attempt.authorize_url);
        out.result(&web.exchange_code(&attempt, &back.code, "SENTINEL-state", Some(&back.iss)));
        out.result(&web.exchange_code(&attempt, &back.code, &back.state, Some("https://x")));
        let signed_in = web.exchange_code(&attempt, &back.code, &back.state, Some(&back.iss));
        out.result(&signed_in);
        if let Ok(signed_in) = &signed_in {
            out.debug(&signed_in.id_claims);
            out.token(&signed_in.id_token);
            out.token(&signed_in.access_token);
        }
        out.result(&web.exchange_code(&attempt, &back.code, &back.state, Some(&back.iss)));

        let refresh_token = signed_in.ok().and_then(|s| s.refresh_token);
        out.result(&web.refresh(refresh_token.as_deref().unwrap_or("SENTINEL-refresh")));
        out.result(&web.refresh("SENTINEL-used"));
        out.result(&web.revoke("SENTINEL-refresh"));
        let own = service.client_credentials();
        out.result(&own);
        if let Ok(own) = &own {
            out.token(&own.access_token);
        }
        out.result(&web.client_credentials());
        let mut bad_scopes = LoginOptions::default();
        bad_scopes.organization_number = Some("1".into());
        out.result(&web.begin_login(&bad_scopes));

        let attempt = desktop
            .begin_login("http://127.0.0.1:5000/callback", None)
            .unwrap();
        out.attempt(&attempt);
        let back = issuer.browser(&attempt.authorize_url);
        let iss = Some(back.iss.as_str());
        out.result(&desktop.check_callback(&attempt, "SENTINEL", iss));
        out.result(&desktop.exchange_code(&attempt, &back.code, &back.state, None));
        out.result(&desktop.exchange_code(&attempt, &back.code, &back.state, iss));
        out.result(&desktop.exchange_code(&attempt, "SENTINEL", &back.state, iss));
        out.result(&desktop.exchange_code(&attempt, "SENTINEL", "SENTINEL", iss));

        let good = issuer.access_token(PERSON);
        out.token(&good);
        for token in ["SENTINEL", "SENTINEL\r\nX: 1", "SENTINEL.a.b", &good] {
            out.result(&verifier.verify_access_token(token));
            let (url, context) = (issuer.url(), json!({}));
            let resource = Resource::new("k", "i");
            let http = UreqFetch::default();
            let got = check_permission(&http, url, token, "p", Some(&resource), Some(&context));
            out.result(&got);
        }
    }

    let dead = "http://127.0.0.1:1/";
    out.result(&UreqFetch::default().post_form(dead, &[("code", "SENTINEL")]));
    out.result(&UreqFetch::default().post_form_basic(dead, "Basic SENTINEL\n", &[]));
    out.result(&UreqFetch::default().post_form_basic(dead, "Basic SENTINEL", &[("a", "SENTINEL")]));
    let answered = UreqFetch::default().get(&format!("{}{DISCOVERY}", healthy.url()));
    out.result(&answered);
    healthy.reply(DISCOVERY, Reply::Answer(200, "SENTINEL".into()));
    let broken = WebClient::new(healthy.config(), UreqFetch::default()).unwrap();
    out.result(&broken.begin_login(&LoginOptions::default()));

    assert!(out.text.len() > 10_000, "the calls gave output to search");
    for secret in &out.secrets {
        assert!(!secret.is_empty());
        if let Some(at) = out.text.find(secret.as_str()) {
            let line = out.text[..at].matches('\n').count();
            panic!("output line {line} shows a secret: {}", {
                out.text.lines().nth(line).unwrap()
            });
        }
    }
}
