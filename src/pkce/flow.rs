//! `begin_login` mints an attempt, `exchange_code` redeems it. Contract:
//! `contract/auth/pkce/pkce-flow.md`.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::attempt::{CallbackRefused, EMPTY_CODE, LoginAttempt, Secrets, scope_text};
use super::redirect::{is_literal_localhost, is_loopback_http_uri};
use crate::core::{CoreError, HttpFetch, Issuer, TokenError, now_secs, read_tokens, sent};
use crate::verify::{IdClaims, IdTokenReason, check_id_token};

/// Holds no code, verifier or token, so it can go to a log.
#[derive(Debug, Clone, Error)]
#[non_exhaustive]
pub enum PkceError {
    #[error("the configuration is refused: {0}")]
    InvalidConfig(&'static str),
    /// No request went out.
    #[error("an argument is refused: {0}")]
    InvalidArgument(&'static str),
    #[error(
        "redirect_uri uses the literal hostname localhost; use 127.0.0.1 or ::1 instead (RFC 8252 8.3)"
    )]
    LocalhostRedirect,
    /// `redirect_uri` is neither `http://127.0.0.1` nor `http://[::1]` (any port) — includes a
    /// fully remote host, `https`, or anything else outside the loopback allowlist
    /// (`contract/auth/pkce/redirect-uri.md`).
    #[error("redirect_uri is not a loopback (127.0.0.1 or ::1) http URI")]
    NonLoopbackRedirect,
    /// The attempt was made for another issuer or `client_id`. No request went out.
    #[error("the attempt is not one of this client")]
    AttemptMismatch,
    /// Checked before any network call — a forged or crossed-attempt callback must not spend
    /// the authorization code.
    #[error("state does not match the one begin_login generated")]
    StateMismatch,
    /// The callback named another issuer, or none (RFC 9207). Checked before any network call too.
    #[error("the callback's iss is not the configured issuer")]
    IssuerMismatch,
    #[error("id token's nonce does not match the one begin_login generated")]
    NonceMismatch,
    #[error("token endpoint response had no id_token")]
    MissingIdToken,
    /// The signature of the ID token did not verify.
    #[error("id token did not verify")]
    IdTokenInvalid,
    /// The ID token is signed by the issuer, but it is not for this sign-in.
    #[error("id token refused: {0}")]
    IdTokenRefused(IdTokenReason),
    #[error("token endpoint response was not a token response")]
    MalformedTokenResponse,
    /// The token endpoint gave no tokens, or CentarisOne could not be reached.
    #[error(transparent)]
    Token(#[from] TokenError),
    /// The discovery document is of another issuer.
    #[error(transparent)]
    Core(CoreError),
}

impl PkceError {
    fn from_core(e: CoreError, request_sent: bool) -> Self {
        match e {
            CoreError::InvalidConfig(why) => Self::InvalidConfig(why),
            source if source.is_unavailable() => Self::Token(TokenError::Unavailable {
                source,
                request_sent,
            }),
            other => Self::Core(other),
        }
    }
}

impl From<CallbackRefused> for PkceError {
    fn from(refused: CallbackRefused) -> Self {
        match refused {
            CallbackRefused::OtherClient => Self::AttemptMismatch,
            CallbackRefused::State => Self::StateMismatch,
            CallbackRefused::Issuer => Self::IssuerMismatch,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TokenSet {
    pub access_token: String,
    /// Only when `offline_access` was given.
    pub refresh_token: Option<String>,
    pub id_token: String,
    /// Seconds, when the answer says it.
    pub expires_in: Option<i64>,
}

impl std::fmt::Debug for TokenSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenSet")
            .field("access_token", &"<redacted>")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .field("id_token", &"<redacted>")
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

/// Authorization Code + PKCE S256 client for one centarisone issuer/client_id pair. Holds no
/// token itself: the application keeps the [`TokenSet`]. Threads can share one.
pub struct PkceClient<Http> {
    client_id: String,
    issuer: Issuer<Http>,
}

impl<Http> std::fmt::Debug for PkceClient<Http> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PkceClient")
            .field("issuer", &self.issuer.base())
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

impl<Http: HttpFetch + Send + Sync + 'static> PkceClient<Http> {
    /// `issuer_url` is the only address to configure: the others come from its
    /// `/.well-known/openid-configuration`, which is read when it is first needed.
    pub fn new(issuer_url: &str, client_id: &str, http: Http) -> Result<Self, PkceError> {
        if client_id.is_empty() {
            return Err(PkceError::InvalidConfig("client_id is empty"));
        }
        let issuer = Issuer::new(issuer_url, http).map_err(|e| PkceError::from_core(e, false))?;
        Ok(Self {
            client_id: client_id.to_string(),
            issuer,
        })
    }

    /// `redirect_uri` must be a loopback URI using the literal IP (`127.0.0.1`/`::1`), never
    /// `localhost` (`contract/auth/pkce/redirect-uri.md`). `scopes` is
    /// `openid email profile offline_access` unless given, and must hold `openid`.
    pub fn begin_login(
        &self,
        redirect_uri: &str,
        scopes: Option<&[&str]>,
    ) -> Result<LoginAttempt, PkceError> {
        if is_literal_localhost(redirect_uri) {
            return Err(PkceError::LocalhostRedirect);
        }
        if !is_loopback_http_uri(redirect_uri) {
            return Err(PkceError::NonLoopbackRedirect);
        }
        let scope = scope_text(scopes).map_err(PkceError::InvalidArgument)?;
        let before = |e| PkceError::from_core(e, false);
        let discovery = self.issuer.discovery().map_err(before)?;
        Secrets::generate()
            .into_attempt(
                &discovery.authorization_endpoint,
                self.issuer.base(),
                &self.client_id,
                redirect_uri,
                &scope,
                &[],
            )
            .map_err(before)
    }

    /// Whether a callback belongs to `attempt`, for one that carries `error` in place of `code`.
    /// Until it passes, ignore the callback and keep the attempt: anyone can make such a link.
    pub fn check_callback(
        &self,
        attempt: &LoginAttempt,
        state: &str,
        iss: Option<&str>,
    ) -> Result<(), PkceError> {
        Ok(attempt.check_callback(self.issuer.base(), &self.client_id, state, iss)?)
    }

    /// Finishes a sign-in with what the callback carried. A callback without `iss` is refused.
    /// The code is sent once: after an error start again, unless it is
    /// [`TokenError::Unavailable`] with `request_sent: false`.
    pub fn exchange_code(
        &self,
        attempt: &LoginAttempt,
        code: &str,
        state: &str,
        iss: Option<&str>,
    ) -> Result<(TokenSet, IdClaims), PkceError> {
        self.check_callback(attempt, state, iss)?;
        if code.is_empty() {
            return Err(PkceError::InvalidArgument(EMPTY_CODE));
        }
        let discovery = self
            .issuer
            .prepare()
            .map_err(|e| PkceError::from_core(e, false))?;

        let form = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", attempt.redirect_uri.as_str()),
            ("code_verifier", attempt.code_verifier.as_str()),
            ("client_id", self.client_id.as_str()),
        ];
        let url = &discovery.token_endpoint;
        let resp = sent(self.issuer.http.post_form(url, &form))?;
        let answer = match read_tokens(url, &resp) {
            Err(TokenError::Unexpected { status: 200, .. }) => {
                return Err(PkceError::MalformedTokenResponse);
            }
            other => other?,
        };
        let expires_in = answer.expires_in();
        let id_token = answer.id_token.ok_or(PkceError::MissingIdToken)?;
        let (outcome, issuer) = self
            .issuer
            .check_new(&id_token)
            .map_err(|e| PkceError::from_core(e, true))?;
        let claims = check_id_token(
            outcome,
            &issuer,
            &self.client_id,
            &attempt.nonce,
            now_secs(),
        )
        .map_err(|reason| match reason {
            IdTokenReason::Signature => PkceError::IdTokenInvalid,
            IdTokenReason::WrongNonce => PkceError::NonceMismatch,
            other => PkceError::IdTokenRefused(other),
        })?;

        let tokens = TokenSet {
            access_token: answer.access_token,
            refresh_token: answer.refresh_token.filter(|t| !t.is_empty()),
            id_token,
            expires_in,
        };
        Ok((tokens, claims))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::HttpResponse;
    use crate::testing::vector_path;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use rand_chacha::ChaCha8Rng;
    use rand_chacha::rand_core::SeedableRng;
    use rsa::PrivateKey as RsaPrivateKey;
    use rsa::pkcs1v15::SigningKey;
    use rsa::sha2::Sha256 as RsaSha256;
    use rsa::signature::SignatureEncoding as _;
    use rsa::signature::Signer as _;
    use rsa::traits::PublicKeyParts as _;
    use serde_json::json;
    use std::fs;
    use std::sync::Mutex;

    const ISSUER: &str = "https://auth.example.com";

    fn b64_bytes(bytes: &[u8]) -> String {
        B64.encode(bytes)
    }

    /// A fake [`HttpFetch`] serving a fixed discovery doc + JWKS + token response from an
    /// in-process RSA key — never a network call. Records every URL it was asked to fetch, so a
    /// test can assert the token endpoint was *not* called on a state mismatch.
    struct FakeHttp {
        jwks_json: String,
        token_response_body: Mutex<String>,
        calls: Mutex<Vec<String>>,
    }

    impl HttpFetch for FakeHttp {
        fn get(&self, url: &str) -> Result<HttpResponse, CoreError> {
            self.calls.lock().unwrap().push(url.to_string());
            let body = if url.ends_with("/.well-known/openid-configuration") {
                json!({
                    "issuer": ISSUER,
                    "authorization_endpoint": format!("{ISSUER}/oauth/v2/authorize"),
                    "token_endpoint": format!("{ISSUER}/oauth/v2/token"),
                    "jwks_uri": format!("{ISSUER}/oauth/v2/keys"),
                })
                .to_string()
            } else {
                self.jwks_json.clone()
            };
            Ok(HttpResponse { status: 200, body })
        }

        fn post_form(&self, url: &str, _form: &[(&str, &str)]) -> Result<HttpResponse, CoreError> {
            self.calls.lock().unwrap().push(url.to_string());
            Ok(HttpResponse {
                status: 200,
                body: self.token_response_body.lock().unwrap().clone(),
            })
        }

        fn post_json_bearer(
            &self,
            url: &str,
            _bearer_token: &str,
            _body: &str,
        ) -> Result<HttpResponse, CoreError> {
            self.calls.lock().unwrap().push(url.to_string());
            unimplemented!("not used by the pkce flow")
        }
    }

    fn client(http: FakeHttp) -> PkceClient<FakeHttp> {
        PkceClient::new(ISSUER, "app_01", http).expect("client construction should succeed")
    }

    fn fake_http_with_id_token(nonce: &str) -> (FakeHttp, String) {
        let mut rng = ChaCha8Rng::seed_from_u64(7);
        let priv_key = RsaPrivateKey::new(&mut rng, 2048).expect("keygen");
        let sk = SigningKey::<RsaSha256>::new(priv_key);
        let pk = sk.as_ref();
        let jwks = json!({ "keys": [{
            "kid": "pkce-test-1",
            "kty": "RSA",
            "alg": "RS256",
            "n": b64_bytes(&pk.n_bytes()),
            "e": b64_bytes(&pk.e_bytes()),
        }] });

        let header = json!({"alg": "RS256", "kid": "pkce-test-1", "typ": "JWT"});
        let claims = json!({
            "iss": ISSUER, "sub": "usr_01", "aud": "app_01", "exp": 9_999_999_999i64,
            "iat": 1_000_000_000, "nonce": nonce,
        });
        let h = B64.encode(serde_json::to_vec(&header).unwrap());
        let p = B64.encode(serde_json::to_vec(&claims).unwrap());
        let signing_input = format!("{h}.{p}");
        let sig = sk.sign(signing_input.as_bytes());
        let id_token = format!("{signing_input}.{}", B64.encode(sig.to_bytes()));

        let token_resp = json!({
            "access_token": "at_abc",
            "token_type": "Bearer",
            "refresh_token": "rt_abc",
            "id_token": id_token,
            "expires_in": 900,
        });

        (
            FakeHttp {
                jwks_json: jwks.to_string(),
                token_response_body: Mutex::new(token_resp.to_string()),
                calls: Mutex::new(vec![]),
            },
            id_token,
        )
    }

    #[test]
    fn begin_login_rejects_literal_localhost() {
        let (http, _) = fake_http_with_id_token("whatever");
        let c = client(http);
        let result = c.begin_login("http://localhost:0/callback", Some(&["openid"]));
        assert!(matches!(result, Err(PkceError::LocalhostRedirect)));
    }

    #[test]
    fn begin_login_rejects_a_fully_remote_redirect_uri() {
        let (http, _) = fake_http_with_id_token("whatever");
        let c = client(http);
        let result = c.begin_login("https://attacker.example.com/callback", Some(&["openid"]));
        assert!(matches!(result, Err(PkceError::NonLoopbackRedirect)));
    }

    #[test]
    fn begin_login_rejects_https_on_loopback() {
        let (http, _) = fake_http_with_id_token("whatever");
        let c = client(http);
        let result = c.begin_login("https://127.0.0.1:0/callback", Some(&["openid"]));
        assert!(matches!(result, Err(PkceError::NonLoopbackRedirect)));
    }

    #[derive(serde::Deserialize)]
    struct RedirectUriCase {
        name: String,
        redirect_uri: String,
        allowed: bool,
    }

    #[test]
    fn begin_login_redirect_uri_matches_spec_fixture() {
        let path = vector_path("pkce/testcases/begin-login-redirect-uri.json");
        let raw =
            fs::read_to_string(&path).expect("read pkce/testcases/begin-login-redirect-uri.json");
        let cases: Vec<RedirectUriCase> = serde_json::from_str(&raw).expect("parse fixture");
        assert!(!cases.is_empty());

        let (http, _) = fake_http_with_id_token("whatever");
        let c = client(http);
        for case in &cases {
            let result = c.begin_login(&case.redirect_uri, Some(&["openid"]));
            assert_eq!(result.is_ok(), case.allowed, "case {:?}", case.name);
        }
    }

    #[test]
    fn begin_login_builds_a_loopback_ip_authorize_url_with_s256() {
        let (http, _) = fake_http_with_id_token("whatever");
        let c = client(http);
        let attempt = c
            .begin_login(
                "http://127.0.0.1:54321/callback",
                Some(&["openid", "email"]),
            )
            .unwrap();
        assert!(attempt.authorize_url.contains("code_challenge_method=S256"));
        assert!(attempt.authorize_url.contains("response_type=code"));
        assert_eq!(attempt.code_verifier.len(), 64);
    }

    #[test]
    fn state_mismatch_is_rejected_before_any_token_endpoint_call() {
        let (http, _) = fake_http_with_id_token("whatever");
        let c = client(http);
        let attempt = c
            .begin_login("http://127.0.0.1:0/callback", Some(&["openid"]))
            .unwrap();

        let err = c
            .exchange_code(&attempt, "some-code", "not-the-right-state", Some(ISSUER))
            .unwrap_err();
        assert!(matches!(err, PkceError::StateMismatch));
        // The only call so far is the discovery fetch of `begin_login`.
        assert!(
            !c.issuer
                .http
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|u| u.ends_with("/oauth/v2/token")),
            "token endpoint must not be called on a state mismatch"
        );
    }

    #[test]
    fn matching_state_and_nonce_succeeds() {
        let attempt_nonce_placeholder = "placeholder";
        let (http, _id_token) = fake_http_with_id_token(attempt_nonce_placeholder);
        let c = client(http);
        let mut attempt = c
            .begin_login("http://127.0.0.1:0/callback", Some(&["openid"]))
            .unwrap();
        // The fixture's id_token was minted with a fixed nonce; force the attempt to match it
        // so this test exercises the real verification path end to end.
        attempt.nonce = attempt_nonce_placeholder.to_string();

        let (tokens, _) = c
            .exchange_code(&attempt, "some-code", &attempt.state, Some(ISSUER))
            .expect("should exchange");
        assert_eq!(tokens.access_token, "at_abc");
    }

    #[test]
    fn nonce_mismatch_is_rejected() {
        let (http, _id_token) = fake_http_with_id_token("a-different-nonce-than-the-attempt-has");
        let c = client(http);
        let attempt = c
            .begin_login("http://127.0.0.1:0/callback", Some(&["openid"]))
            .unwrap();

        let err = c
            .exchange_code(&attempt, "some-code", &attempt.state, Some(ISSUER))
            .unwrap_err();
        assert!(matches!(err, PkceError::NonceMismatch));
    }

    #[derive(serde::Deserialize)]
    struct SpecCase {
        name: String,
        attempt_state: String,
        returned_state: String,
        expect_outcome: String,
    }

    #[test]
    fn state_check_matches_spec_fixture() {
        let path = vector_path("pkce/testcases/pkce-flow.json");
        let raw = fs::read_to_string(&path).expect("read pkce/testcases/pkce-flow.json");
        let cases: Vec<SpecCase> = serde_json::from_str(&raw).expect("parse fixture");
        assert!(!cases.is_empty());

        for case in &cases {
            // Each case gets its own fresh client/attempt so one case's state can't leak into
            // another's.
            let attempt_nonce_placeholder = "placeholder-nonce";
            let (http, _id_token) = fake_http_with_id_token(attempt_nonce_placeholder);
            let c = client(http);
            let mut attempt = c
                .begin_login("http://127.0.0.1:0/callback", Some(&["openid"]))
                .expect("begin_login should succeed");
            attempt.state = case.attempt_state.clone();

            match case.expect_outcome.as_str() {
                "proceeds" => {
                    // Only a real `Ok` proves the state check actually ran and passed; also
                    // align the nonce so the rest of `exchange_code` can succeed too.
                    attempt.nonce = attempt_nonce_placeholder.to_string();
                    let result =
                        c.exchange_code(&attempt, "some-code", &case.returned_state, Some(ISSUER));
                    assert!(result.is_ok(), "case {:?}: {:?}", case.name, result.err());
                }
                "state_mismatch" => {
                    let result =
                        c.exchange_code(&attempt, "some-code", &case.returned_state, Some(ISSUER));
                    assert!(
                        matches!(result, Err(PkceError::StateMismatch)),
                        "case {:?}: got {:?}",
                        case.name,
                        result
                    );
                }
                other => panic!("case {:?}: unknown expect_outcome {other:?}", case.name),
            }
        }
    }
}
