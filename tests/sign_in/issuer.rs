use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64};
use centarisone::core::UreqFetch;
use centarisone::pkce::code_challenge_s256;
use centarisone::web::{ServiceClient, ServiceConfig, WebClient, WebConfig};
use rand_chacha::ChaCha8Rng;
use rand_chacha::rand_core::SeedableRng;
use rsa::PrivateKey;
use rsa::pkcs1v15::SigningKey;
use rsa::sha2::Sha256;
use rsa::signature::{SignatureEncoding as _, Signer as _};
use rsa::traits::PublicKeyParts as _;
use serde_json::{Value, json};
use url::Url;

pub const CLIENT: &str = "1234567890123456-abc.app-client.centarisone.com";
pub const SECRET: &str = "SENTINEL-client/secret+1";
pub const PROJECT: &str = "1234567890123456";
pub const PERSON: &str = "1000000000000001";
pub const WEB_REDIRECT: &str = "https://app.example.com/callback";

pub const DISCOVERY: &str = "/.well-known/openid-configuration";
pub const KEYS: &str = "/oauth/v2/keys";
pub const TOKEN: &str = "/oauth/v2/token";
pub const REVOKE: &str = "/oauth/v2/revoke";
pub const AUTHZ: &str = "/api/v1/authz/check";

static KEY: LazyLock<SigningKey<Sha256>> = LazyLock::new(|| {
    let mut rng = ChaCha8Rng::seed_from_u64(11);
    SigningKey::new(PrivateKey::new(&mut rng, 2048).expect("keygen"))
});

type Form = HashMap<String, String>;
pub type Change = fn(&mut Value);

#[derive(Clone)]
pub enum Reply {
    Answer(u16, String),
    Redirect(u16, String),
    /// The usual answer, after this time.
    Late(Duration),
    /// Reads the request and closes the connection.
    HangUp,
}

#[derive(Clone)]
pub struct Seen {
    pub path: String,
    pub authorization: Option<String>,
    pub body: String,
}

impl Seen {
    pub fn form(&self) -> Form {
        url::form_urlencoded::parse(self.body.as_bytes())
            .into_owned()
            .collect()
    }
}

struct Grant {
    client_id: String,
    redirect_uri: String,
    nonce: String,
    code_challenge: String,
}

#[derive(Default)]
struct State {
    url: String,
    stopped: AtomicBool,
    seen: Mutex<Vec<Seen>>,
    replies: Mutex<HashMap<String, Reply>>,
    grants: Mutex<HashMap<String, Grant>>,
    refresh_tokens: Mutex<Vec<String>>,
    count: Mutex<usize>,
    change_id: Mutex<Option<Change>>,
    change_access: Mutex<Option<Change>>,
}

pub struct FakeIssuer(Arc<State>);

/// What the browser brings back.
pub struct Callback {
    pub code: String,
    pub state: String,
    pub iss: String,
}

impl FakeIssuer {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let state = Arc::new(State {
            url: format!("http://{}", listener.local_addr().unwrap()),
            ..State::default()
        });
        let shared = state.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let state = shared.clone();
                if state.stopped.load(Ordering::SeqCst) {
                    break;
                }
                std::thread::spawn(move || state.serve(stream.unwrap()));
            }
        });
        Self(state)
    }

    /// From now on, every connection is refused.
    pub fn stop(&self) {
        self.0.stopped.store(true, Ordering::SeqCst);
        let address = self.0.url.strip_prefix("http://").unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while TcpStream::connect(address).is_ok() {
            assert!(Instant::now() < deadline, "the issuer still listens");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    pub fn url(&self) -> &str {
        &self.0.url
    }

    pub fn config(&self) -> WebConfig {
        WebConfig::new(&self.0.url, CLIENT, SECRET, WEB_REDIRECT, PROJECT)
    }

    pub fn web_client(&self) -> WebClient<UreqFetch> {
        WebClient::new(self.config(), UreqFetch::default()).expect("a good configuration")
    }

    pub fn service_client(&self) -> ServiceClient<UreqFetch> {
        let config = ServiceConfig::new(&self.0.url, CLIENT, SECRET, PROJECT);
        ServiceClient::new(config, UreqFetch::default()).expect("a good configuration")
    }

    /// From now on, `path` answers this.
    pub fn reply(&self, path: &str, reply: Reply) {
        self.0.replies.lock().unwrap().insert(path.into(), reply);
    }

    /// Ends `reply`.
    pub fn answer_again(&self, path: &str) {
        self.0.replies.lock().unwrap().remove(path);
    }

    pub fn change_id_claims(&self, change: Change) {
        *self.0.change_id.lock().unwrap() = Some(change);
    }

    pub fn change_access_claims(&self, change: Change) {
        *self.0.change_access.lock().unwrap() = Some(change);
    }

    pub fn seen(&self, path: &str) -> Vec<Seen> {
        let seen = self.0.seen.lock().unwrap();
        seen.iter().filter(|s| s.path == path).cloned().collect()
    }

    /// The person opens the address and signs in.
    pub fn browser(&self, authorize_url: &str) -> Callback {
        let url = Url::parse(authorize_url).unwrap();
        assert!(authorize_url.starts_with(&format!("{}/oauth/v2/authorize?", self.0.url)));
        let mut query: Form = url.query_pairs().into_owned().collect();
        let mut take = |name: &str| query.remove(name).unwrap_or_else(|| panic!("no {name}"));
        assert_eq!(take("response_type"), "code");
        assert_eq!(take("code_challenge_method"), "S256");
        let code = self.0.next("SENTINEL-code");
        let state = take("state");
        self.0.grants.lock().unwrap().insert(
            code.clone(),
            Grant {
                client_id: take("client_id"),
                redirect_uri: take("redirect_uri"),
                nonce: take("nonce"),
                code_challenge: take("code_challenge"),
            },
        );
        Callback {
            code,
            state,
            iss: self.0.url.clone(),
        }
    }

    pub fn access_token(&self, sub: &str) -> String {
        self.0.access_token(CLIENT, sub)
    }
}

pub fn sign(typ: &str, claims: &Value) -> String {
    let header = json!({"alg": "RS256", "kid": "k1", "typ": typ});
    let signed = format!(
        "{}.{}",
        B64.encode(header.to_string()),
        B64.encode(claims.to_string())
    );
    let signature = KEY.sign(signed.as_bytes());
    format!("{signed}.{}", B64.encode(signature.to_bytes()))
}

pub fn public_modulus() -> String {
    B64.encode(KEY.as_ref().n_bytes())
}

pub fn now() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    since.as_secs()
}

impl State {
    fn next(&self, name: &str) -> String {
        let mut count = self.count.lock().unwrap();
        *count += 1;
        format!("{name}-{count}")
    }

    fn serve(&self, mut stream: TcpStream) {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let Some(path) = line.split(' ').nth(1).map(str::to_string) else {
            return;
        };
        let (mut authorization, mut length) = (None, 0);
        loop {
            let mut header = String::new();
            reader.read_line(&mut header).unwrap();
            let Some((name, value)) = header.trim_end().split_once(": ") else {
                break;
            };
            match name.to_ascii_lowercase().as_str() {
                "authorization" => authorization = Some(value.to_string()),
                "content-length" => length = value.parse().unwrap(),
                _ => {}
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        let seen = Seen {
            path: path.clone(),
            authorization,
            body: String::from_utf8(body).unwrap(),
        };
        self.seen.lock().unwrap().push(seen.clone());

        let planned = self.replies.lock().unwrap().get(&path).cloned();
        let reply = match planned {
            Some(Reply::Late(wait)) => {
                std::thread::sleep(wait);
                self.answer(&seen)
            }
            Some(reply) => reply,
            None => self.answer(&seen),
        };
        let (status, location, body) = match reply {
            Reply::Late(_) => unreachable!("answered above"),
            Reply::HangUp => return,
            Reply::Answer(status, body) => (status, String::new(), body),
            Reply::Redirect(status, to) => (status, format!("Location: {to}\r\n"), String::new()),
        };
        let head = format!(
            "HTTP/1.1 {status} X\r\n{location}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        // The client may stop reading an answer that is too large.
        let _ = stream.write_all(format!("{head}{body}").as_bytes());
    }

    fn answer(&self, seen: &Seen) -> Reply {
        let url = &self.url;
        let ok = |body: Value| Reply::Answer(200, body.to_string());
        match seen.path.as_str() {
            DISCOVERY => ok(json!({
                "issuer": url,
                "authorization_endpoint": format!("{url}/oauth/v2/authorize"),
                "token_endpoint": format!("{url}{TOKEN}"),
                "jwks_uri": format!("{url}{KEYS}"),
                "revocation_endpoint": format!("{url}{REVOKE}"),
                "end_session_endpoint": format!("{url}/oidc/v1/end_session"),
            })),
            KEYS => {
                let public = KEY.as_ref();
                ok(json!({"keys": [{
                    "kid": "k1", "kty": "RSA", "alg": "RS256",
                    "n": B64.encode(public.n_bytes()), "e": B64.encode(public.e_bytes()),
                }]}))
            }
            TOKEN => self.token(seen),
            REVOKE => {
                let token = seen.form().remove("token").unwrap();
                self.refresh_tokens.lock().unwrap().retain(|t| *t != token);
                Reply::Answer(200, String::new())
            }
            AUTHZ => ok(json!({
                "type": "success", "code": "success", "message": "x", "errors": [],
                "data": {"allowed": true, "reason": "role", "by": "manager"},
            })),
            _ => Reply::Answer(404, String::new()),
        }
    }

    fn token(&self, seen: &Seen) -> Reply {
        let form = seen.form();
        let refuse = |error: &str| Reply::Answer(400, json!({"error": error}).to_string());
        let client_id = match &seen.authorization {
            Some(basic) if *basic == expected_basic() => CLIENT.to_string(),
            Some(_) => return refuse("invalid_client"),
            None => form["client_id"].clone(),
        };
        match form["grant_type"].as_str() {
            "authorization_code" => {
                let Some(grant) = self.grants.lock().unwrap().remove(&form["code"]) else {
                    return refuse("invalid_grant");
                };
                let proven = code_challenge_s256(&form["code_verifier"]) == grant.code_challenge;
                if !proven
                    || grant.client_id != client_id
                    || grant.redirect_uri != form["redirect_uri"]
                {
                    return refuse("invalid_grant");
                }
                let mut claims = json!({
                    "iss": self.url, "sub": PERSON, "aud": client_id, "nonce": grant.nonce,
                    "exp": now() + 900, "iat": now(), "email": "person@example.com",
                });
                if let Some(change) = *self.change_id.lock().unwrap() {
                    change(&mut claims);
                }
                self.tokens(&client_id, PERSON, Some(sign("JWT", &claims)))
            }
            "refresh_token" => {
                let mut live = self.refresh_tokens.lock().unwrap();
                let Some(at) = live.iter().position(|t| *t == form["refresh_token"]) else {
                    live.clear();
                    return refuse("invalid_grant");
                };
                live.remove(at);
                drop(live);
                self.tokens(&client_id, PERSON, None)
            }
            "client_credentials" => Reply::Answer(
                200,
                json!({
                    "access_token": self.access_token(&client_id, &client_id),
                    "token_type": "Bearer", "expires_in": 900,
                })
                .to_string(),
            ),
            _ => refuse("unsupported_grant_type"),
        }
    }

    fn tokens(&self, client_id: &str, sub: &str, id_token: Option<String>) -> Reply {
        let refresh_token = self.next("SENTINEL-refresh");
        let mut live = self.refresh_tokens.lock().unwrap();
        live.push(refresh_token.clone());
        let mut body = json!({
            "access_token": self.access_token(client_id, sub), "token_type": "Bearer",
            "expires_in": 900, "refresh_token": refresh_token,
        });
        if let Some(id_token) = id_token {
            body["id_token"] = json!(id_token);
        }
        Reply::Answer(200, body.to_string())
    }

    fn access_token(&self, client_id: &str, sub: &str) -> String {
        let mut claims = json!({
            "iss": self.url, "sub": sub, "aud": PROJECT, "client_id": client_id,
            "exp": now() + 900, "iat": now(), "jti": "j", "scope": "openid", "sid": "s",
        });
        if let Some(change) = *self.change_access.lock().unwrap() {
            change(&mut claims);
        }
        sign("at+jwt", &claims)
    }
}

fn expected_basic() -> String {
    let encoded = SECRET.replace('/', "%2F").replace('+', "%2B");
    format!("Basic {}", STANDARD.encode(format!("{CLIENT}:{encoded}")))
}
