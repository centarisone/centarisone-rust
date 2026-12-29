use std::sync::Arc;

use super::{CachedJwks, CoreError, Discovery, HttpFetch, JwkSet, parse_discovery};

/// How long the keys are used before they are read again: 5 minutes, as centarisone documents.
const JWKS_CACHE_TTL_SECS: u64 = 300;

pub(crate) type JwksFetch = Box<dyn Fn() -> Result<JwkSet, CoreError> + Send + Sync>;

/// One issuer after discovery, with its keys.
pub(crate) struct Issuer<Http> {
    pub(crate) discovery: Discovery,
    pub(crate) http: Arc<Http>,
    pub(crate) keys: CachedJwks<JwksFetch>,
}

impl<Http: HttpFetch + Send + Sync + 'static> Issuer<Http> {
    pub(crate) fn discover(issuer_url: &str, http: Http) -> Result<Self, CoreError> {
        let http = Arc::new(http);
        let base = without_last_slash(issuer_url);
        let discovery_url = format!("{base}/.well-known/openid-configuration");
        let discovery = parse_discovery(&get(&*http, &discovery_url)?)?;
        if without_last_slash(&discovery.issuer) != base {
            return Err(CoreError::IssuerMismatch {
                configured: issuer_url.to_string(),
                discovered: discovery.issuer,
            });
        }

        let jwks_uri = discovery.jwks_uri.clone();
        let http_for_keys = http.clone();
        let fetch: JwksFetch =
            Box::new(move || JwkSet::from_json(&get(&*http_for_keys, &jwks_uri)?));
        Ok(Self {
            discovery,
            http,
            keys: CachedJwks::new(JWKS_CACHE_TTL_SECS, fetch),
        })
    }
}

impl<Http> Issuer<Http> {
    /// For the `iss` of a callback. The `iss` of a token has no such room.
    pub(crate) fn is_named_by(&self, iss: &str) -> bool {
        without_last_slash(iss) == without_last_slash(&self.discovery.issuer)
    }
}

fn without_last_slash(url: &str) -> &str {
    url.strip_suffix('/').unwrap_or(url)
}

fn get(http: &impl HttpFetch, url: &str) -> Result<String, CoreError> {
    let resp = http.get(url)?;
    if (200..300).contains(&resp.status) {
        Ok(resp.body)
    } else {
        Err(CoreError::HttpStatus {
            url: url.to_string(),
            status: resp.status,
        })
    }
}
