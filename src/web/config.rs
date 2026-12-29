use super::WebError;
use crate::core::is_https_or_local;

/// What [`super::WebClient::new`] needs. Read the secret from the environment or a secret store.
#[derive(Clone)]
pub struct WebConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    /// `https`, or `http` on `127.0.0.1`, `[::1]` or `localhost` for local work.
    pub redirect_uri: String,
    /// 16 digits: the `aud` of our access tokens.
    pub project_number: String,
}

impl std::fmt::Debug for WebConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebConfig")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("redirect_uri", &self.redirect_uri)
            .field("project_number", &self.project_number)
            .finish()
    }
}

impl WebConfig {
    pub(super) fn check(&self) -> Result<(), WebError> {
        let refuse = |why| Err(WebError::InvalidConfig(why));
        if self.client_id.is_empty() {
            return refuse("client_id is empty");
        }
        if self.client_secret.is_empty() {
            return refuse("client_secret is empty");
        }
        if !is_number(&self.project_number) {
            return refuse("project_number is not 16 digits");
        }
        if !is_https_or_local(&self.issuer) {
            return refuse("issuer is not https");
        }
        if !allows_web_redirect(&self.redirect_uri) {
            return refuse("redirect_uri is not an https address without fragment and user name");
        }
        Ok(())
    }
}

/// A project or organization number.
pub(super) fn is_number(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| b.is_ascii_digit())
}

/// Whether the web client takes `uri` as its redirect address
/// (`contract/auth/pkce/testcases/web-redirect-uri.json`).
pub fn allows_web_redirect(uri: &str) -> bool {
    is_https_or_local(uri) && !uri.contains('#')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::vectors;

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Case {
        name: String,
        redirect_uri: String,
        allowed: bool,
    }

    #[test]
    fn redirect_addresses_match_the_contract() {
        let cases: Vec<Case> = vectors("pkce/testcases/web-redirect-uri.json");
        assert!(!cases.is_empty());
        for case in cases {
            let got = allows_web_redirect(&case.redirect_uri);
            assert_eq!(got, case.allowed, "case {:?}", case.name);
        }
    }

    #[test]
    fn addresses_that_the_parser_repairs_are_refused() {
        for uri in [
            " https://app.example.com/callback",
            "https:app.example.com/callback",
            "https:\\\\app.example.com/callback",
            "https://app.example\n.com/callback",
            "https://:secret@app.example.com/callback",
        ] {
            assert!(!allows_web_redirect(uri), "{uri:?}");
        }
    }

    #[test]
    fn each_wrong_setting_is_refused() {
        let good = WebConfig {
            issuer: "https://auth.example.com".into(),
            client_id: "client".into(),
            client_secret: "secret".into(),
            redirect_uri: "https://app.example.com/callback".into(),
            project_number: "1234567890123456".into(),
        };
        assert!(good.check().is_ok());
        let bad: [fn(&mut WebConfig); 7] = [
            |c| c.client_id.clear(),
            |c| c.client_secret.clear(),
            |c| c.project_number = "123".into(),
            |c| c.project_number = "12345678901234ab".into(),
            |c| c.project_number = "١١١١١١١١".into(),
            |c| c.issuer = "http://auth.example.com".into(),
            |c| c.redirect_uri = "http://app.example.com/callback".into(),
        ];
        for change in bad {
            let mut config = good.clone();
            change(&mut config);
            assert!(matches!(config.check(), Err(WebError::InvalidConfig(_))));
        }
    }
}
