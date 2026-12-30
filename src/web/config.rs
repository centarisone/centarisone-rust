use super::WebError;
use crate::core::{https_or_local, issuer_base};

/// What [`super::WebClient::new`] needs. Read the secret from the environment or a secret store.
#[derive(Clone)]
#[non_exhaustive]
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
    /// The fields in their order. [`WebClient::new`](super::WebClient::new) checks them.
    pub fn new(
        issuer: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_uri: impl Into<String>,
        project_number: impl Into<String>,
    ) -> Self {
        Self {
            issuer: issuer.into(),
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            redirect_uri: redirect_uri.into(),
            project_number: project_number.into(),
        }
    }

    pub(super) fn service(&self) -> ServiceConfig {
        ServiceConfig::new(
            &self.issuer,
            &self.client_id,
            &self.client_secret,
            &self.project_number,
        )
    }

    pub(super) fn check_redirect(&self) -> Result<(), WebError> {
        if !allows_web_redirect(&self.redirect_uri) {
            return Err(WebError::InvalidConfig(
                "redirect_uri is not an https address without fragment and user name",
            ));
        }
        Ok(())
    }
}

/// What [`super::ServiceClient::new`] needs. Read the secret from the environment or a secret store.
#[derive(Clone)]
#[non_exhaustive]
pub struct ServiceConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    /// 16 digits: the `aud` of our access tokens.
    pub project_number: String,
}

impl std::fmt::Debug for ServiceConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceConfig")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("project_number", &self.project_number)
            .finish()
    }
}

impl ServiceConfig {
    /// The fields in their order. [`ServiceClient::new`](super::ServiceClient::new) checks them.
    pub fn new(
        issuer: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        project_number: impl Into<String>,
    ) -> Self {
        Self {
            issuer: issuer.into(),
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            project_number: project_number.into(),
        }
    }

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
        issuer_base(&self.issuer).map_err(|e| WebError::from_core(e, false))?;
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
    https_or_local(uri).is_some() && !uri.contains('#')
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
        let check = |c: &WebConfig| c.service().check().and_then(|()| c.check_redirect());
        assert!(check(&good).is_ok());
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
            assert!(matches!(check(&config), Err(WebError::InvalidConfig(_))));
        }
    }
}
