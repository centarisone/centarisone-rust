use super::WebError;
use super::config::ServiceConfig;
use super::endpoint::{ServiceToken, TokenEndpoint};
use crate::core::HttpFetchBasic;

/// Gets tokens for the service account of an application that signs nobody in, such as a job. It
/// keeps no token.
pub struct ServiceClient<Http> {
    config: ServiceConfig,
    endpoint: TokenEndpoint<Http>,
}

impl<Http> std::fmt::Debug for ServiceClient<Http> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceClient")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl<Http: HttpFetchBasic + Send + Sync + 'static> ServiceClient<Http> {
    /// Checks `config`. No request goes out. Make one at start-up and share it: it keeps the
    /// discovery document and the keys.
    pub fn new(config: ServiceConfig, http: Http) -> Result<Self, WebError> {
        Ok(Self {
            endpoint: TokenEndpoint::new(&config, http)?,
            config,
        })
    }

    /// A checked token. There is no refresh token: ask again before it expires.
    pub fn client_credentials(&self) -> Result<ServiceToken, WebError> {
        self.endpoint.client_credentials()
    }
}
