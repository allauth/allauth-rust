use url::{ParseError, Url};

use crate::{AuthorizeRequest, Client, DOMAIN, AccessTokenRequest};

impl Client {
    pub fn platform_authorize_request(&self) -> AuthorizeRequest {
        AuthorizeRequest {
            client_id: &self.id,
            url: get_platform_authorize_url().unwrap(),
            redirect_uri: self.redirect_uri.clone(),
        }
    }

    pub fn platform_exchange_code(&self, code: String) -> AccessTokenRequest {
        AccessTokenRequest {
            client_id: &self.id,
            url: get_platform_token_url().unwrap(),
            redirect_uri: self.redirect_uri.clone(),
            code,
        }
    }
}

fn get_platform_authorize_url() -> Result<Url, ParseError> {
    Url::parse(&format!("{}{}", DOMAIN, "/platform/authorize"))
}

fn get_platform_token_url() -> Result<Url, ParseError> {
    Url::parse(&format!("{}{}", DOMAIN, "/platform/token"))
}
