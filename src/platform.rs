use url::{ParseError, Url};

use crate::{AuthorizeRequest, Client, DOMAIN};

impl Client {
    pub fn platform_authorize_request(&self) -> AuthorizeRequest {
        AuthorizeRequest {
            client_id: &self.id,
            url: get_platform_authorize_url().unwrap(),
            redirect_uri: None,
        }
    }
}

fn get_platform_authorize_url() -> Result<Url, ParseError> {
    Url::parse(&format!("{}{}", DOMAIN, "/platform/authorize"))
}
