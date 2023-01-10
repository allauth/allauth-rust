use std::collections::HashMap;

use serde::Deserialize;
use url::{ParseError, Url};

#[cfg(feature = "authorization_code_server")]
pub mod authorization_code_server;
#[cfg(feature = "cli")]
pub mod cli;

pub struct Client {
    domain: String,
    id: String,
    secret: Option<String>,
    redirect_uri: Option<String>,
}

impl Client {
    pub fn new(domain: String, id: String) -> Self {
        Self {
            domain,
            id,
            secret: None,
            redirect_uri: None,
        }
    }

    pub fn authorize_request(&self) -> AuthorizeRequest {
        AuthorizeRequest {
            client_id: &self.id,
            url: get_authorize_url(self.domain.as_str()).unwrap(),
            redirect_uri: self.redirect_uri.clone(),
        }
    }

    pub fn exchange_code(&self, code: String) -> AccessTokenRequest {
        AccessTokenRequest {
            client_id: &self.id,
            url: get_token_url(self.domain.as_str()).unwrap(),
            redirect_uri: self.redirect_uri.clone(),
            code,
        }
    }

    pub fn set_redirect_uri(&mut self, redirect_uri: String) {
        self.redirect_uri = Some(redirect_uri);
    }
}

pub struct AccessTokenRequest<'a> {
    client_id: &'a str,
    url: Url,
    redirect_uri: Option<String>,
    code: String,
}

impl<'a> AccessTokenRequest<'a> {
    fn url(&self) -> Url {
        let url = self.url.clone();

        url
    }

    fn body(&self) -> HashMap<&'static str, String> {
        let mut map = HashMap::new();

        map.insert("grant_type", "authorization_code".into());
        map.insert("client_id", self.client_id.to_owned());
        map.insert("code", self.code.clone());
        map.insert(
            "redirect_uri",
            self.redirect_uri.clone().expect("redirect_uri is required"),
        );

        map
    }

    pub fn require_response(self) -> AccessTokenResponse {
        let request = reqwest::blocking::Client::new();
        let response: AccessTokenResponse = request
            .post(self.url())
            .form(&self.body())
            .send()
            .unwrap()
            .json()
            .unwrap();
        response
    }
}

#[derive(Debug, Deserialize)]
pub struct AccessTokenResponse {
    access_token: String,
    token_type: String,
    expires_in: usize,
    refresh_token: String,
    id_token: String,
}

pub struct AuthorizeRequest<'a> {
    client_id: &'a str,
    url: Url,
    redirect_uri: Option<String>,
}

impl<'a> AuthorizeRequest<'a> {
    pub fn url(self) -> Url {
        let mut url = self.url;

        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", self.client_id)
            .append_pair(
                "redirect_uri",
                &self.redirect_uri.clone().expect("redirect_uri is required"),
            );

        url
    }
}

fn get_authorize_url(domain: &str) -> Result<Url, ParseError> {
    Url::parse(&format!("https://{}{}", domain, "/authorize"))
}

fn get_token_url(domain: &str) -> Result<Url, ParseError> {
    Url::parse(&format!("https://{}{}", domain, "/token"))
}
