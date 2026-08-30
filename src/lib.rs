use std::{fmt, io, time::Duration};

use serde::Deserialize;
use url::Url;

#[cfg(feature = "authorization_code_server")]
pub mod authorization_code_server;
#[cfg(feature = "cli")]
pub mod cli;
#[cfg(feature = "resource-server")]
pub mod resource_server;

/// 已部署的 AllAuth 公网端点。
pub const ALLAUTH_AUTHORIZE_ENDPOINT: &str = "https://id.allauth.weijun.me/auth";
pub const ALLAUTH_TOKEN_ENDPOINT: &str = "https://allauth.weijun.me/token";

#[derive(Debug)]
pub enum Error {
    InvalidUrl(url::ParseError),
    Http(reqwest::Error),
    Json(serde_json::Error),
    Io(io::Error),
    Callback(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(error) => write!(f, "invalid URL: {error}"),
            Self::Http(error) => write!(f, "HTTP request failed: {error}"),
            Self::Json(error) => write!(f, "JSON data is invalid: {error}"),
            Self::Io(error) => write!(f, "I/O failed: {error}"),
            Self::Callback(error) => write!(f, "authorization callback failed: {error}"),
        }
    }
}

impl std::error::Error for Error {}
impl From<url::ParseError> for Error {
    fn from(error: url::ParseError) -> Self {
        Self::InvalidUrl(error)
    }
}
impl From<reqwest::Error> for Error {
    fn from(error: reqwest::Error) -> Self {
        Self::Http(error)
    }
}
impl From<serde_json::Error> for Error {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}
impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Clone, Debug)]
pub struct Client {
    authorization_endpoint: Url,
    token_endpoint: Url,
    client_id: String,
    scope: String,
}

impl Client {
    pub fn allauth(client_id: impl Into<String>) -> Result<Self, Error> {
        Self::new(
            ALLAUTH_AUTHORIZE_ENDPOINT,
            ALLAUTH_TOKEN_ENDPOINT,
            client_id,
        )
    }
    pub fn new(
        authorization_endpoint: impl AsRef<str>,
        token_endpoint: impl AsRef<str>,
        client_id: impl Into<String>,
    ) -> Result<Self, Error> {
        Ok(Self {
            authorization_endpoint: Url::parse(authorization_endpoint.as_ref())?,
            token_endpoint: Url::parse(token_endpoint.as_ref())?,
            client_id: client_id.into(),
            scope: "openid".to_owned(),
        })
    }
    pub fn with_scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = scope.into();
        self
    }
    /// `state` 应由调用方安全随机生成，并保存至处理回调完成。
    pub fn authorization_url(&self, redirect_uri: &str, state: &str) -> Result<Url, Error> {
        Url::parse(redirect_uri)?;
        let mut url = self.authorization_endpoint.clone();
        url.query_pairs_mut()
            .append_pair("scope", &self.scope)
            .append_pair("response_type", "code")
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("client_id", &self.client_id)
            .append_pair("state", state);
        Ok(url)
    }
    pub fn exchange_code<'a>(
        &'a self,
        code: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> AccessTokenRequest<'a> {
        AccessTokenRequest {
            client: self,
            code: code.into(),
            redirect_uri: redirect_uri.into(),
        }
    }
}

pub struct AccessTokenRequest<'a> {
    client: &'a Client,
    code: String,
    redirect_uri: String,
}
impl<'a> AccessTokenRequest<'a> {
    pub fn send(self) -> Result<AccessTokenResponse, Error> {
        Ok(reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()?
            .post(self.client.token_endpoint.clone())
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", self.code.as_str()),
                ("redirect_uri", self.redirect_uri.as_str()),
            ])
            .send()?
            .error_for_status()?
            .json()?)
    }
}

#[derive(Debug, Deserialize)]
pub struct AccessTokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    pub refresh_token: String,
    pub id_token: String,
}

impl AccessTokenResponse {
    /// 仅解析 ID Token 的 payload，供 CLI 展示登录结果；生产环境仍应验证签名。
    pub fn id_token_claims(&self) -> Result<serde_json::Value, Error> {
        let payload = self
            .id_token
            .split('.')
            .nth(1)
            .ok_or_else(|| Error::Callback("ID Token 格式错误".into()))?;
        Ok(serde_json::from_slice(&decode_base64_url(payload)?)?)
    }
}

/// JWT 的 payload 使用 Base64URL 编码；此处只做轻量解码，不负责签名校验。
fn decode_base64_url(input: &str) -> Result<Vec<u8>, Error> {
    let (mut output, mut buffer, mut bits) = (Vec::new(), 0u32, 0u8);
    for byte in input.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return Err(Error::Callback("ID Token 含有非法 Base64URL 字符".into())),
        } as u32;
        buffer = (buffer << 6) | value;
        bits += 6;
        while bits >= 8 {
            bits -= 8;
            output.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::Client;
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::TcpListener,
        thread,
    };
    #[test]
    fn builds_the_deployed_allauth_authorization_url() {
        let url = Client::allauth("allauth-id")
            .unwrap()
            .authorization_url("https://id.allauth.weijun.me/", "state-123")
            .unwrap();
        assert_eq!(
            url.as_str().split('?').next().unwrap(),
            "https://id.allauth.weijun.me/auth"
        );
        let query: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(query.get("scope"), Some(&"openid".to_owned()));
        assert_eq!(query.get("response_type"), Some(&"code".to_owned()));
        assert_eq!(
            query.get("redirect_uri"),
            Some(&"https://id.allauth.weijun.me/".to_owned())
        );
        assert_eq!(query.get("client_id"), Some(&"allauth-id".to_owned()));
        assert_eq!(query.get("state"), Some(&"state-123".to_owned()));
    }
    #[test]
    fn exchanges_a_code_using_the_allauth_token_form_contract() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}/token", listener.local_addr().unwrap());
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line, "POST /token HTTP/1.1\r\n");
            let mut length = 0;
            loop {
                line.clear();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" {
                    break;
                }
                if let Some(value) = line
                    .strip_prefix("content-length: ")
                    .or_else(|| line.strip_prefix("Content-Length: "))
                {
                    length = value.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            let request = String::from_utf8(body).unwrap();
            assert!(request.contains("grant_type=authorization_code"));
            assert!(request.contains("code=test-code"));
            assert!(request.contains("redirect_uri=http%3A%2F%2F127.0.0.1%3A20088%2Fcallback"));
            let body = r#"{"access_token":"access","token_type":"Bearer","expires_in":3600,"refresh_token":"refresh","id_token":"id"}"#;
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).unwrap();
        });
        let client = Client::new("https://id.example.test/auth", endpoint, "client").unwrap();
        let tokens = client
            .exchange_code("test-code", "http://127.0.0.1:20088/callback")
            .send()
            .unwrap();
        server.join().unwrap();
        assert_eq!(tokens.access_token, "access");
    }

    #[test]
    fn decodes_id_token_claims_for_cli_display() {
        let tokens = super::AccessTokenResponse {
            access_token: "access".into(),
            token_type: "Bearer".into(),
            expires_in: 3600,
            refresh_token: "refresh".into(),
            id_token: "header.eyJzdWIiOiIxMjMiLCJuYW1lIjoiV2VpIn0.signature".into(),
        };

        assert_eq!(tokens.id_token_claims().unwrap()["name"], "Wei");
    }
}
