//! 面向 HTTP、TCP、WebSocket 等任意传输协议的 access token 本地验签能力。

use std::{collections::HashMap, fmt};

use jsonwebtokens::{Algorithm, AlgorithmID, Verifier};
use serde::Deserialize;
use serde_json::{Map, Value};
use url::Url;

use crate::decode_base64_url;

/// 验签成功后可绑定到请求或长连接会话的认证主体。
#[derive(Debug, Clone)]
pub struct AuthenticatedPrincipal {
    /// AllAuth 用户唯一标识，对应 `sub`。
    pub subject: String,
    /// 经签名验证后的完整 claims，供业务读取约定的扩展字段。
    pub claims: Map<String, Value>,
}

#[derive(Debug)]
pub enum ResourceServerError {
    MissingKeySource,
    ConflictingKeySource,
    InvalidPlatformUrl(url::ParseError),
    JwksRequest(reqwest::Error),
    InvalidJwks(serde_json::Error),
    InvalidJwk(String),
    InvalidToken(String),
    MissingSubject,
}

impl fmt::Display for ResourceServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingKeySource => write!(f, "必须配置 AllAuth 平台地址或静态 JWKS"),
            Self::ConflictingKeySource => write!(f, "AllAuth 平台地址与静态 JWKS 不能同时配置"),
            Self::InvalidPlatformUrl(error) => write!(f, "平台地址无效：{error}"),
            Self::JwksRequest(error) => write!(f, "获取 JWKS 失败：{error}"),
            Self::InvalidJwks(error) => write!(f, "JWKS 格式无效：{error}"),
            Self::InvalidJwk(error) => write!(f, "JWK 无效：{error}"),
            Self::InvalidToken(error) => write!(f, "access token 无效：{error}"),
            Self::MissingSubject => write!(f, "access token 缺少 sub"),
        }
    }
}

impl std::error::Error for ResourceServerError {}

/// `ResourceServer` 的构造器。两种密钥来源互斥，避免密钥信任关系不明确。
#[derive(Default)]
pub struct ResourceServerBuilder {
    platform_url: Option<String>,
    jwks: Option<String>,
    issuer: Option<String>,
    audience: Option<String>,
}

impl ResourceServerBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// 配置 AllAuth 平台根地址；构建时会请求 `<平台地址>/jwk`。
    pub fn with_platform_url(mut self, platform_url: impl Into<String>) -> Self {
        self.platform_url = Some(platform_url.into());
        self
    }

    /// 配置静态 JWKS 内容，适合离线部署或由调用方自行管理密钥轮换。
    pub fn with_jwks(mut self, jwks: impl Into<String>) -> Self {
        self.jwks = Some(jwks.into());
        self
    }

    /// 可选：要求 token 的 `iss` 与指定值一致。
    pub fn with_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = Some(issuer.into());
        self
    }

    /// 可选：要求 token 的 `aud` 包含指定资源服务标识。
    pub fn with_audience(mut self, audience: impl Into<String>) -> Self {
        self.audience = Some(audience.into());
        self
    }

    pub fn build(self) -> Result<ResourceServer, ResourceServerError> {
        let jwks = match (self.platform_url, self.jwks) {
            (None, None) => return Err(ResourceServerError::MissingKeySource),
            (Some(_), Some(_)) => return Err(ResourceServerError::ConflictingKeySource),
            (None, Some(jwks)) => jwks,
            (Some(platform_url), None) => load_jwks(&platform_url)?,
        };
        ResourceServer::from_jwks(jwks, self.issuer, self.audience)
    }
}

pub struct ResourceServer {
    keys: HashMap<String, Algorithm>,
    issuer: Option<String>,
    audience: Option<String>,
}

impl ResourceServer {
    pub fn builder() -> ResourceServerBuilder {
        ResourceServerBuilder::new()
    }

    fn from_jwks(
        jwks: String,
        issuer: Option<String>,
        audience: Option<String>,
    ) -> Result<Self, ResourceServerError> {
        let set: JwkSet = serde_json::from_str(&jwks).map_err(ResourceServerError::InvalidJwks)?;
        let mut keys = HashMap::new();
        for key in set.keys {
            if key.kty != "RSA" || key.key_use.as_deref().is_some_and(|value| value != "sig") {
                continue;
            }
            let kid = key
                .kid
                .ok_or_else(|| ResourceServerError::InvalidJwk("RSA 签名密钥缺少 kid".into()))?;
            let n = key
                .n
                .ok_or_else(|| ResourceServerError::InvalidJwk(format!("密钥 {kid} 缺少 n")))?;
            let e = key
                .e
                .ok_or_else(|| ResourceServerError::InvalidJwk(format!("密钥 {kid} 缺少 e")))?;
            let algorithm = Algorithm::new_rsa_n_e_b64_verifier(AlgorithmID::RS256, &n, &e)
                .map_err(|error| ResourceServerError::InvalidJwk(error.to_string()))?;
            keys.insert(kid, algorithm);
        }
        if keys.is_empty() {
            return Err(ResourceServerError::InvalidJwk(
                "未找到可用的 RSA 签名密钥".into(),
            ));
        }
        Ok(Self {
            keys,
            issuer,
            audience,
        })
    }

    /// 验证原始 access token；调用方可从 HTTP、TCP 握手帧或其他任意位置提取 token。
    pub fn verify_access_token(
        &self,
        raw_token: &str,
    ) -> Result<AuthenticatedPrincipal, ResourceServerError> {
        let header = parse_header(raw_token)?;
        if header.alg != "RS256" {
            return Err(ResourceServerError::InvalidToken(
                "仅支持 RS256 算法".into(),
            ));
        }
        let kid = header
            .kid
            .ok_or_else(|| ResourceServerError::InvalidToken("JWT header 缺少 kid".into()))?;
        let algorithm = self
            .keys
            .get(&kid)
            .ok_or_else(|| ResourceServerError::InvalidToken(format!("未知 kid：{kid}")))?;

        let mut verifier = Verifier::create();
        if let Some(issuer) = &self.issuer {
            verifier.issuer(issuer);
        }
        if let Some(audience) = &self.audience {
            verifier.audience(audience);
        }
        let claims = verifier
            .build()
            .map_err(|error| ResourceServerError::InvalidToken(error.to_string()))?
            .verify(raw_token, algorithm)
            .map_err(|error| ResourceServerError::InvalidToken(error.to_string()))?;
        let claims = claims
            .as_object()
            .cloned()
            .ok_or_else(|| ResourceServerError::InvalidToken("claims 必须是 JSON 对象".into()))?;
        let subject = claims
            .get("sub")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or(ResourceServerError::MissingSubject)?
            .to_owned();
        Ok(AuthenticatedPrincipal { subject, claims })
    }
}

fn load_jwks(platform_url: &str) -> Result<String, ResourceServerError> {
    let mut url = Url::parse(platform_url).map_err(ResourceServerError::InvalidPlatformUrl)?;
    url.set_path("/jwk");
    url.set_query(None);
    reqwest::blocking::Client::new()
        .get(url)
        .send()
        .map_err(ResourceServerError::JwksRequest)?
        .error_for_status()
        .map_err(ResourceServerError::JwksRequest)?
        .text()
        .map_err(ResourceServerError::JwksRequest)
}

fn parse_header(token: &str) -> Result<TokenHeader, ResourceServerError> {
    let header = token
        .split('.')
        .next()
        .ok_or_else(|| ResourceServerError::InvalidToken("JWT 格式错误".into()))?;
    let bytes = decode_base64_url(header)
        .map_err(|error| ResourceServerError::InvalidToken(error.to_string()))?;
    serde_json::from_slice(&bytes)
        .map_err(|error| ResourceServerError::InvalidToken(format!("JWT header 无效：{error}")))
}

#[derive(Deserialize)]
struct TokenHeader {
    alg: String,
    kid: Option<String>,
}

#[derive(Deserialize)]
struct JwkSet {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct Jwk {
    kty: String,
    #[serde(rename = "use")]
    key_use: Option<String>,
    kid: Option<String>,
    n: Option<String>,
    e: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::{ResourceServer, ResourceServerBuilder, ResourceServerError};

    const JWKS: &str = r#"{"keys":[{"kty":"RSA","use":"sig","kid":"key1","n":"AQAB","e":"AQAB"}]}"#;

    #[test]
    fn requires_exactly_one_key_source() {
        assert!(matches!(
            ResourceServer::builder().build(),
            Err(ResourceServerError::MissingKeySource)
        ));
        assert!(matches!(
            ResourceServerBuilder::new()
                .with_platform_url("https://allauth.weijun.me")
                .with_jwks(JWKS)
                .build(),
            Err(ResourceServerError::ConflictingKeySource)
        ));
    }

    #[test]
    fn accepts_a_static_rsa_jwks() {
        ResourceServer::builder().with_jwks(JWKS).build().unwrap();
    }
}
