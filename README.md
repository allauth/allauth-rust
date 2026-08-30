# allauth-rust

`allauth-rust` 提供两类能力：

- 授权码登录：生成 AllAuth 登录地址、接收本地回调并兑换 token。
- 资源服务验签：业务服务在本地验证 access token。

## 安装

仅使用授权码登录时：

```toml
[dependencies]
allauth-rust = { git = "https://github.com/allauth/allauth-rust.git", features = ["cli"] }
```

业务服务需要验证 access token 时启用 `resource-server`：

```toml
[dependencies]
allauth-rust = { git = "https://github.com/allauth/allauth-rust.git", features = ["resource-server"] }
```

## 授权码登录

默认客户端使用已部署的 AllAuth 公网端点：

- 授权页：`https://id.allauth.weijun.me/auth`
- Token 接口：`https://allauth.weijun.me/token`

```rust
use allauth_rust::Client;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = Client::allauth("cli")?;
    let tokens = client.require_tokens()?;

    println!("用户信息：{}", tokens.id_token_claims()?);
    Ok(())
}
```

运行示例：

```powershell
cargo run -p allauth-rust --example example --features cli
```

`id_token_claims()` 只用于展示 ID Token payload，**不会验证签名**；它不能作为服务端鉴权依据。

## 资源服务本地验签

`ResourceServer` 的核心 API 只接收原始 token 字符串：

```rust
let principal = verifier.verify_access_token(raw_token)?;
```

验签成功后得到：

```rust
pub struct AuthenticatedPrincipal {
    pub subject: String,
    pub claims: serde_json::Map<String, serde_json::Value>,
}
```

### 在线获取 JWKS

构造器在 `build()` 时请求 `<平台地址>/jwk`：

```rust
use allauth_rust::resource_server::ResourceServer;

let verifier = ResourceServer::builder()
    .with_platform_url("https://allauth.weijun.me")
    .build()?;

let principal = verifier.verify_access_token(raw_token)?;
println!("已认证用户：{}", principal.subject);
```

### 使用静态 JWKS

可直接提供静态 JWKS JSON：

```rust
use allauth_rust::resource_server::ResourceServer;

let jwks = r#"{
  "keys": [{
    "kty": "RSA",
    "use": "sig",
    "kid": "key1",
    "n": "...",
    "e": "AQAB"
  }]
}"#;

let verifier = ResourceServer::builder()
    .with_jwks(jwks)
    .build()?;
```

必须且只能配置一种密钥来源：

- `with_platform_url(...)`：在线获取 JWKS。
- `with_jwks(...)`：使用静态 JWKS。
- 两者都不配置，或同时配置，`build()` 都会返回错误。

### 校验 issuer 与 audience

建议生产环境固定预期的 `iss` 和 `aud`：

```rust
let verifier = ResourceServer::builder()
    .with_platform_url("https://allauth.weijun.me")
    .with_issuer("https://allauth.weijun.me")
    .with_audience("weijun-network")
    .build()?;
```

`verify_access_token` 仅接受原始 token 字符串，不绑定 HTTP；它只接受 `RS256`，要求 header 含 `kid`、payload 含非空 `sub`，并验证签名及配置的 `iss`、`aud`。

## 服务端 token 合约

资源服务验签要求 AllAuth access token 满足以下条件：

- 使用 `RS256` 签名。
- JWT header 带有与 JWKS 相同的 `kid`。
- payload 至少包含非空 `sub`。
- 生产环境应包含并校验 `iss`、`aud`、`exp`、`iat`，可选包含 `nbf`、`jti`、`scope`、`tenant_id`。

不要将 ID Token 或 refresh token 当作业务 API 的 Bearer token。业务 API 应只接受 access token。

## 验证

```powershell
cargo test -p allauth-rust --all-features
```
