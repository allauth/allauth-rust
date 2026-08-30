use allauth_rust::Client;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = Client::allauth("cli")?;
    let tokens = client.require_tokens()?;

    // 示例只展示解析后的身份信息，避免将访问令牌写入终端日志。
    println!("登录成功。");
    println!(
        "令牌类型：{}，有效期：{} 秒",
        tokens.token_type, tokens.expires_in
    );
    println!(
        "用户信息：\n{}",
        serde_json::to_string_pretty(&tokens.id_token_claims()?)?
    );
    Ok(())
}
