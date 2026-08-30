use crate::{AccessTokenResponse, Client, Error};

impl Client {
    /// 启动浏览器登录、接收本地回调，并兑换完整令牌响应。
    pub fn require_tokens(&self) -> Result<AccessTokenResponse, Error> {
        let (code, redirect_uri) =
            self.require_code(|uri| println!("请在浏览器中打开以下地址完成登录：\n{uri}"))?;
        self.exchange_code(code, redirect_uri).send()
    }

    /// 只需要 access token 时使用此便捷方法。
    pub fn require_access_token(&self) -> Result<String, Error> {
        Ok(self.require_tokens()?.access_token)
    }
}
