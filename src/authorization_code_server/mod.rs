use crate::{Client, Error};
use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    time::{SystemTime, UNIX_EPOCH},
};
use url::Url;

impl Client {
    /// 在本机临时监听回调地址，避免要求用户手动复制授权码。
    pub fn require_code(&self, print_uri: impl FnOnce(&str)) -> Result<(String, String), Error> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let redirect_uri = format!("http://{}/callback", listener.local_addr()?);
        // 与 Web SDK 保持相同的 state 参数形式；当前身份站尚未在回调中透传该字段。
        let state = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| Error::Callback(error.to_string()))?
            .as_millis()
            .to_string();
        let authorization_url = self.authorization_url(&redirect_uri, &state)?;
        print_uri(authorization_url.as_str());
        Ok((wait_for_code(listener)?, redirect_uri))
    }
}

fn wait_for_code(listener: TcpListener) -> Result<String, Error> {
    // 授权完成后浏览器只会访问一次此地址，读取请求行即可取得查询参数。
    let (mut stream, _) = listener.accept()?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    reader.read_line(&mut request_line)?;
    let target = request_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| Error::Callback("malformed HTTP request".into()))?;
    let callback_url = Url::parse(&format!("http://localhost{target}"))?;
    let result = match callback_url.query_pairs().find(|(key, _)| key == "code") {
        Some((_, code)) => Ok(code.into_owned()),
        None => Err(Error::Callback(
            callback_url
                .query_pairs()
                .find(|(key, _)| key == "error")
                .map(|(_, value)| value.into_owned())
                .unwrap_or_else(|| "missing code".into()),
        )),
    };
    let body = if result.is_ok() {
        "登录已完成，请返回终端继续。"
    } else {
        "登录未完成，请在终端查看错误信息。"
    };
    write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body)?;
    result
}
