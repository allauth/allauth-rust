#[cfg(feature = "platform")]
pub mod platform;

use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
};

use url::Url;

use crate::Client;

const BIND_ADDR: &'static str = "127.0.0.1:20088";

impl Client {
    pub fn require_code(&mut self, print_uri_fn: fn(&str)) -> String {
        let redirect_uri = format!("http://{}", BIND_ADDR); // we need something like http://127.0.0.1:20088
        self.set_redirect_uri(redirect_uri.clone());
        print_uri_fn(self.authorize_request().url().to_string().as_str());

        start_http_server_waits_for_code(self)
    }
}

fn start_http_server_waits_for_code(client: &mut Client) -> String {
    // Accept one connection
    let listener = get_tcp_listener().unwrap();
    let (mut stream, _) = listener.accept().unwrap();
    let code;
    {
        let mut reader = BufReader::new(&stream);

        let mut request_line = String::new();
        reader.read_line(&mut request_line).unwrap();

        let redirect_url = request_line.split_whitespace().nth(1).unwrap();
        let url = Url::parse(&("http://localhost".to_string() + redirect_url)).unwrap();

        let code_pair = url
            .query_pairs()
            .find(|pair| {
                let &(ref key, _) = pair;
                key == "code"
            })
            .unwrap();

        let (_, value) = code_pair;
        code = value.into_owned();
    }

    let message = "Go back to your terminal :)";
    let response = format!(
        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{}",
        message.len(),
        message
    );
    stream.write_all(response.as_bytes()).unwrap();

    code
}

fn get_tcp_listener() -> Result<TcpListener, &'static str> {
    TcpListener::bind(BIND_ADDR).map_err(|_| "no available port")
}
