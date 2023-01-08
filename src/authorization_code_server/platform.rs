use crate::Client;

use super::{start_http_server_waits_for_code, BIND_ADDR};

impl Client {
    pub fn require_platform_code(&mut self, print_uri_fn: fn(&str)) -> String {
        let redirect_uri = format!("http://{}", BIND_ADDR); // we need something like http://127.0.0.1:20088
        self.set_redirect_uri(redirect_uri.clone());
        print_uri_fn(self.platform_authorize_request().url().to_string().as_str());

        start_http_server_waits_for_code(self)
    }
}
