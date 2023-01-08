use crate::Client;

impl Client {
    pub fn require_access_token(&mut self) -> String {
        let code = self.require_code(|uri| println!("click {} to log in", uri));

        let response = self.exchange_code(code).require_response();

        response.access_token
    }

    #[cfg(feature = "platform")]
    pub fn platform_require_access_token(&mut self) -> String {
        let code = self.platform_require_code(|uri| println!("click {} to log in", uri));

        let response = self.platform_exchange_code(code).require_response();

        response.access_token
    }
}
