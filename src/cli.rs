use crate::Client;

impl Client {
    pub fn require_access_token(&mut self) -> String {
        let mut client = Client::new("demo".into());

        let code = client.require_code(|uri| println!("click {} to log in", uri));

        let response = client.exchange_code(code).require_response();

        response.access_token
    }
}
