use allauth_rust::Client;

fn main() {
    let mut client = Client::new("demo".into());

    let access_token = client.require_access_token();

    println!("access_token: {:?}", access_token);
}
