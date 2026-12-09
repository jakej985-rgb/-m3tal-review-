fn client() {
    let builder = reqwest::Client::builder();
    let _client = builder.danger_accept_invalid_certs(false).build();
}
