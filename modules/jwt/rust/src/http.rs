use std::time::Duration;

use crate::JwksSource;

/// Fetches the JWKS over HTTP(S) with a 5 second timeout.
pub struct ReqwestSource {
    client: reqwest::Client,
    url: String,
}

impl ReqwestSource {
    pub fn new(url: impl Into<String>) -> Result<Self, reqwest::Error> {
        let client = reqwest::Client::builder().timeout(Duration::from_secs(5)).build()?;
        Ok(ReqwestSource { client, url: url.into() })
    }
}

impl JwksSource for ReqwestSource {
    async fn fetch(&self) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
        Ok(self.client.get(&self.url).send().await?.error_for_status()?.text().await?)
    }
}
