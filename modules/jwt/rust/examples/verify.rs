//! Verifies the JWT on stdin against a live JWKS: a manual check against Keycloak.
//!   echo "$TOKEN" | cargo run --example verify --features reqwest -- <issuer> <audience> <jwks url>
//! Set SSL_CERT_FILE for a private CA. Prints the subject, or the rejection code.
use arcanum_jwt::{Config, ReqwestSource, Verifier};
use std::io::Read;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.len() != 3 {
        eprintln!("usage: verify <issuer> <audience> <jwks url>  (token on stdin)");
        std::process::exit(2);
    }
    let mut token = String::new();
    std::io::stdin().read_to_string(&mut token).unwrap();
    let v = Verifier::new(Config::new(&a[0], &a[1]), ReqwestSource::new(&a[2]).unwrap());
    match v.verify(token.trim()).await {
        Ok(c) => println!("ok sub={}", c.sub()),
        Err(e) => {
            println!("rejected {}", e.code());
            std::process::exit(1);
        }
    }
}
