//! JWT validation for backends behind Arcanum's Keycloak realm (design sections 3.2
//! and 7.2, WP 1.5).
//!
//! The backend trusts only a signed JWT, never an identity header or the network path
//! (NFR4). On every request it verifies, against the JWKS of its own instance's realm:
//! the signature (an algorithm from a fixed list, never `none`, never HMAC), `iss`
//! equal to the realm's issuer, `aud` containing the backend's own audience, `exp`
//! (and `nbf` when present) with 30 seconds of leeway, and a subject.
//!
//! The JWKS is cached and fetched again on an unknown `kid`, at most once per
//! `min_refresh` (10 s), a failed attempt included. Concurrent requests share one fetch.
//!
//! The behaviour is fixed by `../contract/cases.json`, which the npm package
//! `@arcanum/jwt` passes too.

use std::collections::HashMap;
use std::future::Future;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, DecodingKey};
use serde_json::{Map, Value};
use tokio::sync::Mutex;

#[cfg(feature = "reqwest")]
mod http;
#[cfg(feature = "reqwest")]
pub use http::ReqwestSource;

/// Why a token was refused. [`Reject::code`] is stable (the contract); log it, never
/// send it to the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    NoToken,
    MalformedToken,
    AlgorithmNotAllowed,
    CritNotSupported,
    NoKid,
    UnknownKey,
    AlgorithmMismatch,
    BadSignature,
    WrongIssuer,
    WrongAudience,
    NoExp,
    Expired,
    NotYetValid,
    NoSubject,
    /// The JWKS could not be fetched and no cached key matches.
    JwksUnavailable,
}

impl Reject {
    pub fn code(self) -> &'static str {
        match self {
            Reject::NoToken => "no_token",
            Reject::MalformedToken => "malformed_token",
            Reject::AlgorithmNotAllowed => "algorithm_not_allowed",
            Reject::CritNotSupported => "crit_not_supported",
            Reject::NoKid => "no_kid",
            Reject::UnknownKey => "unknown_key",
            Reject::AlgorithmMismatch => "algorithm_mismatch",
            Reject::BadSignature => "bad_signature",
            Reject::WrongIssuer => "wrong_issuer",
            Reject::WrongAudience => "wrong_audience",
            Reject::NoExp => "no_exp",
            Reject::Expired => "expired",
            Reject::NotYetValid => "not_yet_valid",
            Reject::NoSubject => "no_subject",
            Reject::JwksUnavailable => "jwks_unavailable",
        }
    }

    /// HTTP status for the refusal: 503 when the JWKS is unreachable, 401 otherwise.
    pub fn status(self) -> u16 {
        if self == Reject::JwksUnavailable { 503 } else { 401 }
    }
}

impl std::fmt::Display for Reject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for Reject {}

/// The verified claims of a token.
#[derive(Clone, Debug)]
pub struct Claims {
    sub: String,
    all: Map<String, Value>,
}

impl Claims {
    pub fn sub(&self) -> &str {
        &self.sub
    }
    pub fn iss(&self) -> &str {
        self.all.get("iss").and_then(Value::as_str).unwrap_or_default()
    }
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.all.get(name)
    }
    pub fn all(&self) -> &Map<String, Value> {
        &self.all
    }
}

/// Where the JWKS comes from. Returns the response body, or any error for an outage.
/// The source owns its timeout: a fetch that hangs holds up the requests that wait for the keys.
pub trait JwksSource: Send + Sync {
    fn fetch(&self) -> impl Future<Output = Result<String, Box<dyn std::error::Error + Send + Sync>>> + Send;
}

/// Milliseconds since the epoch; replaced in tests.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
}

pub struct SystemClock;
impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    /// Exact `iss` of the instance's realm.
    pub issuer: String,
    /// This backend's audience, e.g. `app1-api`.
    pub audience: String,
    /// Default RS256, PS256, ES256.
    pub algorithms: Vec<Algorithm>,
    /// Default 30 s.
    pub leeway: Duration,
    /// Minimum interval between JWKS fetches, default 10 s.
    pub min_refresh: Duration,
}

impl Config {
    pub fn new(issuer: impl Into<String>, audience: impl Into<String>) -> Self {
        Config {
            issuer: issuer.into(),
            audience: audience.into(),
            algorithms: vec![Algorithm::RS256, Algorithm::PS256, Algorithm::ES256],
            leeway: Duration::from_secs(30),
            min_refresh: Duration::from_secs(10),
        }
    }
}

struct CachedKey {
    key: DecodingKey,
    alg: Option<String>,
}

#[derive(Default)]
struct State {
    keys: HashMap<String, CachedKey>,
    last_attempt: Option<u64>,
    last_failed: bool,
}

pub struct Verifier<S, C = SystemClock> {
    cfg: Config,
    source: S,
    clock: C,
    state: Mutex<State>,
}

impl<S: JwksSource> Verifier<S, SystemClock> {
    pub fn new(cfg: Config, source: S) -> Self {
        Verifier::with_clock(cfg, source, SystemClock)
    }
}

fn alg_name(a: Algorithm) -> &'static str {
    match a {
        Algorithm::RS256 => "RS256",
        Algorithm::PS256 => "PS256",
        Algorithm::ES256 => "ES256",
        _ => "",
    }
}

fn json_object(part: &str) -> Result<Map<String, Value>, Reject> {
    let bytes = URL_SAFE_NO_PAD.decode(part).map_err(|_| Reject::MalformedToken)?;
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(Value::Object(m)) => Ok(m),
        _ => Err(Reject::MalformedToken),
    }
}

impl<S: JwksSource, C: Clock> Verifier<S, C> {
    pub fn with_clock(cfg: Config, source: S, clock: C) -> Self {
        Verifier { cfg, source, clock, state: Mutex::new(State::default()) }
    }

    /// Fetches the JWKS and replaces the cache. Caller holds the state lock, so
    /// concurrent requests wait for this one fetch.
    async fn refresh(&self, st: &mut State) {
        st.last_attempt = Some(self.clock.now_ms());
        let body = match self.source.fetch().await {
            Ok(b) => b,
            Err(_) => {
                st.last_failed = true;
                return;
            }
        };
        let Ok(Value::Object(set)) = serde_json::from_str::<Value>(&body) else {
            st.last_failed = true;
            return;
        };
        let mut keys = HashMap::new();
        for jwk in set.get("keys").and_then(Value::as_array).into_iter().flatten() {
            let Some(kid) = jwk.get("kid").and_then(Value::as_str).filter(|k| !k.is_empty()) else { continue };
            if jwk.get("use").and_then(Value::as_str).is_some_and(|u| u != "sig") {
                continue;
            }
            let alg = jwk.get("alg").and_then(Value::as_str).map(str::to_owned);
            // Key parameters only: the algorithm is checked against the token's own.
            let Ok(parsed) = serde_json::from_value::<Jwk>(strip_alg(jwk)) else { continue };
            let Ok(key) = DecodingKey::from_jwk(&parsed) else { continue };
            keys.insert(kid.to_owned(), CachedKey { key, alg });
        }
        st.keys = keys;
        st.last_failed = false;
    }

    async fn key_for(&self, kid: &str, alg: Algorithm) -> Result<DecodingKey, Reject> {
        let mut st = self.state.lock().await;
        let due = match st.last_attempt {
            None => true,
            Some(t) => self.clock.now_ms().saturating_sub(t) >= self.cfg.min_refresh.as_millis() as u64,
        };
        if !st.keys.contains_key(kid) && due {
            self.refresh(&mut st).await;
        }
        match st.keys.get(kid) {
            Some(k) => {
                if k.alg.as_deref().is_some_and(|a| a != alg_name(alg)) {
                    return Err(Reject::AlgorithmMismatch);
                }
                Ok(k.key.clone())
            }
            // Within the refresh interval of a failed attempt, an unknown key is the outage's doing.
            None if st.last_failed => Err(Reject::JwksUnavailable),
            None => Err(Reject::UnknownKey),
        }
    }

    /// Verifies a compact JWS and returns its claims.
    pub async fn verify(&self, token: &str) -> Result<Claims, Reject> {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
            return Err(Reject::MalformedToken);
        }
        let header = json_object(parts[0])?;
        let alg = header
            .get("alg")
            .and_then(Value::as_str)
            .and_then(|a| self.cfg.algorithms.iter().copied().find(|x| alg_name(*x) == a))
            .ok_or(Reject::AlgorithmNotAllowed)?;
        if header.contains_key("crit") {
            return Err(Reject::CritNotSupported);
        }
        let kid = header.get("kid").and_then(Value::as_str).filter(|k| !k.is_empty()).ok_or(Reject::NoKid)?;
        let key = self.key_for(kid, alg).await?;
        let message = format!("{}.{}", parts[0], parts[1]);
        let valid = jsonwebtoken::crypto::verify(parts[2], message.as_bytes(), &key, alg).unwrap_or(false);
        if !valid {
            return Err(Reject::BadSignature);
        }

        let c = json_object(parts[1])?;
        if c.get("iss").and_then(Value::as_str) != Some(self.cfg.issuer.as_str()) {
            return Err(Reject::WrongIssuer);
        }
        let aud_ok = match c.get("aud") {
            Some(Value::String(a)) => *a == self.cfg.audience,
            Some(Value::Array(a)) => a.iter().any(|v| v.as_str() == Some(self.cfg.audience.as_str())),
            _ => false,
        };
        if !aud_ok {
            return Err(Reject::WrongAudience);
        }
        let now = (self.clock.now_ms() / 1000) as i128;
        let leeway = self.cfg.leeway.as_secs() as i128;
        let exp = c.get("exp").and_then(Value::as_f64).ok_or(Reject::NoExp)? as i128;
        if now > exp + leeway {
            return Err(Reject::Expired);
        }
        if let Some(nbf) = c.get("nbf").and_then(Value::as_f64) {
            if now + leeway < nbf as i128 {
                return Err(Reject::NotYetValid);
            }
        }
        let sub = c.get("sub").and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or(Reject::NoSubject)?.to_owned();
        Ok(Claims { sub, all: c })
    }

    /// Verifies the token of an `Authorization` header value: `Bearer <token>` only.
    pub async fn verify_authorization(&self, header: Option<&str>) -> Result<Claims, Reject> {
        match bearer(header) {
            Some(t) => self.verify(t).await,
            None => Err(Reject::NoToken),
        }
    }
}

/// The token of an `Authorization: Bearer` header value, if it has that exact shape.
pub fn bearer(header: Option<&str>) -> Option<&str> {
    let t = header?.strip_prefix("Bearer ")?;
    let ok = !t.is_empty() && t.bytes().all(|b| b.is_ascii_alphanumeric() || b"._~+/=-".contains(&b));
    ok.then_some(t)
}

fn strip_alg(jwk: &Value) -> Value {
    let mut m = jwk.as_object().cloned().unwrap_or_default();
    m.remove("alg");
    Value::Object(m)
}
