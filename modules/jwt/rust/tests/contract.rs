//! Runs the shared contract (../contract/cases.json) against this implementation.
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use arcanum_jwt::{Clock, Config, JwksSource, Verifier};
use jsonwebtoken::Algorithm;
use serde_json::Value;

struct FakeClock(Arc<AtomicU64>);
impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct FakeSource {
    sets: Vec<Option<String>>,
    n: Arc<AtomicUsize>,
}
impl JwksSource for FakeSource {
    async fn fetch(&self) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
        let i = self.n.fetch_add(1, Ordering::SeqCst);
        match &self.sets[i.min(self.sets.len() - 1)] {
            Some(s) => Ok(s.clone()),
            None => Err("connection refused".into()),
        }
    }
}

#[tokio::test]
async fn contract() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../contract/cases.json");
    let contract: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cfg = &contract["config"];
    let mut failures = Vec::new();
    let mut seen_codes = std::collections::HashSet::new();

    for case in contract["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let sets: Vec<Option<String>> = case["jwks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| match &contract["jwks"][k.as_str().unwrap()] {
                Value::Null => None,
                v => Some(v.to_string()),
            })
            .collect();
        let n = Arc::new(AtomicUsize::new(0));
        let now = Arc::new(AtomicU64::new(0));
        let mut c = Config::new(cfg["issuer"].as_str().unwrap(), cfg["audience"].as_str().unwrap());
        c.leeway = Duration::from_secs(cfg["leewaySeconds"].as_u64().unwrap());
        c.min_refresh = Duration::from_secs(cfg["minRefreshSeconds"].as_u64().unwrap());
        c.algorithms = cfg["algorithms"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap().parse::<Algorithm>().unwrap())
            .collect();
        let v = Verifier::with_clock(c, FakeSource { sets, n: n.clone() }, FakeClock(now.clone()));

        for s in case["steps"].as_array().unwrap() {
            now.store(s["atMs"].as_u64().unwrap(), Ordering::SeqCst);
            let got = match s["token"].as_str() {
                None => Err(arcanum_jwt::Reject::NoToken),
                Some(t) => v.verify(t).await.map(|c| c.sub().to_owned()),
            };
            let want = &s["expect"];
            let ok = match (&got, want["ok"].as_bool().unwrap()) {
                (Ok(sub), true) => Some(sub.as_str()) == want["sub"].as_str(),
                (Err(e), false) => Some(e.code()) == want["code"].as_str(),
                _ => false,
            };
            if let Some(code) = want["code"].as_str() {
                seen_codes.insert(code.to_owned());
            }
            if !ok {
                failures.push(format!("{name}: got {:?}, want {want}", got.map_err(|e| e.code())));
            }
            if let Some(f) = s["fetches"].as_u64() {
                if n.load(Ordering::SeqCst) as u64 != f {
                    failures.push(format!("{name}: {} JWKS fetches, want {f}", n.load(Ordering::SeqCst)));
                }
            }
        }
    }
    for code in contract["codes"].as_array().unwrap() {
        assert!(seen_codes.contains(code.as_str().unwrap()), "no case for {code}");
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}
