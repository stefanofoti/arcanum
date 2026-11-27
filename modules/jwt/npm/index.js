// JWT validation for backends behind Arcanum's Keycloak realm (design sections 3.2
// and 7.2, WP 1.5). The backend trusts only a signed JWT, never an identity header
// or the network path (NFR4). On every request it verifies, against the JWKS of its
// own instance's realm:
//   - the signature, with an algorithm from a fixed list (never "none", never HMAC);
//   - iss equal to the realm's issuer;
//   - aud containing the backend's own audience (one audience per application);
//   - exp, and nbf when present, with 30 seconds of leeway;
//   - a subject.
// The JWKS is cached and fetched again on an unknown kid, at most once per
// minRefreshMs (10 s), a failed attempt included.
//
// No dependencies: node:crypto verifies JWK keys directly. The behaviour is fixed by
// ../contract/cases.json, which the Rust crate arcanum-jwt passes too.
'use strict';
const crypto = require('node:crypto');

const ALGORITHMS = {
  RS256: { hash: 'sha256', opts: (key) => ({ key, padding: crypto.constants.RSA_PKCS1_PADDING }) },
  PS256: { hash: 'sha256', opts: (key) => ({ key, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }) },
  ES256: { hash: 'sha256', opts: (key) => ({ key, dsaEncoding: 'ieee-p1363' }) },
};

/** Rejection of a token. `code` is stable (the contract); the message is for logs. */
class JwtError extends Error {
  constructor(code) {
    super(code);
    this.code = code;
    this.reason = code;
  }
}

function jsonObject(part) {
  let v;
  try {
    v = JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
  } catch {
    throw new JwtError('malformed_token');
  }
  if (v === null || typeof v !== 'object' || Array.isArray(v)) throw new JwtError('malformed_token');
  return v;
}

/**
 * @param {object} o
 * @param {string} o.issuer      exact iss of the instance's realm
 * @param {string} o.audience    this backend's audience, e.g. app1-api
 * @param {string} o.jwksUri
 * @param {string[]} [o.algorithms]   default RS256, PS256, ES256
 * @param {number} [o.leewaySeconds]  default 30
 * @param {number} [o.minRefreshMs]   minimum interval between JWKS fetches, default 10000
 * @param {Function} [o.fetch]        default globalThis.fetch
 * @param {Function} [o.now]          returns milliseconds since the epoch
 */
function createVerifier(o) {
  const algorithms = o.algorithms || ['RS256', 'PS256', 'ES256'];
  for (const a of algorithms) if (!ALGORITHMS[a]) throw new Error(`unsupported algorithm ${a}`);
  const leeway = o.leewaySeconds ?? 30;
  const minRefreshMs = o.minRefreshMs ?? 10_000;
  const doFetch = o.fetch || globalThis.fetch;
  const nowMs = o.now || (() => Date.now());
  let keys = new Map(); // kid -> { key, alg }
  let lastAttempt = null;
  let lastFailed = false;
  let inflight = null;

  function refresh() {
    if (!inflight) {
      lastAttempt = nowMs();
      inflight = (async () => {
        let set;
        try {
          const res = await doFetch(o.jwksUri, { signal: AbortSignal.timeout(5000) });
          if (!res.ok) throw new Error(`status ${res.status}`);
          set = await res.json();
        } catch {
          lastFailed = true;
          throw new JwtError('jwks_unavailable');
        }
        lastFailed = false;
        const next = new Map();
        for (const jwk of (set && set.keys) || []) {
          if (!jwk || !jwk.kid || (jwk.use && jwk.use !== 'sig')) continue;
          try {
            next.set(jwk.kid, { key: crypto.createPublicKey({ key: jwk, format: 'jwk' }), alg: jwk.alg });
          } catch { /* a key this runtime cannot import is skipped */ }
        }
        keys = next;
      })().finally(() => { inflight = null; });
    }
    return inflight;
  }

  async function keyFor(kid) {
    if (!keys.has(kid) && (lastAttempt === null || nowMs() - lastAttempt >= minRefreshMs)) await refresh();
    const k = keys.get(kid);
    // Within the refresh interval of a failed attempt, an unknown key is the outage's doing.
    if (!k) throw new JwtError(lastFailed ? 'jwks_unavailable' : 'unknown_key');
    return k;
  }

  /** Verifies a compact JWS and returns its claims, or throws JwtError. */
  async function verify(token) {
    if (typeof token !== 'string') throw new JwtError('no_token');
    const parts = token.split('.');
    if (parts.length !== 3 || parts.some((p) => p === '')) throw new JwtError('malformed_token');
    const header = jsonObject(parts[0]);
    if (typeof header.alg !== 'string' || !algorithms.includes(header.alg)) throw new JwtError('algorithm_not_allowed');
    if (header.crit !== undefined) throw new JwtError('crit_not_supported');
    if (typeof header.kid !== 'string' || header.kid === '') throw new JwtError('no_kid');
    const k = await keyFor(header.kid);
    if (k.alg && k.alg !== header.alg) throw new JwtError('algorithm_mismatch');
    const a = ALGORITHMS[header.alg];
    let valid = false;
    try {
      valid = crypto.verify(a.hash, Buffer.from(`${parts[0]}.${parts[1]}`), a.opts(k.key), Buffer.from(parts[2], 'base64url'));
    } catch { /* a signature of the wrong shape is a bad signature */ }
    if (!valid) throw new JwtError('bad_signature');

    const c = jsonObject(parts[1]);
    if (c.iss !== o.issuer) throw new JwtError('wrong_issuer');
    const aud = Array.isArray(c.aud) ? c.aud : [c.aud];
    if (!aud.includes(o.audience)) throw new JwtError('wrong_audience');
    const t = Math.floor(nowMs() / 1000);
    if (typeof c.exp !== 'number') throw new JwtError('no_exp');
    if (t > c.exp + leeway) throw new JwtError('expired');
    if (typeof c.nbf === 'number' && t + leeway < c.nbf) throw new JwtError('not_yet_valid');
    if (typeof c.sub !== 'string' || c.sub === '') throw new JwtError('no_subject');
    return c;
  }

  return { verify };
}

/**
 * Authenticates a node:http request. Only `Authorization: Bearer` is read;
 * identity headers such as X-Forwarded-User are ignored. Returns the claims,
 * or writes 401 and returns null. The code of the rejection goes to `log`, never
 * to the client.
 */
async function authenticate(verifier, req, res, log = () => {}) {
  const h = req.headers.authorization || '';
  const m = /^Bearer ([A-Za-z0-9._~+/=-]+)$/.exec(h);
  try {
    if (!m) throw new JwtError('no_token');
    return await verifier.verify(m[1]);
  } catch (e) {
    const code = e instanceof JwtError ? e.code : 'verification_failed';
    log(`401 ${req.method} ${req.url}: ${code}`);
    res.writeHead(code === 'jwks_unavailable' ? 503 : 401, {
      'content-type': 'application/json',
      'cache-control': 'no-store',
      ...(code === 'jwks_unavailable' ? {} : { 'www-authenticate': m ? 'Bearer error="invalid_token"' : 'Bearer' }),
    });
    res.end(JSON.stringify({ code: code === 'jwks_unavailable' ? 'unavailable' : 'unauthorized' }));
    return null;
  }
}

module.exports = { createVerifier, authenticate, JwtError };
