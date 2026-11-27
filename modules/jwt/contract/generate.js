#!/usr/bin/env node
// Generates cases.json, the black-box contract of the JWT middleware (WP 1.5).
// Fresh throwaway keys on every run; the committed cases.json is what both
// implementations (npm, Rust) are tested against. Run: node generate.js > cases.json
'use strict';
const crypto = require('node:crypto');

const ISS = 'https://auth.example/realms/acme';
const AUD = 'app1-api';
const T0 = 1_800_000_000;                       // seconds; the clock of every case starts here
const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const rsa2 = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const other = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });

const jwk = (pub, kid, alg, extra = {}) => ({ ...pub.export({ format: 'jwk' }), kid, alg, use: 'sig', ...extra });
const b64 = (o) => Buffer.from(typeof o === 'string' ? o : JSON.stringify(o)).toString('base64url');

function sign(claims, { alg = 'RS256', kid = 'rsa1', key = rsa.privateKey, header = {}, payload } = {}) {
  const h = b64({ alg, kid, typ: 'JWT', ...header });
  const p = payload !== undefined ? b64(payload) : b64(claims);
  const data = Buffer.from(`${h}.${p}`);
  let sig = Buffer.alloc(0);
  if (alg === 'RS256') sig = crypto.sign('sha256', data, key);
  else if (alg === 'PS256') sig = crypto.sign('sha256', data, { key, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 });
  else if (alg === 'ES256') sig = crypto.sign('sha256', data, { key, dsaEncoding: 'ieee-p1363' });
  else if (alg === 'HS256') sig = crypto.createHmac('sha256', key).update(data).digest();
  return `${h}.${p}.${sig.toString('base64url')}`;
}

const good = { iss: ISS, aud: AUD, sub: 'user-1', exp: T0 + 300, iat: T0 };
const without = (o, k) => { const c = { ...o }; delete c[k]; return c; };
const ok = (sub = 'user-1') => ({ ok: true, sub });
const no = (code) => ({ ok: false, code });

const jwks = {
  main: { keys: [jwk(rsa.publicKey, 'rsa1', 'RS256'), jwk(ec.publicKey, 'ec1', 'ES256'), jwk(rsa2.publicKey, 'ps1', 'PS256')] },
  rsa_only: { keys: [jwk(rsa.publicKey, 'rsa1', 'RS256')] },
  rotated: { keys: [jwk(rsa.publicKey, 'rsa1', 'RS256'), jwk(other.publicKey, 'new1', 'RS256')] },
  odd: { keys: [
    jwk(rsa.publicKey, 'enc1', 'RS256', { use: 'enc' }),         // not a signing key
    (({ kid, ...k }) => k)(jwk(rsa.publicKey, 'x', 'RS256')),     // no kid
    jwk(rsa.publicKey, 'rsa1', 'RS256'),
  ] },
};

const cases = [];
// step helpers: a verify at a time offset (seconds after T0) with the expected outcome
const at = (dt, token, expect, fetches) => ({ atMs: (T0 + dt) * 1000, token, expect, ...(fetches === undefined ? {} : { fetches }) });
const one = (name, token, expect, { set = 'main', dt = 0 } = {}) => cases.push({ name, jwks: [set], steps: [at(dt, token, expect)] });

// --- valid tokens ---
one('valid RS256', sign(good), ok());
one('valid ES256', sign(good, { alg: 'ES256', kid: 'ec1', key: ec.privateKey }), ok());
one('valid PS256', sign(good, { alg: 'PS256', kid: 'ps1', key: rsa2.privateKey }), ok());
one('audience as an array containing ours', sign({ ...good, aud: ['other', AUD] }), ok());
one('extra claims and a typ header do not matter', sign({ ...good, azp: 'app1', scope: 'openid' }, { header: { typ: 'at+jwt' } }), ok());
// --- algorithms and keys (T2) ---
const noneTok = `${b64({ alg: 'none', kid: 'rsa1' })}.${b64(good)}.`;
one('alg none with an empty signature', noneTok, no('malformed_token'));
one('alg none with a signature', `${b64({ alg: 'none', kid: 'rsa1' })}.${b64(good)}.AAAA`, no('algorithm_not_allowed'));
one('HS256 signed with the public key as secret', sign(good, { alg: 'HS256', key: rsa.publicKey.export({ type: 'spki', format: 'pem' }) }), no('algorithm_not_allowed'));
one('algorithm that is not a string', `${b64({ alg: 5, kid: 'rsa1' })}.${b64(good)}.AAAA`, no('algorithm_not_allowed'));
one('signed with another key under a known kid', sign(good, { key: other.privateKey }), no('bad_signature'));
one('unknown kid', sign(good, { kid: 'nope', key: other.privateKey }), no('unknown_key'));
one('ES256 token naming the RSA key', sign(good, { alg: 'ES256', kid: 'rsa1', key: ec.privateKey }), no('algorithm_mismatch'));
one('PS256 token naming an RS256 key', sign(good, { alg: 'PS256', kid: 'rsa1', key: rsa.privateKey }), no('algorithm_mismatch'));
{ const [h, , s] = sign(good).split('.'); one('payload replaced after signing', `${h}.${b64({ ...good, sub: 'admin' })}.${s}`, no('bad_signature')); }
one('crit header', sign(good, { header: { crit: ['exp'] } }), no('crit_not_supported'));
one('no kid', sign(good, { header: { kid: undefined } }), no('no_kid'));
one('key marked use=enc is ignored', sign(good, { kid: 'enc1' }), no('unknown_key'), { set: 'odd' });
one('key without kid is ignored, the good one works', sign(good), ok(), { set: 'odd' });
// --- claims (T2) ---
one('wrong issuer', sign({ ...good, iss: 'https://auth.example/realms/other' }), no('wrong_issuer'));
one('issuer with a trailing slash', sign({ ...good, iss: ISS + '/' }), no('wrong_issuer'));
one('no issuer', sign(without(good, 'iss')), no('wrong_issuer'));
one('wrong audience', sign({ ...good, aud: 'app2-api' }), no('wrong_audience'));
one('audience array without ours', sign({ ...good, aud: ['a', 'b'] }), no('wrong_audience'));
one('no audience', sign(without(good, 'aud')), no('wrong_audience'));
one('audience of the wrong type', sign({ ...good, aud: 7 }), no('wrong_audience'));
one('no exp', sign(without(good, 'exp')), no('no_exp'));
one('exp as a string', sign({ ...good, exp: String(T0 + 300) }), no('no_exp'));
one('expired by 31 s', sign({ ...good, exp: T0 - 31 }), no('expired'));
one('expired by 30 s is inside the leeway', sign({ ...good, exp: T0 - 30 }), ok());
one('valid, then the clock passes exp + leeway', sign(good), no('expired'), { dt: 331 });
one('valid at exp + leeway', sign(good), ok(), { dt: 330 });
one('nbf 30 s ahead is inside the leeway', sign({ ...good, nbf: T0 + 30 }), ok());
one('nbf 31 s ahead', sign({ ...good, nbf: T0 + 31 }), no('not_yet_valid'));
one('no subject', sign(without(good, 'sub')), no('no_subject'));
one('empty subject', sign({ ...good, sub: '' }), no('no_subject'));
one('subject that is not a string', sign({ ...good, sub: 12 }), no('no_subject'));
// --- malformed input ---
one('no token', null, no('no_token'));
one('not a JWT', 'abc', no('malformed_token'));
one('two parts', 'a.b', no('malformed_token'));
one('four parts', 'a.b.c.d', no('malformed_token'));
one('an empty part', `${b64({ alg: 'RS256', kid: 'rsa1' })}..AAAA`, no('malformed_token'));
one('header that is not base64 JSON', '!!.!!.!!', no('malformed_token'));
one('payload that is not JSON', sign(good, { payload: 'not json' }), no('malformed_token'));
one('payload that is an array', sign(good, { payload: [1, 2] }), no('malformed_token'));
one('payload that is null', sign(good, { payload: 'null' }), no('malformed_token'));
one('header that is an array', `${b64([1])}.${b64(good)}.AAAA`, no('malformed_token'));
// --- JWKS cache and refresh (the clock is in the steps; fetches is the cumulative count) ---
cases.push({ name: 'JWKS is fetched once and cached', jwks: ['main'], steps: [
  at(0, sign(good), ok(), 1), at(5, sign(good), ok(), 1), at(200, sign(good), ok(), 1)] });
cases.push({ name: 'unknown kid within 10 s of the last fetch does not fetch again', jwks: ['rsa_only', 'rotated'], steps: [
  at(0, sign(good), ok(), 1),
  at(9, sign(good, { kid: 'new1', key: other.privateKey }), no('unknown_key'), 1)] });
cases.push({ name: 'unknown kid after 10 s fetches again and finds the new key', jwks: ['rsa_only', 'rotated'], steps: [
  at(0, sign(good), ok(), 1),
  at(10, sign(good, { kid: 'new1', key: other.privateKey }), ok(), 2),
  at(11, sign(good), ok(), 2)] });
cases.push({ name: 'a key removed from the JWKS stops working after the refresh', jwks: ['rotated', 'rsa_only'], steps: [
  at(0, sign(good, { kid: 'new1', key: other.privateKey }), ok(), 1),
  at(20, sign(good, { kid: 'nope', key: other.privateKey }), no('unknown_key'), 2),
  at(21, sign(good, { kid: 'new1', key: other.privateKey }), no('unknown_key'), 2)] });
cases.push({ name: 'JWKS endpoint down at the first request', jwks: ['fail', 'main'], steps: [
  at(0, sign(good), no('jwks_unavailable'), 1),
  at(5, sign(good), no('jwks_unavailable'), 1),    // a failed attempt also waits 10 s
  at(10, sign(good), ok(), 2)] });
cases.push({ name: 'JWKS endpoint down later: cached keys keep working', jwks: ['main', 'fail'], steps: [
  at(0, sign(good), ok(), 1),
  at(30, sign(good), ok(), 1),
  at(31, sign(good, { kid: 'nope', key: other.privateKey }), no('jwks_unavailable'), 2),
  at(32, sign(good), ok(), 2)] });

process.stdout.write(JSON.stringify({
  version: 1,
  description: 'Contract of the Arcanum JWT middleware (WP 1.5). Both implementations run every case with the clock and the JWKS source injected: step.atMs is the clock, jwks lists the sets returned by successive fetches (the last repeats; "fail" is a fetch error), expect is the outcome and fetches the cumulative number of JWKS fetches.',
  config: { issuer: ISS, audience: AUD, leewaySeconds: 30, minRefreshSeconds: 10, algorithms: ['RS256', 'PS256', 'ES256'] },
  jwks: { ...jwks, fail: null },
  codes: ['no_token', 'malformed_token', 'algorithm_not_allowed', 'crit_not_supported', 'no_kid', 'unknown_key', 'algorithm_mismatch', 'bad_signature', 'wrong_issuer', 'wrong_audience', 'no_exp', 'expired', 'not_yet_valid', 'no_subject', 'jwks_unavailable'],
  cases,
}, null, 1) + '\n');
