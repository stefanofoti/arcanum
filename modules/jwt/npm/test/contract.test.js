// Runs the shared contract (../../contract/cases.json) against this implementation.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const { createVerifier, JwtError } = require('..');

const contract = JSON.parse(fs.readFileSync(path.join(__dirname, '../../contract/cases.json'), 'utf8'));

for (const c of contract.cases) {
  test(c.name, async () => {
    let n = 0;
    let clock = 0;
    const v = createVerifier({
      issuer: contract.config.issuer,
      audience: contract.config.audience,
      jwksUri: 'https://auth.example/certs',
      algorithms: contract.config.algorithms,
      leewaySeconds: contract.config.leewaySeconds,
      minRefreshMs: contract.config.minRefreshSeconds * 1000,
      now: () => clock,
      fetch: async () => {
        const set = contract.jwks[c.jwks[Math.min(n, c.jwks.length - 1)]];
        n++;
        if (set === null) throw new Error('connection refused');
        return { ok: true, json: async () => set };
      },
    });
    for (const s of c.steps) {
      clock = s.atMs;
      let got;
      try {
        got = { ok: true, sub: (await v.verify(s.token)).sub };
      } catch (e) {
        assert.ok(e instanceof JwtError, `unexpected error ${e}`);
        got = { ok: false, code: e.code };
      }
      assert.deepEqual(got, s.expect);
      if (s.fetches !== undefined) assert.equal(n, s.fetches, 'JWKS fetches');
    }
  });
}

test('every code of the contract is exercised', () => {
  const seen = new Set(contract.cases.flatMap((c) => c.steps.map((s) => s.expect.code)).filter(Boolean));
  for (const code of contract.codes) assert.ok(seen.has(code), `no case for ${code}`);
});
