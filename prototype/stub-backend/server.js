// Stub backend for the Phase 0 prototype. One image, configured per
// application: ISSUER (realm of the instance), AUDIENCE (this application's
// audience), JWKS_URI.
//
// Every route except /healthz goes through the reference JWT middleware
// (WP 0.4): no valid JWT for this audience, no answer but 401.
'use strict';
const http = require('node:http');
const { createVerifier, authenticate } = require('@arcanum/jwt');
const { createArcanum } = require('./arcanum');

const PORT = Number(process.env.PORT || 8080);
const SERVICE = process.env.SERVICE_NAME || 'backend-app1';
const ISSUER = process.env.ISSUER || 'https://auth.proto.localhost/realms/shared-instance';
const AUDIENCE = process.env.AUDIENCE || 'app1-api';
const verifier = createVerifier({
  issuer: ISSUER,
  audience: AUDIENCE,
  jwksUri: process.env.JWKS_URI || `${ISSUER}/protocol/openid-connect/certs`,
});
const log = (m) => console.log(`${new Date().toISOString()} ${SERVICE} ${m}`);
let writes = 0; // for the cross-site write check of T4
// WP 0.7: Arcanum caller, only where configured (backend-app1).
const arcanum = process.env.ARCANUM_API ? createArcanum(process.env, log) : null;

function json(res, status, body) {
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
  res.end(JSON.stringify(body));
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://local');
  if (req.method === 'GET' && url.pathname === '/healthz') {
    return json(res, 200, { status: 'ok', service: SERVICE });
  }

  const claims = await authenticate(verifier, req, res, log);
  if (!claims) return;
  const who = { service: SERVICE, iss: claims.iss, sub: claims.sub, aud: claims.aud, azp: claims.azp, exp: claims.exp, iat: claims.iat };

  if (req.method === 'GET' && url.pathname === '/api/whoami') return json(res, 200, who);
  if (req.method === 'GET' && url.pathname === '/debug/headers') {
    // Presence and shape only, never a token value. Identity headers are
    // listed to show they arrive, not because anything reads them.
    const auth = req.headers.authorization;
    return json(res, 200, {
      ...who,
      authorization: { present: !!auth, scheme: auth?.split(' ')[0], length: auth?.length },
      identity_headers_received: Object.keys(req.headers).filter((h) =>
        /^x-(auth-request|forwarded-(user|email|access-token|preferred-username))/.test(h)),
    });
  }
  if (req.method === 'POST' && url.pathname === '/api/write') {
    writes++;
    log(`write by ${claims.sub}`);
    return json(res, 201, { writes });
  }
  if (req.method === 'GET' && url.pathname === '/api/writes') return json(res, 200, { writes });
  if (arcanum) {
    try {
      if (await arcanum(req, res, url, claims)) return;
    } catch (e) {
      log(`arcanum: ${e.message}`);
      return json(res, 502, { code: 'arcanum_unavailable' });
    }
  }
  return json(res, 404, { code: 'not_found' });
});

server.listen(PORT, () => log(`listening on :${PORT}, issuer ${ISSUER}, audience ${AUDIENCE}`));
for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => server.close(() => process.exit(0)));
