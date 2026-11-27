// Minimal Arcanum caller for the stub backend (WP 0.7): the mandatory
// connection policy of section 5.7, chained right after login.
//
//   GET /app/                       needs an active connection: with one, the page; without, 302 to the consent
//   GET /connections/result?...     the return URL: completes the connection, then back to /app/
//
// Calls go to the Arcanum of the same instance, in plain HTTP on the internal
// Compose network (R24), with a Keycloak service token of the caller and the
// user JWT that reached the backend (section 6.2). No token value is ever
// written to a page or a log.
'use strict';
const fs = require('node:fs');

function createArcanum(env, log) {
  const api = env.ARCANUM_API.replace(/\/$/, ''); // e.g. http://arcanum:8443/v1
  const integration = env.ARCANUM_INTEGRATION;
  const returnURL = env.ARCANUM_RETURN_URL;
  let service = { token: '', exp: 0 };

  async function serviceToken() {
    if (Date.now() / 1000 < service.exp - 30) return service.token;
    const res = await fetch(env.SERVICE_TOKEN_URL, {
      method: 'POST',
      body: new URLSearchParams({ grant_type: 'client_credentials', client_id: env.SERVICE_CLIENT_ID,
        client_secret: fs.readFileSync(env.SERVICE_CLIENT_SECRET_FILE, 'utf8').trim() }),
    });
    if (!res.ok) throw new Error(`service token: ${res.status}`);
    const body = await res.json();
    service = { token: body.access_token, exp: Date.now() / 1000 + body.expires_in };
    return service.token;
  }

  async function call(path, userJWT, body) {
    const token = await serviceToken();
    const res = await fetch(api + path, {
      method: 'POST',
      headers: { authorization: `Bearer ${token}`, 'x-user-token': userJWT, 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
    const text = await res.text();
    return { status: res.status, body: JSON.parse(text || '{}') };
  }

  const page = (res, status, title, html) => {
    res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
    res.end(`<!doctype html><meta charset="utf-8"><title>${title}</title>
<body style="font-family:system-ui,sans-serif;max-width:36rem;margin:3rem auto;padding:0 1rem">${html}</body>`);
  };
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

  // Handles the two routes; returns false for any other path.
  return async function handle(req, res, url, claims) {
    const userJWT = req.headers.authorization.slice('Bearer '.length);
    if (req.method === 'GET' && url.pathname === '/app/') {
      const r = await call('/tokens', userJWT, { integration, return_url: returnURL });
      if (r.status === 200) {
        log(`app: ${claims.sub} has an active connection`);
        return page(res, 200, 'Application 1', `<main id="app-ready"><h1>Application 1</h1>
<p>Signed in as <b>${esc(claims.email || claims.sub)}</b>. Integration <code>${esc(integration)}</code> is connected;
the access token expires at ${esc(r.body.expires_at)}.</p></main>`), true;
      }
      if (r.body.authorize_url) { // connection_required, reauth_required, insufficient_scope
        log(`app: ${claims.sub} ${r.body.code}, redirect to consent`);
        res.writeHead(302, { location: r.body.authorize_url, 'cache-control': 'no-store', 'referrer-policy': 'no-referrer' });
        return res.end(), true;
      }
      log(`app: ${claims.sub} ${r.status} ${r.body.code}`);
      return page(res, 502, 'Application 1', `<main id="app-error"><p>Arcanum answered ${r.status} ${esc(r.body.code)}.</p></main>`), true;
    }
    if (req.method === 'GET' && url.pathname === '/connections/result') {
      // The query proves nothing (R9): only the answer of complete counts.
      const completion = url.searchParams.get('completion');
      if (!completion) {
        return page(res, 400, 'Not connected', `<main id="connect-error"><p>The connection was not made
(${esc(url.searchParams.get('code') || 'no completion code')}).</p><p><a href="/app/">Try again</a></p></main>`), true;
      }
      const r = await call('/connections/complete', userJWT, { completion });
      log(`complete: ${claims.sub} ${r.status} ${r.body.code || r.body.status}`);
      if (r.status === 200) {
        res.writeHead(302, { location: '/app/', 'cache-control': 'no-store', 'referrer-policy': 'no-referrer' });
        return res.end(), true;
      }
      return page(res, 400, 'Not connected', `<main id="connect-error"><p>Arcanum answered ${r.status}
${esc(r.body.code)}.</p><p><a href="/app/">Try again</a></p></main>`), true;
    }
    return false;
  };
}

module.exports = { createArcanum };
