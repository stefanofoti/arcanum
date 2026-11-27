// Browser steps for scripts/t-browser.sh and t-session.sh (Playwright, headless Chromium).
//   node browser.js login <user> <password-file> <cookie-jar-out>
//   node browser.js same-site-write <cookie-jar>
//   node browser.js cross-site-write <cookie-jar>
const fs = require('node:fs');
const { chromium } = require('playwright');
const hosts = require('./hosts');

const APP = hosts.url('app1');
// The test browser always asks for English: the scripts match Keycloak's English messages, whatever the machine's language.
const launch = () => chromium.launch({ args: [hosts.resolverArg] });

// Netscape cookie jar, so curl can continue the same session.
function writeJar(path, cookies) {
  const lines = ['# Netscape HTTP Cookie File'];
  for (const c of cookies) {
    lines.push([(c.httpOnly ? '#HttpOnly_' : '') + c.domain, 'FALSE', c.path, c.secure ? 'TRUE' : 'FALSE',
      Math.max(0, Math.floor(c.expires)), c.name, c.value].join('\t'));
  }
  fs.writeFileSync(path, lines.join('\n') + '\n', { mode: 0o600 });
}
function readJar(path) {
  return fs.readFileSync(path, 'utf8').split('\n').filter((l) => l && (!l.startsWith('#') || l.startsWith('#HttpOnly_'))).map((l) => {
    const [d, , p, secure, exp, name, value] = l.split('\t');
    return { domain: d.replace('#HttpOnly_', ''), path: p, secure: secure === 'TRUE', expires: Number(exp) || -1,
      name, value, httpOnly: d.startsWith('#HttpOnly_'), sameSite: 'Lax' };
  });
}

const steps = {
  // Authorization code with PKCE and a nonce for the app1 client, as
  // oauth2-proxy does it. Prints "<code> <verifier>"; the caller exchanges it.
  async 'code-with-nonce'(user, pwFile, nonce) {
    const crypto = require('node:crypto');
    const KC = hosts.url('auth', '/realms/shared-instance/protocol/openid-connect');
    const REDIRECT = `${APP}/oauth2/callback`;
    const verifier = crypto.randomBytes(32).toString('base64url');
    const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
    const b = await launch();
    const page = await (await b.newContext({ ignoreHTTPSErrors: true, locale: 'en-US' })).newPage();
    await page.goto(`${KC}/auth?client_id=app1&response_type=code&scope=openid&state=probe&nonce=${nonce}` +
      `&redirect_uri=${encodeURIComponent(REDIRECT)}&code_challenge=${challenge}&code_challenge_method=S256`);
    await page.fill('#username', user);
    await page.fill('#password', fs.readFileSync(pwFile, 'utf8').trim());
    await page.click('#kc-login');
    await page.waitForURL((u) => u.href.startsWith(REDIRECT));
    // oauth2-proxy refuses this callback on its state check and never uses the code.
    console.log(new URL(page.url()).searchParams.get('code'), verifier);
    await b.close();
  },

  async login(user, pwFile, jar) {
    const b = await launch();
    const ctx = await b.newContext({ ignoreHTTPSErrors: true, locale: 'en-US' });
    const page = await ctx.newPage();
    await page.goto(`${APP}/api/whoami`);
    await page.fill('#username', user);
    await page.fill('#password', fs.readFileSync(pwFile, 'utf8').trim());
    await page.click('#kc-login');
    await page.waitForURL(`${APP}/api/whoami`);
    const who = JSON.parse(await page.textContent('body'));
    const cookies = await ctx.cookies(APP);
    writeJar(jar, cookies);
    console.log(JSON.stringify({ who, cookies: cookies.map((c) => ({ name: c.name, domain: c.domain, path: c.path,
      secure: c.secure, httpOnly: c.httpOnly, sameSite: c.sameSite })) }));
    await b.close();
  },

  // Positive control: a write from the application's own page.
  async 'same-site-write'(jar) {
    const b = await launch();
    const ctx = await b.newContext({ ignoreHTTPSErrors: true, locale: 'en-US' });
    await ctx.addCookies(readJar(jar));
    const page = await ctx.newPage();
    await page.goto(`${APP}/api/whoami`);
    const status = await page.evaluate(async () => (await fetch('/api/write', { method: 'POST' })).status);
    console.log(JSON.stringify({ status }));
    await b.close();
  },

  // T4: a page on another site submits a form to the application.
  async 'cross-site-write'(jar) {
    const b = await launch();
    const ctx = await b.newContext({ ignoreHTTPSErrors: true, locale: 'en-US' });
    await ctx.addCookies(readJar(jar));
    const page = await ctx.newPage();
    await page.route('http://evil.localhost/**', (r) => r.fulfill({ contentType: 'text/html', body:
      `<form id=f method=post action="${APP}/api/write"><input name=x value=1></form>
       <script>document.getElementById('f').submit()</script>` }));
    const responses = [];
    page.on('response', (r) => { if (r.url().startsWith(APP)) responses.push(`${r.request().method()} ${new URL(r.url()).pathname} ${r.status()}`); });
    await page.goto('http://evil.localhost/');
    await page.waitForLoadState('networkidle').catch(() => {});
    await page.waitForTimeout(1000);
    console.log(JSON.stringify({ responses, final: page.url() }));
    await b.close();
  },
};

const [step, ...args] = process.argv.slice(2);
steps[step](...args).catch((e) => { console.error(e.message); process.exit(1); });
