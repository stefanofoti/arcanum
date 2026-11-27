// Keycloak login steps for scripts/t-login.sh (WP 0.2) and t-chained.sh (WP 0.7).
// Playwright, headless Chromium. Each step prints one JSON line.
//
//   node login.js google <realm> <email>              Google (mock) login; prints {code, verifier} or {error}
//   node login.js passkey <realm> <user> <pw-file>    registers a passkey, then signs in with it alone
//   node login.js app-google <email>                  app1 through oauth2-proxy with Google (mock)
//   node login.js chained <email>                     WP 0.7: /app/ with the mandatory policy, first and next login
//   node login.js google-sessions <file>...           Google only: signs the window's profile in to each account (V3)
//
// The direct steps use the realm's app1 client with PKCE and stop at its
// redirect URI, so they work in both realms; the caller exchanges the code.
//
// With PROTO_PROVIDER=google (set by the scripts from .env) the provider pages
// are Google's: the browser opens in a window and the tester completes them
// (the <email> argument is then not used). The window keeps one Chromium
// profile for the whole script run (PROTO_BROWSER_PROFILE), so Google stays
// signed in between steps; the cookies of the prototype hosts are cleared at
// each step, so Keycloak and the application see a new browser every time.
// PROTO_BROWSER_CHANNEL=chrome uses the installed Chrome instead of Playwright's
// Chromium, if Google refuses to sign in to the latter.
// PROTO_GOOGLE_CREDENTIALS_FILE=<file> (e-mail on the first line, password on
// the second; a test account only) fills Google's sign-in, account chooser and
// consent pages instead of the tester. Any other Google page (a verification
// challenge) is left to the tester in the window. The password is never logged.
// PROTO_GOOGLE_SECOND_CREDENTIALS_FILE=<file>, same format, is a second test
// account: t-chained.sh signs the profile in to both (google-sessions) before
// the V3 two-account run.
const crypto = require('node:crypto');
const fs = require('node:fs');
const { chromium } = require('playwright');
const hosts = require('./hosts');

const GOOGLE = process.env.PROTO_PROVIDER === 'google';
const KC = hosts.url('auth', '/realms');
const REDIRECT = { 'shared-instance': hosts.url('app1', '/oauth2/callback'),
  'customer-acme': hosts.url('app1-acme', '/oauth2/callback') };
const MOCK = hosts.url('google-mock');
const CLIENTS = { [process.env.PROTO_LOGIN_CLIENT_ID || 'google-login']: 'google-login',
  [process.env.PROTO_APP1_CLIENT_ID || 'google-app1']: 'google-app1' };
const WAIT_GOOGLE_MS = (Number(process.env.PROTO_GOOGLE_WAIT_S) || 300) * 1000;   // time the tester has for the Google pages of one step

// Mock: a headless browser, and a new context for each visit.
// Google: one persistent profile in a window; newContext returns it with the
// prototype's cookies cleared, and closing it is left to close().
// Browsers to close if a step fails: a Chromium left running would keep the
// lock on the profile that the next step opens.
const openBrowsers = [];
// Steps that never meet the provider (passkey) pass provider=false.
async function launch(provider = true) {
  if (!GOOGLE || !provider) return chromium.launch({ args: [hosts.resolverArg] });
  const dir = process.env.PROTO_BROWSER_PROFILE;
  if (!dir) throw new Error('PROTO_BROWSER_PROFILE is not set');
  const ctx = await chromium.launchPersistentContext(dir, {
    headless: false, ignoreHTTPSErrors: true, channel: process.env.PROTO_BROWSER_CHANNEL || undefined,
    locale: 'en-US',   // Google's pages in English, so the autofill below finds its buttons
    args: [hosts.resolverArg, '--disable-blink-features=AutomationControlled'] });
  openBrowsers.push(ctx);
  return {
    async newContext() {
      await ctx.clearCookies({ domain: new RegExp(`${hosts.SUFFIX.replace(/[.-]/g, '\\$&')}$`) });
      return {
        // The new tab first, then the older ones are closed: closing the last
        // tab would close the window.
        async newPage() {
          const page = await ctx.newPage();
          for (const p of ctx.pages()) if (p !== page) await p.close();
          return watchGoogle(page);
        },
        newCDPSession: (p) => ctx.newCDPSession(p),
        close: async () => {},
      };
    },
    close: () => ctx.close(),
  };
}
const out = (o) => console.log(JSON.stringify(o));
const text = async (page) => (await page.textContent('body')).replace(/\s+/g, ' ').trim().slice(0, 300);

// Opens the realm's login page for app1 and resolves with the code when
// Keycloak redirects back.
async function loginPage(ctx, realm) {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  const redirect = REDIRECT[realm];
  const page = await ctx.newPage();
  let resolve;
  const code = new Promise((r) => { resolve = r; });
  // Playwright does not route the target of a redirect, so the code is read
  // from the request event. The request itself reaches oauth2-proxy, which
  // refuses it on its state check without using the code.
  page.on('request', (req) => {
    if (req.url().startsWith(redirect)) resolve(new URL(req.url()).searchParams.get('code'));
  });
  await page.goto(`${KC}/${realm}/protocol/openid-connect/auth?client_id=app1&response_type=code` +
    `&scope=openid+email+profile&state=t-login&nonce=${crypto.randomUUID()}&redirect_uri=${encodeURIComponent(redirect)}` +
    `&code_challenge=${challenge}&code_challenge_method=S256`);
  return { page, code, verifier };
}

// Follows the pages of a login or consent until one of the `done` selectors
// (or, with none, until the browser leaves the mock). Signs in as `email` on
// the mock, picks it in the chooser and allows every consent. Returns the
// mock pages seen; `trace`, when given, also gets the OAuth client of each.
async function mockConsent(page, email, trace, done = []) {
  const seen = [];
  const mock = ['#mock-signin', '#mock-chooser', '#mock-consent'];
  for (;;) {
    const sel = [...mock, ...done].join(', ');
    const id = await Promise.race([
      page.waitForSelector(sel, { timeout: 15000 }).then((el) => el.getAttribute('id')),
      done.length ? new Promise(() => {}) :
        page.waitForURL((u) => !u.href.startsWith(MOCK), { timeout: 15000 }).then(() => null),
    ]);
    if (!id || !id.startsWith('mock-')) return seen;
    seen.push(id);
    if (trace) {
      const q = new URL(page.url()).searchParams;
      trace.push(`${id} ${q.get('client_id')}${q.get('login_hint') ? ` hint=${q.get('login_hint')}` : ''}`);
    }
    const next = page.waitForEvent('framenavigated', (f) => f === page.mainFrame());
    if (id === 'mock-signin') {
      await page.fill('input[name=mock_account]', email);
      await page.click('#mock-next');
    } else if (id === 'mock-chooser') {
      await page.click(`button[name=mock_account][value="${email}"]`);
    } else {
      await page.click('#mock-allow');
    }
    await next;
    if (id === 'mock-consent' && !done.length) {
      await page.waitForURL((u) => !u.href.startsWith(MOCK));
      return seen;
    }
  }
}

// Google: records every navigation of a page to Google, redirects included
// (the authorization request carries client_id and login_hint, the pages
// after it may not), as "google <path> <client>[ hint]": never the query,
// which holds the e-mail. Attached when the page is created, so the requests
// of the click that leaves the prototype are seen too.
function watchGoogle(page) {
  const log = [];
  let client = '';
  page.on('request', (req) => {
    if (!req.isNavigationRequest() || req.frame() !== page.mainFrame()) return;
    const u = new URL(req.url());
    if (!u.hostname.endsWith('google.com')) return;
    const id = u.searchParams.get('client_id');
    if (id) client = CLIENTS[id] || 'other-client';
    const entry = `google ${u.pathname} ${client}${u.searchParams.get('login_hint') ? ' hint' : ''}`.trim();
    if (log[log.length - 1] !== entry) log.push(entry);
    req.logIndex = log.length - 1;
    page.awayAtGoogle = true;
  });
  // Many of these requests are redirect hops (/CheckCookie, /ServiceLogin,
  // /InteractiveLogin answer 302): Google shows no page there. Mark them, so
  // the trace tells the pages the user saw from the hops.
  page.on('response', (res) => {
    const i = res.request().logIndex;
    if (i !== undefined && res.status() >= 300 && res.status() < 400 && !log[i].endsWith(' (redirect)')) log[i] += ' (redirect)';
  });
  // Back on a prototype page after Google. Google may answer the
  // authorization request with an immediate redirect (signed in, consent
  // already given): then no Google page is ever shown, and only this tells
  // that the round trip is over.
  page.on('framenavigated', (f) => {
    if (f === page.mainFrame() && hosts.isProto(f.url())) page.awayAtGoogle = false;
  });
  page.googleLog = log;
  page.googleRead = 0;   // entries already returned by googlePages
  return page;
}

// Google, with PROTO_GOOGLE_CREDENTIALS_FILE: fills the pages it knows while
// `running()` is true. Returns the names of the actions taken, for the log.
const readCreds = (file) => fs.readFileSync(file, 'utf8').split('\n').map((l) => l.trim());
const CREDS = process.env.PROTO_GOOGLE_CREDENTIALS_FILE ? readCreds(process.env.PROTO_GOOGLE_CREDENTIALS_FILE) : null;
async function googleAutofill(page, running, creds = CREDS) {
  if (!creds) return [];
  const [email, password] = creds;
  const done = [];
  let told = '';
  const visible = async (loc) => (await loc.count()) > 0 && loc.first().isVisible().catch(() => false);
  while (running()) {
    await new Promise((r) => setTimeout(r, 1000));
    let u;
    try { u = new URL(page.url()); } catch { continue; }
    if (u.hostname !== 'accounts.google.com') continue;
    try {
      const chooser = page.locator(`[data-identifier="${email}"]`);
      const ident = page.locator('#identifierId');
      const pw = page.locator('input[type=password][name=Passwd]');
      if (await visible(ident)) {
        await ident.fill(email); await page.keyboard.press('Enter'); done.push('identifier');
      } else if (await visible(pw)) {
        await pw.fill(password); await page.keyboard.press('Enter'); done.push('password');
      } else if (await visible(chooser)) {
        await chooser.first().click(); done.push('chooser');
      } else {
        // After sign-in Google shows its pages in the account's language, not
        // in the browser locale: names in English and Italian.
        const all = page.getByRole('checkbox', { name: /select all|seleziona tutto/i });
        if (await visible(all) && !(await all.first().isChecked())) { await all.first().check(); done.push('select-all'); }
        const btn = page.getByRole('button', { name: /^\s*(continue|allow|continua|consenti)\s*$/i });
        if (await visible(btn)) { await btn.last().click(); done.push(`continue ${u.pathname.split('/').pop()}`); }
        else if (told !== u.pathname) {
          told = u.pathname;
          // Google's error page says why (access_denied, redirect_uri_mismatch, ...).
          const why = u.pathname.includes('/error') ? `: ${(await text(page)).slice(0, 400)}` : '';
          // The visible controls, to extend the names above.
          const names = await page.locator('button, [role=button], a').evaluateAll((els) => els
            .filter((e) => e.offsetParent !== null).map((e) => `${e.tagName.toLowerCase()}:${(e.innerText || e.getAttribute('aria-label') || '').trim().slice(0, 40)}`)
            .filter((n) => !n.endsWith(':'))).catch(() => []);
          process.stderr.write(`  -> autofill: no known control on ${u.pathname}; complete it in the window${why}` +
            ` (controls: ${names.slice(0, 15).join(' | ') || 'none'})\n`);
        }
      }
      await page.waitForLoadState('domcontentloaded', { timeout: 10000 }).catch(() => {});
      await new Promise((r) => setTimeout(r, 1500));
    } catch { /* the page navigated while being read: look again */ }
  }
  return done;
}

// Google: the tester completes Google's pages in the window, until one of the
// `done` selectors or, with none, until the browser is back on a prototype
// host. Returns the Google pages seen since the last call (or since the page
// was created) and adds them to `trace`.
async function googlePages(page, trace, done = []) {
  const log = page.googleLog;
  const from = page.googleRead;
  const seen = () => log.slice(from);
  process.stderr.write(`  -> ${CREDS ? 'autofill of' : 'complete'} the Google pages in the browser window\n`);
  let active = true;
  const filling = googleAutofill(page, () => active);
  try {
    if (done.length) await page.waitForSelector(done.join(', '), { timeout: WAIT_GOOGLE_MS });
    else {
      const until = async (cond, ms, what) => {
        for (const end = Date.now() + ms; !cond();) {
          if (Date.now() > end) throw new Error(what);
          await new Promise((r) => setTimeout(r, 250));
        }
      };
      await until(() => log.length > from, 30000, 'no request to Google within 30 s');
      await until(() => page.awayAtGoogle === false, WAIT_GOOGLE_MS, `not back from Google within ${WAIT_GOOGLE_MS / 1000} s`);
      await page.waitForLoadState('load').catch(() => {});
    }
  } catch (e) {
    const u = new URL(page.url());
    active = false;
    throw new Error(`Google pages not completed (${e.message}); last page ${u.host}${u.pathname}` +
      ` (pages: ${seen().join(' > ') || 'none'})`);
  }
  active = false;
  const acts = await filling;
  if (acts.length) process.stderr.write(`  -> autofill: ${acts.join(', ')}\n`);
  page.googleRead = log.length;
  if (trace) trace.push(...seen());
  return seen();
}
const providerPages = (page, email, trace, done) =>
  GOOGLE ? googlePages(page, trace, done) : mockConsent(page, email, trace, done);

async function virtualAuthenticator(ctx, page) {
  const cdp = await ctx.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
    protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true,
    isUserVerified: true, automaticPresenceSimulation: true } });
  return { cdp, authenticatorId };
}

// Signs in to app1 with Google (mock) at /app/ and follows every page until
// the application page; returns the pages seen, with the client of each.
async function appVisit(b, email) {
  const ctx = await b.newContext({ ignoreHTTPSErrors: true, locale: 'en-US' });
  const page = await ctx.newPage();
  const trace = [];
  await page.goto(hosts.url('app1', '/app/'));
  if (page.url().startsWith(hosts.url('auth', '/'))) {
    trace.push('keycloak-login');
    await page.click('#social-google');
  }
  // Login, then (first time) the connection consent, until the application answers.
  await providerPages(page, email, trace, ['#app-ready', '#app-error', '#connect-error']);
  const ready = (await page.$('#app-ready')) !== null;
  await ctx.close();
  return { trace, ready };
}

const steps = {
  async google(realm, email) {
    const b = await launch();
    const ctx = await b.newContext({ ignoreHTTPSErrors: true, locale: 'en-US' });
    const { page, code, verifier } = await loginPage(ctx, realm);
    await page.click('#social-google');
    const pages = await providerPages(page, email);
    const got = await Promise.race([code, page.waitForLoadState('networkidle').then(() => null)]);
    out(got ? { code: got, verifier, pages } : { error: await text(page), pages });
    await b.close();
  },

  async passkey(realm, user, pwFile) {
    const b = await launch(false);
    // First browser: password sign-in, then the required action registers a passkey.
    let ctx = await b.newContext({ ignoreHTTPSErrors: true, locale: 'en-US' });
    let login = await loginPage(ctx, realm);
    let page = login.page;
    let auth = await virtualAuthenticator(ctx, page);
    await page.fill('#username', user);
    await page.fill('#password', fs.readFileSync(pwFile, 'utf8').trim());
    await page.click('#kc-login');
    await page.waitForSelector('#registerWebAuthn');
    await page.click('#registerWebAuthn');
    await login.code;
    const { credentials } = await auth.cdp.send('WebAuthn.getCredentials', { authenticatorId: auth.authenticatorId });
    await ctx.close();

    // Second browser: no cookies, only the passkey on the authenticator. No password is typed.
    ctx = await b.newContext({ ignoreHTTPSErrors: true, locale: 'en-US' });
    login = await loginPage(ctx, realm);
    page = login.page;
    auth = await virtualAuthenticator(ctx, page);
    for (const c of credentials) await auth.cdp.send('WebAuthn.addCredential', { authenticatorId: auth.authenticatorId, credential: c });
    // The authenticator is attached after the page loaded, so the passkey button starts the ceremony.
    // With Keycloak 26.8 the page's pending passkey-autofill request may instead complete by itself
    // once the credential is added, and the page leaves before the click: click only if it has not.
    const auto = await Promise.race([login.code.then(() => true), new Promise((r) => setTimeout(() => r(false), 2000))]);
    if (!auto) await page.click('#authenticateWebAuthnButton', { timeout: 5000 }).catch(() => {});
    const code = await Promise.race([login.code, new Promise((r) => setTimeout(() => r(null), 10000))]);
    out(code ? { code, verifier: login.verifier, credentials: credentials.length, resident: credentials[0]?.isResidentCredential,
      rpId: credentials[0]?.rpId } : { error: await text(page) });
    await b.close();
  },

  async 'app-google'(email) {
    const b = await launch();
    const ctx = await b.newContext({ ignoreHTTPSErrors: true, locale: 'en-US' });
    const page = await ctx.newPage();
    await page.goto(hosts.url('app1', '/api/whoami'));
    await page.click('#social-google');
    const pages = await providerPages(page, email);
    await page.waitForURL(hosts.url('app1', '/api/whoami'));
    out({ who: JSON.parse(await page.textContent('body')), pages });
    await b.close();
  },
};

steps.chained = async (email) => {
  const b = await launch();
  const first = await appVisit(b, email);
  const next = await appVisit(b, email); // a new browser: the next login
  out({ first, next });
  await b.close();
};

// Google only: signs the window's profile in to the account of each
// credentials file, one after the other, through Google's "add account" page
// (V3, two accounts in one browser). Each sign-in ends when Google leaves
// accounts.google.com (it then shows the account page).
steps['google-sessions'] = async (...files) => {
  if (!GOOGLE) throw new Error('google-sessions needs PROTO_PROVIDER=google');
  const b = await launch();
  const page = await (await b.newContext({ locale: 'en-US' })).newPage();
  const host = () => { try { return new URL(page.url()).hostname; } catch { return ''; } };
  for (const [i, file] of files.entries()) {
    process.stderr.write(`  -> autofill: signing in to account ${i + 1} of ${files.length}\n`);
    await page.goto('https://accounts.google.com/AddSession');
    let active = true;
    const filling = googleAutofill(page, () => active, readCreds(file));
    const end = Date.now() + WAIT_GOOGLE_MS;
    while (host() === 'accounts.google.com' && Date.now() < end) await new Promise((r) => setTimeout(r, 500));
    active = false;
    const acts = await filling;
    if (host() === 'accounts.google.com') {
      throw new Error(`account ${i + 1}: sign-in not completed within ${WAIT_GOOGLE_MS / 1000} s; last page ${new URL(page.url()).pathname}`);
    }
    process.stderr.write(`  -> autofill: ${acts.join(', ') || 'nothing (already signed in)'}\n`);
  }
  out({ sessions: files.length });
  await b.close();
};

const [step, ...args] = process.argv.slice(2);
steps[step](...args).catch(async (e) => {
  console.error(e.message);
  for (const b of openBrowsers) await b.close().catch(() => {});
  process.exit(1);
});
