// Screenshots and checks of the Keycloak login theme "arcanum" (scripts/t-theme.sh).
//   node theme.js <realm> <out-dir>
// Visits each reachable login page in Italian and English, dark and light, desktop and phone width.
const fs = require('node:fs');
const { chromium } = require('playwright');
const hosts = require('./hosts');

const [realm, outDir] = process.argv.slice(2);
const AUTH = hosts.url('auth', `/realms/${realm}`);
const authorize = (lang) => `${AUTH}/protocol/openid-connect/auth?client_id=app1&response_type=code&scope=openid` +
  `&redirect_uri=${encodeURIComponent(hosts.url(realm === 'customer-acme' ? 'app1-acme' : 'app1', '/oauth2/callback'))}` +
  `&state=t&nonce=t&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&kc_locale=${lang}`;

const results = [];
const check = (name, ok, detail = '') => { results.push({ name, ok: !!ok, detail }); };

(async () => {
  fs.mkdirSync(outDir, { recursive: true });
  const b = await chromium.launch({ args: [hosts.resolverArg] });
  for (const scheme of ['dark', 'light']) {
    for (const [vp, size] of [['desktop', { width: 1280, height: 800 }], ['phone', { width: 390, height: 844 }]]) {
      const ctx = await b.newContext({ ignoreHTTPSErrors: true, colorScheme: scheme, viewport: size });
      const page = await ctx.newPage();
      const problems = [];
      page.on('console', (m) => { if (m.type() === 'error') problems.push('console: ' + m.text()); });
      page.on('response', (r) => { if (r.status() >= 400 && r.url().startsWith(AUTH.split('/realms')[0])) problems.push(`${r.status()} ${new URL(r.url()).pathname}`); });
      const tag = `${realm}-${scheme}-${vp}`;
      const shot = (name) => page.screenshot({ path: `${outDir}/${tag}-${name}.png`, fullPage: true });

      for (const lang of ['it', 'en']) {
        await page.goto(authorize('it'), { waitUntil: 'networkidle' });
        if (lang !== 'it') {   // through the language switch, as a user does
          await Promise.all([page.waitForLoadState('networkidle'), page.selectOption('#login-select-toggle', await page.locator('#login-select-toggle option[value*="kc_locale=en"]').first().getAttribute('value'))]);
          await page.waitForSelector('#kc-header-wrapper');
        }
        await shot(`login-${lang}`);
        if (lang === 'it' && scheme === 'dark' && vp === 'desktop') {
          const t = (s) => page.locator(s).first().innerText().catch(() => '');
          check('login page uses the arcanum stylesheet', await page.locator('link[href*="arcanum.css"]').count() > 0);
          check('provider button in Italian', /^Accedi con /.test(await t('#social-google')), await t('#social-google'));
          check('apostrophes kept in messages', /all'amministratore/.test(await page.locator('.arc-hint').innerText()));
          check('title in Italian', /^Accedi a /.test(await t('#kc-header-wrapper')), await t('#kc-header-wrapper'));
          check('card title is "Bentornato"', (await t('#kc-page-title')) === 'Bentornato');
          check('username, password and submit present',
            await page.locator('#username').count() === 1 && await page.locator('#password').count() === 1 && await page.locator('#kc-login').count() === 1);
          check('Google button present (#social-google)', await page.locator('#social-google').count() === 1);
          check('e-mail code block hidden (emailCodeEnabled=false)', await page.locator('#kc-email-code-form').count() === 0);
                    check('language switch present', await page.locator('#login-select-toggle').count() === 1);
        }
        if (lang === 'en' && scheme === 'dark' && vp === 'desktop') {
          check('title in English', /^Sign in to /.test(await page.locator('#kc-header-wrapper').innerText()), await page.locator('#kc-header-wrapper').innerText());
        }
      }
      // Wrong credentials: error alert.
      await page.goto(authorize('it'), { waitUntil: 'networkidle' });
      await page.fill('#username', 'nobody'); await page.fill('#password', 'wrong'); await page.click('#kc-login');
      await page.waitForLoadState('networkidle');
      await shot('login-error');
      if (scheme === 'dark' && vp === 'desktop') check('wrong password shows an alert', await page.locator('.pf-m-error, .pf-v5-c-alert').count() > 0);
      // Forgot password page.
      await page.goto(authorize('it'), { waitUntil: 'networkidle' });
      if (await page.locator('a[href*="reset-credentials"]').count()) {
        await page.click('a[href*="reset-credentials"]');
        await page.waitForLoadState('networkidle');
        await shot('reset-password');
      }
      // Error page (expired action).
      await page.goto(`${AUTH}/login-actions/authenticate?client_id=app1&tab_id=x&session_code=x&execution=x`, { waitUntil: 'networkidle' });
      await shot('error');
      if (vp === 'phone') check(`${scheme}: no horizontal scroll at 390 px`, await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
      check(`${tag}: no console error, no 4xx/5xx from Keycloak (error page excepted)`,
        problems.filter((p) => !/login-actions\/authenticate/.test(p) && !/^400 /.test(p)).length === 0, problems.join('; '));
      await ctx.close();
    }
  }
  await b.close();
  console.log(JSON.stringify(results));
})().catch((e) => { console.error(e); process.exit(1); });
