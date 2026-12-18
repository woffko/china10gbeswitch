// Read-only check of a running switch: the language table served by the unit
// has the four entries the vendor tables lack, and the page functions turn
// the texts the vendor programs send into words. The Copper Test page is
// opened and looked at; no test is started (a test takes the link of the
// port down for a few seconds).
//
//   BASE=https://HOST SW_USER=... SW_PASS=... \
//   PLAYWRIGHT_CORE=<path of playwright-core> CHROME=<path of chromium> \
//   node tests/web/live_texts.js
//
// Like live_walk.js, the browser drops every request other than a GET and
// every request to a program that changes state, apart from login and logout.
const { chromium } = require(process.env.PLAYWRIGHT_CORE);
const BASE = process.env.BASE;
let failed = 0;
function check(name, got, want) {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) { failed++; }
  console.log((ok ? 'PASS ' : 'FAIL ') + name + (ok ? '' : '\n     got  ' + JSON.stringify(got) + '\n     want ' + JSON.stringify(want)));
}
(async () => {
  const browser = await chromium.launch({ executablePath: process.env.CHROME });
  // A browser family of its own for the stock session table, so that a
  // session of the owner's browser is left alone.
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1500, height: 900 },
    userAgent: 'Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0' });
  const dropped = [];
  await context.route('**/*', route => {
    const request = route.request();
    const url = request.url();
    const method = request.method();
    const login = method === 'POST' && /\/cgi\/set\.cgi\?cmd=home_loginAuth(&|$)/.test(url);
    const logout = method === 'GET' && /\/cgi\/set\.cgi\?cmd=home_logout(&|$)/.test(url);
    const changes = method !== 'GET' || /set\.cgi|login\.cgi|httpupload|httprestore/i.test(url);
    if (changes && !login && !logout) {
      dropped.push(method + ' ' + url.replace(BASE, '').slice(0, 120));
      return route.abort();
    }
    return route.continue();
  });
  const page = await context.newPage();
  const errors = [];
  const dialogs = [];
  page.on('pageerror', e => errors.push(String(e).slice(0, 200)));
  page.on('dialog', d => { dialogs.push(d.message().slice(0, 120)); d.accept(); });
  await page.goto(BASE + '/');
  await page.locator('#username').fill(process.env.SW_USER);
  await page.locator('#password').fill(process.env.SW_PASS);
  await page.locator('#btnLogin').click();
  await page.waitForURL(/home\.html/, { timeout: 30000 });
  await page.waitForFunction(() => typeof openTreeLink === 'function' && typeof devPortNum === 'number' && devPortNum > 0, null, { timeout: 30000 });
  try {
    await page.waitForTimeout(2000);
    const texts = ["lang('diag','lblCopperMismatch')", "lang('lldp','lblAuto')", "lang('lldp','lblManual')",
      "lang('sys','errInavlidOldPassword')", "lang('diag','lblCopperMisMatch')", "lang('diag','lblCopperNormal')"];
    const got = await page.evaluate(list => ({
      language: String(_top.defLang.lang_cur),
      version: String(fileVer),
      shown: list.map(t => show(t)),
      values: list.map(t => str2var(t)),
    }), texts);
    console.log('     language ' + got.language + ', file version ' + got.version);
    check('the six texts give words, not their own text or nothing',
      got.shown.map((s, i) => typeof s === 'string' && s.length > 0 && s !== texts[i] && s.indexOf('lang(') === -1),
      [true, true, true, true, true, true]);
    check('show() and str2var() agree', got.shown, got.values);
    check('the alias has the text of the vendor spelling', got.shown[0], got.shown[4]);
    console.log('     ' + JSON.stringify(got.shown));

    await page.evaluate(() => { document.getElementById('mainFrame').src = 'html/diag_copper.html'; });
    await page.waitForFunction(() => Array.from(window.frames).some(w => {
      try { return w.location.href.includes('diag_copper.html') && w.document.readyState === 'complete'; } catch (e) { return false; }
    }), null, { timeout: 30000 });
    await page.waitForTimeout(2500);
    const frame = page.frames().find(f => f.url().includes('diag_copper.html'));
    const text = await frame.evaluate(() => document.body.innerText);
    check('Copper Test page opened and shows no bare text or "undefined"',
      [text.length > 20, /lang\s*\(|undefined|\bNaN\b/.test(text)], [true, false]);
    console.log('     page text: ' + text.replace(/\s+/g, ' ').trim().slice(0, 160));
  } finally {
    await page.evaluate(() => logout()).catch(() => {});
    await page.waitForTimeout(1500);
  }
  check('message boxes', dialogs, []);
  check('script errors', errors, []);
  check('requests dropped by the guard (none expected: nothing was clicked)', dropped, []);
  console.log(failed === 0 ? 'all passed' : failed + ' FAILED');
  await browser.close();
  process.exit(failed === 0 ? 0 : 1);
})().catch(e => { console.error('ERROR ' + e); process.exit(2); });
