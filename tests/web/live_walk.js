// Read-only walk through the menu of the running switch in a real browser:
// every page of the menu is opened once, and the script notes script
// errors, message boxes and texts that look like a failed look-up
// ("undefined", "NaN", a bare lang(...) call). Nothing is clicked.
//
//   BASE=https://HOST SW_USER=... SW_PASS=... node tests/web/live_walk.js
//   LIST=1 only prints the pages of the menu; OUT=FILE keeps a JSON report.
//
// The browser itself is kept from changing anything: every request that is
// not a GET is dropped, apart from the login, and so is every request to a
// program that changes state, apart from the logout. A menu page whose name
// speaks of a restart, a factory reset or an upgrade would be left out as
// well (the menu of 3.5.0.10 has none: those are buttons of the top bar).
const fs = require('fs');
const { chromium } = require(process.env.PLAYWRIGHT_CORE);
const BASE = process.env.BASE;
const SKIP = /reboot|restore|factory|upgrade|debug/i;
const SUSPECT = /undefined|\bNaN\b|\[object |lang\s*\(/;

(async () => {
  const browser = await chromium.launch({ executablePath: process.env.CHROME });
  // A browser family of its own for the stock session table, so that a session of the owner's browser is left alone.
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1700, height: 1000 },
    userAgent: 'Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0' });
  const dropped = [];
  let pending = 0;
  let lastActivity = Date.now();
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
  const boxes = [];
  page.on('pageerror', e => errors.push(String(e).slice(0, 200)));
  page.on('dialog', d => { boxes.push(d.message().slice(0, 200)); d.accept(); });
  page.on('request', () => { pending++; lastActivity = Date.now(); });
  const done = () => { pending = Math.max(0, pending - 1); lastActivity = Date.now(); };
  page.on('requestfinished', done);
  page.on('requestfailed', done);
  const settle = async limit => {
    const start = Date.now();
    while (Date.now() - start < limit) {
      if (pending === 0 && Date.now() - lastActivity > 900) { return true; }
      await page.waitForTimeout(150);
    }
    return false;
  };

  await page.goto(BASE + '/');
  await page.locator('#username').fill(process.env.SW_USER);
  await page.locator('#password').fill(process.env.SW_PASS);
  await page.locator('#btnLogin').click();
  await page.waitForURL(/home\.html/, { timeout: 30000 });
  await page.waitForFunction(() => typeof openTreeLink === 'function' && typeof devPortNum === 'number' && devPortNum > 0, null, { timeout: 30000 });
  await settle(15000);
  const report = { pages: [], dropped: dropped };
  let failed = 0;
  try {
    const names = await page.evaluate(() => Array.from(document.querySelectorAll('a[name]')).map(a => a.getAttribute('name')));
    const pages = Array.from(new Set(names.filter(n => /^html\/[A-Za-z0-9_]+\.html$/.test(n))));
    const walk = pages.filter(n => !SKIP.test(n));
    console.log('menu pages: ' + pages.length + ', left out: ' + pages.filter(n => SKIP.test(n)).join(' '));
    if (process.env.LIST) {
      console.log(walk.join('\n'));
    } else {
      console.log('start page errors: ' + JSON.stringify(errors) + ' boxes: ' + JSON.stringify(boxes));
      for (const name of walk) {
        const errorsBefore = errors.length;
        const boxesBefore = boxes.length;
        const droppedBefore = dropped.length;
        await page.evaluate(src => { document.getElementById('mainFrame').src = src; }, name);
        await page.waitForTimeout(300);
        const quiet = await settle(20000);
        const frame = page.frames().find(f => f.url().includes(name));
        let text = '';
        let top = '';
        try {
          text = frame ? await frame.evaluate(() => document.body ? document.body.innerText : '') : '';
          top = await page.evaluate(() => {
            const e = document.getElementById('statusMsg') || document.getElementById('lblProg');
            return e ? e.innerText : '';
          });
        } catch (e) { text = ''; }
        const suspects = [];
        for (const line of (text + '\n' + top).split('\n')) {
          if (SUSPECT.test(line)) { suspects.push(line.trim().slice(0, 160)); }
        }
        const entry = { page: name, loaded: !!frame, quiet: quiet, chars: text.length,
          errors: errors.slice(errorsBefore), boxes: boxes.slice(boxesBefore),
          dropped: dropped.slice(droppedBefore), suspects: suspects.slice(0, 8) };
        report.pages.push(entry);
        const bad = !entry.loaded || entry.errors.length || entry.boxes.length || entry.suspects.length || entry.chars === 0;
        if (bad) { failed++; }
        if (bad || entry.dropped.length || !quiet) {
          console.log((bad ? 'LOOK ' : 'note ') + JSON.stringify(entry));
        }
      }
      console.log('pages opened: ' + report.pages.length + ', to look at: ' + failed + ', requests dropped: ' + dropped.length);
    }
  } catch (e) { console.log('ERROR', String(e).slice(0, 500)); failed++; }
  if (process.env.OUT) { fs.writeFileSync(process.env.OUT, JSON.stringify(report, null, 1)); }
  await page.evaluate(() => logout());
  await page.waitForTimeout(2500);
  console.log('after logout: ' + page.url().replace(/\?.*/, ''));
  await browser.close();
  process.exit(failed ? 1 : 0);
})().catch(e => { console.log('ERROR', String(e).slice(0, 600)); process.exit(2); });
