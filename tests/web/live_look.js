// Read-only look at the Port Setting pages of the running switch in a real
// browser: login, table, dialog of te7 (closed without Apply), logout.
const { chromium } = require(process.env.PLAYWRIGHT_CORE);
const BASE = process.env.BASE;
(async () => {
  const browser = await chromium.launch({ executablePath: process.env.CHROME });
  // A browser family of its own for the stock session table, so that a session of the owner's browser is left alone.
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1700, height: 1000 },
    userAgent: 'Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0' });
  const page = await context.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(String(e).slice(0, 200)));
  page.on('dialog', d => d.accept());
  await page.goto(BASE + '/');
  await page.locator('#username').fill(process.env.SW_USER);
  await page.locator('#password').fill(process.env.SW_PASS);
  await page.locator('#btnLogin').click();
  await page.waitForURL(/home\.html/, { timeout: 30000 });
  await page.waitForFunction(() => typeof openTreeLink === 'function' && typeof devPortNum === 'number' && devPortNum > 0, null, { timeout: 30000 });
  console.log('logged in, ports:', await page.evaluate(() => devPortNum));
  try {
  await page.waitForTimeout(3000);
  await page.evaluate(() => { document.getElementById('mainFrame').src = 'html/port_port.html'; });
  const frameOf = name => page.frames().find(f => f.url().includes(name));
  await page.waitForFunction(() => {
    const f = Array.from(window.frames).find(w => { try { return w.location.href.includes('port_port.html'); } catch (e) { return false; } });
    const c = f && f.document.getElementById('swgRole_0');
    return c && c.innerText !== '-';
  }, null, { timeout: 30000 });
  const main = frameOf('port_port.html');
  const rows = await main.$$eval('table.dataTable tr', trs => trs.slice(0, 9).map(tr => Array.from(tr.children).slice(2).map(td => td.innerText.trim()).join(' | ')));
  console.log(rows.join('\n'));
  console.log('switch chip line:', JSON.stringify(await main.evaluate(() => {
    const e = document.getElementById('swgSoc');
    return e ? { text: e.textContent, shown: e.offsetParent !== null } : null;
  })));
  await page.screenshot({ path: process.env.SHOT + '-table.png' });
  await main.locator('#selEntry_6').check();
  await main.locator('#btnEdit').click();
  await page.waitForFunction(() => Array.from(window.frames).some(w => Array.from(w.frames).some(d => {
    try { const r = d.document.getElementById('swgRole'); return d.location.href.includes('port_portEdit.html') && r && r.offsetParent !== null; } catch (e) { return false; }
  })), null, { timeout: 30000 });
  const dialog = frameOf('port_portEdit.html');
  console.log('dialog te7:', JSON.stringify(await dialog.evaluate(() => {
    const el = id => document.getElementById(id);
    const speed = document.querySelector('input[name=adminSpeed]:checked');
    return { speed: speed ? speed.value : null, role: el('swgRole').value,
             boxes: ['swgOffer10g', 'swgOffer5g', 'swgOffer2g5'].map(id => el(id).checked ? 1 : 0).join(''),
             has5g: !el('adminSpeed_5000').disabled, now: el('swgNow').innerText };
  })));
  await page.screenshot({ path: process.env.SHOT + '-dialog.png' });
  await dialog.locator('#btnClose').click();
  await page.waitForTimeout(500);
  } catch (e) { console.log('ERROR', String(e).slice(0, 500)); await page.screenshot({ path: process.env.SHOT + '-error.png' }); }
  console.log('script errors:', JSON.stringify(errors));
  await page.evaluate(() => logout());
  await page.waitForTimeout(2500);
  console.log('after logout:', page.url().replace(/\?.*/, ''));
  await browser.close();
})().catch(e => { console.log('ERROR', String(e).slice(0, 600)); process.exit(2); });
