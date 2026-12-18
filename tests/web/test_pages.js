/*
 * Browser test of the PHY options in the Port Setting pages.
 *
 *   python3 mock.py WEBROOT 18473 &
 *   PLAYWRIGHT_CORE=/path/node_modules/playwright-core CHROME=/path/chrome-headless-shell \
 *   BASE=http://127.0.0.1:18473 node test_pages.js
 *
 * WEBROOT is /home/web of the built image (tests/emu/extract.py unpacks
 * one). The vendor pages run unchanged inside shim.html; mock.py plays the
 * switch. Any uncaught script error in a page fails the run.
 */
const { chromium } = require(process.env.PLAYWRIGHT_CORE || 'playwright-core');
const BASE = process.env.BASE;
const http = require('http');

let failed = 0;
function check(name, got, want) {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) { failed++; }
  console.log((ok ? 'PASS ' : 'FAIL ') + name + (ok ? '' : '\n   got  ' + JSON.stringify(got) + '\n   want ' + JSON.stringify(want)));
}
function fetchJson(path) {
  return new Promise((resolve, reject) => {
    http.get(BASE + path, res => {
      let text = '';
      res.on('data', d => { text += d; });
      res.on('end', () => resolve(JSON.parse(text)));
    }).on('error', reject);
  });
}
const posts = async () => (await fetchJson('/__log')).filter(r => r.method === 'POST').map(r => r.cmd + ' ' + r.body);

(async () => {
  const browser = await chromium.launch({ executablePath: process.env.CHROME || undefined });
  const page = await browser.newPage({ viewport: { width: 1500, height: 1000 } });
  const errors = [];
  page.on('pageerror', e => errors.push(String(e)));
  await fetchJson('/__ctl?reset=1');
  await page.goto(BASE + '/shim.html');

  const main = () => page.frames().find(f => f.url().includes('port_port.html'));
  const dialog = () => page.frames().find(f => f.url().includes('port_portEdit.html'));
  const cell = (name, idx) => main().locator('#' + name + '_' + idx).innerText();
  const row = async idx => [await cell('swgRole', idx), await cell('swgAdv', idx), await cell('swgLp', idx)];
  async function tableReady() {
    await page.waitForFunction(() => {
      const f = Array.from(window.frames).find(w => w.location.href.includes('port_port.html'));
      const c = f && f.document.getElementById('swgRole_0');
      return c && c.innerText !== '-';
    });
  }
  async function openDialog(ports) {
    // A dialog left with Close keeps the rows of the table ticked.
    for (const box of await main().locator('input[id^=selEntry_]:checked').all()) { await box.uncheck(); }
    for (const idx of ports) { await main().locator('#selEntry_' + idx).check(); }
    await main().locator('#btnEdit').click();
    await page.waitForFunction(() => Array.from(window.frames).some(w => w.frames.length > 0 &&
      Array.from(w.frames).some(d => d.location.href.includes('port_portEdit.html') && d.document.getElementById('btnApply'))));
  }
  async function dialogClosed() {
    await page.waitForFunction(() => !Array.from(window.frames).some(w =>
      Array.from(w.frames).some(d => d.location.href.includes('port_portEdit.html'))));
  }
  const rowsShown = () => dialog().locator('.swgRow').evaluateAll(rows => rows.filter(r => r.offsetParent !== null).length);
  // The dialog as the user sees it: Speed choice, role, boxes, what is greyed out.
  const state = () => dialog().evaluate(() => {
    const el = id => document.getElementById(id);
    const boxes = ['swgOffer10g', 'swgOffer5g', 'swgOffer2g5'];
    const speed = document.querySelector('input[name=adminSpeed]:checked');
    return {
      speed: speed ? speed.value : null, role: el('swgRole').value,
      boxes: boxes.map(id => el(id).checked ? 1 : 0).join(''),
      boxesFixed: boxes.every(id => el(id).disabled),
      duplexFixed: el('adminDuplex_full').disabled && el('adminDuplex_half').disabled,
      has5g: !el('adminSpeed_5000').disabled
    };
  });
  const speedCell = idx => main().locator('#swgSpeed_' + idx).innerText();
  async function openReady(ports) {
    await tableReady();
    await openDialog(ports);
    await dialog().locator('#swgRole').waitFor({ state: 'visible' });
  }
  async function apply() {
    await dialog().locator('#btnApply').click();
    await dialogClosed();
    await tableReady();
  }
  const sent = async from => (await posts()).slice(from).map(p => {
    const cmd = p.split(' ')[0];
    if (cmd === 'swg_phy') { return p; }
    const speed = /adminSpeed=([a-z0-9_]+)/.exec(p);
    return cmd + ' ' + (speed ? speed[1] : '?') + (/swg/i.test(p) ? ' WITH-SWG-FIELDS' : '');
  });
  let mark;

  // 1. The table.
  await tableReady();
  check('table te1', await row(0), ['Auto (slave)', '10G 5G 2.5G', '10G 5G 2.5G']);
  check('table te6: partner offers 1G at most', await row(5), ['Auto (slave)', '10G 5G 2.5G', '1G at most']);
  check('table te7: role forced, not stored', await row(6), ['Slave, until restart', '10G 5G 2.5G', '10G 5G 2.5G']);
  check('table te8: no link', await row(7), ['Auto', '10G 5G 2.5G', '-']);
  check('table LAG1', await row(8), ['-', '-', '-']);
  check('header', await main().locator('table.dataTable thead th').evaluateAll(ths => ths.map(t => t.innerText.trim()).slice(-5, -1)),
        ['Master/Slave', 'Offers above 1G', 'Partner offers', 'Temperature']);
  check('temperature cells', [await cell('swgTemp', 0), await cell('swgTemp', 1), await cell('swgTemp', 6),
                              await cell('swgTemp', 7), await cell('swgTemp', 8)],
        ['73 \u00b0C', '74 \u00b0C', '81 \u00b0C', '-', '-']);
  const soc = () => main().locator('#swgSoc');
  check('switch chip line', [await soc().textContent(), await soc().isVisible()],
        ['Switch chip (RTL9303): 57 \u00b0C', true]);
  check('speed cells', [await speedCell(0), await speedCell(7), await speedCell(8)], ['Auto (10G)', 'Auto', 'Auto']);

  // 2. A port without a stored choice; an untouched dialog sends nothing of ours.
  await openDialog([6]);
  await dialog().locator('#swgRole').waitFor({ state: 'visible' });
  check('dialog rows shown', await rowsShown(), 4);
  check('dialog te7 before', await state(),
        { speed: 'auto', role: '0', boxes: '111', boxesFixed: false, duplexFixed: false, has5g: true });
  check('dialog te7 present state', await dialog().locator('#swgNow').innerText(),
        'Now: Slave, until restart; offers 10G 5G 2.5G; partner offers 10G 5G 2.5G');
  check('no override switch', await dialog().locator('#swgEn').count(), 0);
  mark = (await posts()).length;
  await apply();
  check('untouched: stock form only', await sent(mark), ['port_portEdit auto']);

  // 3. Slave on te7 with Auto: our request first, the stock form after it.
  await openReady([6]);
  await dialog().locator('#swgRole').selectOption('1');
  mark = (await posts()).length;
  await apply();
  check('te7 slave: requests', await sent(mark),
        ['swg_phy _ds=1&swgPorts=6&swgEn=1&swgRole=1&swgOffer=7&_de=1', 'port_portEdit auto']);
  check('table te7 after save', await row(6), ['Slave', '10G 5G 2.5G', '10G 5G 2.5G']);

  // 4. 5G from the Speed list on two ports: like 2500M and 10G it fixes
  // the boxes and the duplex; the stock handler is given 2500.
  await openReady([0, 1]);
  await dialog().locator('#adminSpeed_5000').check();
  check('5G picked', await state(),
        { speed: '5000', role: '0', boxes: '010', boxesFixed: true, duplexFixed: true, has5g: true });
  mark = (await posts()).length;
  await apply();
  check('te1+te2 5G: requests', await sent(mark),
        ['swg_phy _ds=1&swgPorts=0,1&swgEn=1&swgRole=0&swgOffer=2&_de=1', 'port_portEdit 2500']);
  check('table te2 at 5G', [await speedCell(1)].concat(await row(1)), ['5G (5G)', 'Auto (slave)', '5G', '10G 5G 2.5G']);

  // 5. The dialog shows 5G again; with Auto the boxes are free: no 10G.
  await openReady([1]);
  check('dialog te2 stored 5G', await state(),
        { speed: '5000', role: '0', boxes: '010', boxesFixed: true, duplexFixed: true, has5g: true });
  await dialog().locator('#adminSpeed_auto').check();
  check('back to Auto: all boxes, free', await state(),
        { speed: 'auto', role: '0', boxes: '111', boxesFixed: false, duplexFixed: false, has5g: true });
  await dialog().locator('#swgOffer10g').uncheck();
  mark = (await posts()).length;
  await apply();
  check('te2 Auto without 10G: requests', await sent(mark),
        ['swg_phy _ds=1&swgPorts=1&swgEn=1&swgRole=0&swgOffer=3&_de=1', 'port_portEdit auto']);
  check('table te2 capped', [await speedCell(1)].concat(await row(1)), ['Auto (5G)', 'Auto (slave)', '5G 2.5G', '10G 5G 2.5G']);

  // 6. The boxes come back as stored and survive a look at a fixed speed;
  // all ticked with a negotiated role means nothing is stored.
  await openReady([1]);
  check('dialog te2 stored boxes', await state(),
        { speed: 'auto', role: '0', boxes: '011', boxesFixed: false, duplexFixed: false, has5g: true });
  await dialog().locator('#adminSpeed_10000').check();
  check('10G picked', (await state()).boxes + ' ' + (await state()).boxesFixed, '100 true');
  await dialog().locator('#adminSpeed_auto').check();
  check('Auto again keeps the boxes', (await state()).boxes, '011');
  await dialog().locator('#swgOffer10g').check();
  mark = (await posts()).length;
  await apply();
  check('te2 plain Auto: requests', await sent(mark),
        ['swg_phy _ds=1&swgPorts=1&swgEn=0&swgRole=0&swgOffer=7&_de=1', 'port_portEdit auto']);
  check('table te2 plain', [await speedCell(1)].concat(await row(1)), ['Auto (10G)', 'Auto (slave)', '10G 5G 2.5G', '10G 5G 2.5G']);

  // 7. A stock fixed speed with a forced role; then 2500M, which is not 5G.
  await openReady([2]);
  await dialog().locator('#adminSpeed_10000').check();
  await dialog().locator('#swgRole').selectOption('2');
  mark = (await posts()).length;
  await apply();
  check('te3 10G master: requests', await sent(mark),
        ['swg_phy _ds=1&swgPorts=2&swgEn=1&swgRole=2&swgOffer=4&_de=1', 'port_portEdit 10000']);
  check('table te3', [await speedCell(2)].concat(await row(2)), ['10G (10G)', 'Master', '10G', '10G 5G 2.5G']);
  await openReady([2]);
  check('dialog te3 stored', await state(),
        { speed: '10000', role: '2', boxes: '100', boxesFixed: true, duplexFixed: true, has5g: true });
  await dialog().locator('#adminSpeed_2500').check();
  await dialog().locator('#swgRole').selectOption('0');
  mark = (await posts()).length;
  await apply();
  check('te3 2500M: requests', await sent(mark),
        ['swg_phy _ds=1&swgPorts=2&swgEn=1&swgRole=0&swgOffer=1&_de=1', 'port_portEdit 2500']);
  check('table te3 at 2500M', [await speedCell(2)].concat(await row(2)), ['2500M (2500M)', 'Auto (slave)', '2.5G', '10G 5G 2.5G']);
  await openReady([2]);
  check('dialog te3 shows 2500M, not 5G', (await state()).speed, '2500');
  await dialog().locator('#btnClose').click();
  await dialogClosed();

  // 8. A refused save keeps the dialog open and the stock form unsent.
  await fetchJson('/__ctl?fail=1');
  await openReady([3]);
  await dialog().locator('#adminSpeed_5000').check();
  mark = (await posts()).length;
  await dialog().locator('#btnApply').click();
  await page.waitForTimeout(1500);
  check('refused: only our request was sent', (await sent(mark)).map(p => p.split(' ')[0]), ['swg_phy']);
  check('refused: dialog still open', !!dialog(), true);
  await fetchJson('/__ctl?fail=0');
  await apply();
  check('second try goes through', (await sent(mark + 1)).map(p => p.split(' ').slice(0, 2).join(' ')),
        ['swg_phy _ds=1&swgPorts=3&swgEn=1&swgRole=0&swgOffer=2&_de=1', 'port_portEdit 2500']);

  // 9. A LAG has neither the rows nor the 5G choice.
  await openDialog([8]);
  await page.waitForTimeout(1500);
  check('LAG: rows hidden', await rowsShown(), 0);
  check('LAG: 5G not offered', (await state()).has5g, false);
  mark = (await posts()).length;
  await fetchJson('/__ctl?soc=-1');
  await apply();
  check('LAG: stock form only', await sent(mark), ['port_portEdit auto']);
  check('switch chip line hidden without a reading', [await soc().textContent(), await soc().isVisible()],
        ['', false]);

  check('no script errors', errors, []);
  if (process.env.SHOT) {
    await page.screenshot({ path: process.env.SHOT.replace(/(\.png)?$/, '-table.png') });
    await openReady([3]);
    await page.screenshot({ path: process.env.SHOT });
  }
  await browser.close();
  console.log(failed ? failed + ' failed' : 'all passed');
  process.exit(failed ? 1 : 0);
})().catch(e => { console.log('ERROR', e); process.exit(2); });
