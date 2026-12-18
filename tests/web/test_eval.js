/*
 * Browser test of the page scripts without eval() and of the pages that
 * show text from outside (LLDP and UDLD neighbours, the log, DNS names).
 *
 *   python3 mock.py WEBROOT 18473 &         /home/web of the built image
 *   python3 mock.py STOCK_WEBROOT 18474 &   /home/web of the vendor image
 *   PLAYWRIGHT_CORE=/path/node_modules/playwright-core CHROME=/path/chrome-headless-shell \
 *   BASE=http://127.0.0.1:18473 STOCK_BASE=http://127.0.0.1:18474 node test_eval.js
 *
 * The vendor image is the yardstick twice. Every text the vendor code could
 * make sense of must give the same value in the new code, and every hostile
 * text must do its harm in the vendor pages, which proves that the test
 * would see it in the new ones.
 */
const { chromium } = require(process.env.PLAYWRIGHT_CORE || 'playwright-core');
const http = require('http');
const BASE = process.env.BASE;
const STOCK = process.env.STOCK_BASE;

let failed = 0;
function check(name, got, want) {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) { failed++; }
  console.log((ok ? 'PASS ' : 'FAIL ') + name + (ok ? '' : '\n   got  ' + JSON.stringify(got) + '\n   want ' + JSON.stringify(want)));
}
function request(base, path, body) {
  return new Promise((resolve, reject) => {
    const req = http.request(base + path, { method: body === undefined ? 'GET' : 'POST' }, res => {
      const parts = [];
      res.on('data', d => parts.push(d));
      res.on('end', () => resolve(Buffer.concat(parts)));
    });
    req.on('error', reject);
    req.end(body);
  });
}
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

/* Markup that runs a script when a page takes it as markup, and a text
 * that runs one when a page hands it to eval() (and then is a language
 * text like any other, so that the vendor page goes on). Both leave their
 * name. */
const mark = name => "top.pwned=(top.pwned||'')+'" + name + ";'";
const asMarkup = name => '\'"><img src=x onerror=' + mark(name) + '>';
const asCode = name => 'lang((' + mark(name) + ",'common'),'lblNA')";

/* What the mock switch answers, by page; "shown" lists the names whose
 * script runs in the vendor page. */
function hostilePages() {
  const pages = [];
  function page(path, command, markup, code, build) {
    const data = {};
    const fields = {};
    markup.forEach(n => { fields[n] = asMarkup(n); });
    code.forEach(n => { fields[n] = asCode(n); });
    build(data, fields);
    pages.push({ path, command, answer: { data }, shown: markup.concat(code).sort() });
  }
  page('html/discovery_lldp_neighborInfo.html', 'lldp_neighbor',
    ['localPort', 'chassisId', 'portId', 'sysName', 'ttl'], ['chassisType', 'portIdType'],
    (data, f) => { data.neighbors = [Object.assign({ index: 1 }, f)]; });
  const detailPlain = ['localPort', 'chassisId', 'portId', 'portDescp', 'sysName', 'sysDescp', 'pvid',
    'vlanName', 'aggPortId', 'pwrPair', 'hwVer', 'civic', 'coordinate', 'ecs'];
  const detailShown = ['chassisType', 'portIdType', 'aggCap', 'aggStatus', 'allocatePwrVal', 'assetId',
    'devCls', 'dot3DevType', 'dot3PwrPri', 'dot3PwrSrc', 'fwVer', 'manufName', 'maxFrmSize', 'modelName',
    'negoEnbl', 'negoSupport', 'operMauType', 'poeDevType', 'poePwrPri', 'poePwrSrc', 'poePwrVal',
    'pwrCap', 'pwrClass', 'pwrPortClass', 'pwrState', 'pwrSupport', 'requestPwrVal', 'sn', 'swVer'];
  page('html/discovery_lldp_neighborDetail.html?port=TE1', 'lldp_neighborDetail',
    detailPlain.concat(['addr', 'intfNum', 'vid', 'pri', 'dscp']),
    detailShown.concat(['addrType', 'intfType', 'app', 'vlanType', 'supportCap', 'enableCap',
      'capSupport', 'currCap', 'negoAdvertise']),
    (data, f) => {
      detailPlain.concat(detailShown).forEach(n => { data[n] = f[n]; });
      data.addrs = [{ addrType: f.addrType, addr: f.addr, intfType: f.intfType, intfNum: f.intfNum }];
      data.policies = [{ app: f.app, vid: f.vid, vlanType: f.vlanType, pri: f.pri, dscp: f.dscp }];
      data.supportCap = [{ cap: f.supportCap }];
      data.enableCap = [{ cap: f.enableCap }];
      data.capSupport = [{ cap: f.capSupport }];
      data.currCap = [{ cap: f.currCap }];
      data.negoAdvertise = [{ ability: f.negoAdvertise }];
    });
  page('html/diag_udld_neighbor.html', 'udld_neighbor',
    ['exptime', 'devId', 'devName', 'portId', 'msgInterval', 'timeoutInterval'], [],
    (data, f) => { data.neighbors = [Object.assign({ curneiState: 0 }, f)]; });
  page('html/network_dnsHosts.html', 'sys_dnsHosts',
    ['hostname', 'ip', 'dynHostname', 'dynIp', 'total', 'elapsed'], [],
    (data, f) => {
      data.hosts = [{ hostname: f.hostname, ip: f.ip }];
      data.dhosts = [{ hostname: f.dynHostname, ip: f.dynIp, total: f.total, elapsed: f.elapsed, type: '0' }];
    });
  page('html/status_syslog.html', 'log_syslog', ['idx', 'time', 'sev', 'desc'], [],
    (data, f) => { data.logs = [f]; });
  return pages;
}

/* Load one page in the frame of shim.html and report which scripts of the
 * answer ran, and how many of its texts stand in the page as plain text. */
async function showPage(browser, base, spec) {
  const page = await browser.newPage({ viewport: { width: 1500, height: 1000 } });
  const errors = [];
  page.on('pageerror', e => errors.push(String(e)));
  page.on('dialog', d => d.dismiss());
  await request(base, '/__ctl?reset=1');
  await request(base, '/__data?cmd=' + spec.command, JSON.stringify(spec.answer));
  await page.goto(base + '/shim.html');
  await page.evaluate(path => { document.getElementById('mainFrame').src = path; }, spec.path);
  const name = spec.path.split('/').pop().split('?')[0];
  const rendered = await page.waitForFunction(n => {
    const f = Array.from(window.frames).find(w => w.location.href.includes(n));
    return f && f.document.getElementById('setform');
  }, name, { timeout: 8000 }).then(() => true, () => false);
  if (!rendered) {
    await page.close();
    return { ran: ['the page did not render'], errors };
  }
  await sleep(500);
  const frame = page.frames().find(f => f.url().includes(name));
  const texts = [];
  (function collect(value) {
    if (typeof value === 'string') { texts.push(value); }
    else if (value && typeof value === 'object') { Object.keys(value).forEach(k => collect(value[k])); }
  }(spec.answer));
  const result = await frame.evaluate(wanted => {
    const text = document.body.textContent.replace(/ /g, ' ');
    return {
      ran: (top.pwned || '').split(';').filter((n, i, all) => n && all.indexOf(n) === i).sort(),
      images: document.querySelectorAll('img[src="x"]').length,
      asText: wanted.filter(t => text.indexOf(t) !== -1).length
    };
  }, texts);
  result.texts = texts.length;
  result.errors = errors;
  await page.close();
  return result;
}

(async () => {
  const browser = await chromium.launch({ executablePath: process.env.CHROME || undefined });
  const page = await browser.newPage({ viewport: { width: 1500, height: 1000 } });
  const errors = [];
  let dialogs = 0;
  page.on('pageerror', e => errors.push(String(e)));
  page.on('dialog', d => { dialogs++; d.dismiss(); });
  await request(BASE, '/__ctl?reset=1');
  await page.goto(BASE + '/shim.html');
  await page.waitForFunction(() => {
    const f = Array.from(window.frames).find(w => w.location.href.includes('port_port.html'));
    return f && f.document.getElementById('selEntry_0');
  });

  /* ---- 1. the same values as the vendor code ------------------------- */
  const stockUtility = (await request(STOCK, '/js/utility.js')).toString('latin1');
  const stockStr2var = /function str2var\(str\)\{.*\}/.exec(stockUtility)[0];
  const stockShow = stockUtility.slice(stockUtility.indexOf('function show(txt)'),
    stockUtility.indexOf('function helplink'));
  check('the vendor code is the one with eval()', [/eval\(/.test(stockStr2var), /str2var\(txt\)/.test(stockShow)], [true, true]);
  check('the page under test has no eval() in these functions',
    await page.evaluate(() => [/\beval\(/.test(String(str2var)), /\beval\(/.test(String(show)),
      /\beval\(/.test(String(swgValue)), /\beval\(/.test(String(swgCall))]), [false, false, false, false]);
  await page.addScriptTag({ content: stockStr2var.replace('function str2var', 'function stockStr2var') + '\n' +
    stockShow.replace('function show', 'function stockShow').replace('str2var(txt)', 'stockStr2var(txt)') });

  const deviceTexts = new Set();
  const itemNames = new Set();
  for (const program of ['/cgi/get.cgi', '/cgi/set.cgi', '/cgi/login.cgi']) {
    const binary = (await request(STOCK, '/__file' + program)).toString('latin1');
    check('program file read: ' + program, binary.slice(1, 4), 'ELF');
    for (const m of binary.matchAll(/lang\('[^'()%]*','[^'()%]*'(?:,\[[^\]%]*\])?\)/g)) { deviceTexts.add(m[0]); }
    /* The programs also put a text together from a category and a name. */
    for (const m of binary.matchAll(/(?<![A-Za-z0-9_])((?:lbl|err|msg|txt|btn|tit|tip)[A-Z][A-Za-z0-9_]{2,60})\0/g)) { itemNames.add(m[1]); }
  }
  /* Texts that the programs build at run time, and the forms the pages use. */
  ["lang('stp','txtDayHrMinSecArg',[0,2,13,5])", "lang('sys','txtSysUptimeArg',[12,3,45,6])",
    "lang('common','txtArg',[7])", "lang('common','txtArg',[-7])", "lang('lldp','lblWatts',[15,4])",
    "lang('lldp','lblWatts',[4,'A'])", 'lang("login", "errLoginUserInvalid")',
    "lang('udld', 'lblUdldBiState_4')", "lang( 'common' , 'lblNA' )",
    "lang('diag','lblCopperMismatch')", "lang('diag','lblCopperNormal')"].forEach(t => deviceTexts.add(t));
  check('texts found in the vendor programs', [deviceTexts.size >= 60, itemNames.size >= 150], [true, true]);
  console.log('     ' + deviceTexts.size + ' texts, ' + itemNames.size + ' names');

  /* Every name of a text in the programs has an entry in some category of
   * the table. What is left are names of data fields, not of texts. */
  const nameless = await page.evaluate(names => {
    const known = {};
    Object.keys(_top.defLang).forEach(category => {
      const items = _top.defLang[category];
      if (category.indexOf('lang_') === 0 && typeof items === 'object' && items !== null) {
        Object.keys(items).forEach(item => { known[item] = true; });
      }
    });
    return names.filter(name => !known[name]).sort();
  }, Array.from(itemNames));
  check('names in the vendor programs without an entry in the language table', nameless,
    ['errDisable', 'errDisableStatus', 'errMsgs', 'msgInterval', 'msgTime', 'msgType']);
  /* The four the vendor tables lack: its pages open a message box and show
   * "undefined" for them. */
  const stockTable = (await request(STOCK, '/lang/defLang_en.js')).toString('latin1');
  check('the vendor table lacks them (control)',
    ['lblCopperMismatch:', 'lblManual:', 'errInavlidOldPassword:'].map(n => stockTable.indexOf(n)), [-1, -1, -1]);
  check('texts the vendor tables lacked',
    await page.evaluate(() => ["lang('diag','lblCopperMismatch')", "lang('lldp','lblAuto')", "lang('lldp','lblManual')",
      "lang('sys','errInavlidOldPassword')"].map(t => show(t))),
    ['Impedance Mismatch', 'Auto', 'Manual', 'The old password is not correct.']);

  const same = await page.evaluate(texts => {
    const out = { checked: 0, differ: [], noItem: [], oddNames: 0, withArgs: 0, urls: 0 };
    const render = html => { const d = document.createElement('div'); d.innerHTML = String(html); return d.textContent; };
    function value(fn, text) { try { return fn(text); } catch (e) { return 'throws ' + e.name; } }
    /* A text that names no language item: the vendor code opens a message
     * box and gives undefined, the new code gives the text itself. */
    function noItem(a, b, text) {
      if (a !== undefined || render(b) !== text) { return false; }
      if (out.noItem.indexOf(text) === -1) { out.noItem.push(text); }
      return true;
    }
    function both(text) {
      const a = value(stockStr2var, text);
      const b = value(str2var, text);
      out.checked++;
      if (a !== b && !noItem(a, b, text) && out.differ.length < 12) {
        out.differ.push(['str2var', text, String(a), String(b)]);
      }
    }
    function shown(text) {
      const a = value(stockShow, text);
      const b = value(show, text);
      out.checked++;
      if (render(a) !== render(b) && !noItem(a, b, text) && out.differ.length < 12) {
        out.differ.push(['show', text, render(a), render(b)]);
      }
    }
    texts.forEach(t => { both(t); shown(t); });
    Object.keys(_top.defLang).forEach(category => {
      const items = _top.defLang[category];
      if (category.indexOf('lang_') !== 0 || typeof items !== 'object' || items === null) { return; }
      Object.keys(items).forEach(item => {
        if (typeof items[item] !== 'string') { return; }
        if (!/^[A-Za-z_$][0-9A-Za-z_$]*$/.test(item)) { out.oddNames++; return; }
        const name = category.slice(5);
        both('_top.defLang.' + category + '.' + item);
        both("lang('" + name + "','" + item + "')");
        shown("lang('" + name + "','" + item + "')");
        let places = 0;
        while (items[item].indexOf('$' + (places + 1)) !== -1) { places++; }
        if (places > 0) {
          const numbers = [];
          const words = [];
          for (let i = 1; i <= places; i++) { numbers.push(i * 11); words.push("'w" + i + "'"); }
          out.withArgs++;
          both("lang('" + name + "','" + item + "',[" + numbers.join(',') + '])');
          both("lang('" + name + "','" + item + "',[" + words.join(',') + '])');
        }
      });
    });
    Object.keys(window).forEach(name => {
      if (name.indexOf('url_') === 0) { out.urls++; both('_top.' + name); }
    });
    ['7', '12', '-3', '1.5', "'None'", '"Receiver"', "''", 'true', 'false', 'null'].forEach(both);
    [7, 0, 1.5, '', null, undefined].forEach(both);
    ['plain text', 'a b  c', 'a<b>&c', '5 > 3 & 2 < 4', 'TE1', '00:11:22:33:44:55', ''].forEach(shown);
    return out;
  }, Array.from(deviceTexts));
  check('texts that give another value than in the vendor code', same.differ, []);
  check('texts of the vendor programs that name no language item', same.noItem, []);
  check('language items with a name that is no identifier', same.oddNames, 0);
  check('enough texts compared', [same.checked > 5000, same.withArgs > 20, same.urls > 400], [true, true, true]);
  console.log('     ' + same.checked + ' comparisons, ' + same.withArgs + ' texts with values, ' + same.urls + ' addresses');
  const quiet = dialogs;

  /* ---- 2. hostile texts do nothing ------------------------------------ */
  const hostile = [
    "lang((top.pwned='a'))", "lang('common','lblNA');top.pwned='b'", "lang('common','lblNA',[top.pwned='c'])",
    "lang('common','txtArg',[(function(){top.pwned='d'})()])", "top.pwned='e'", "(top.pwned='f')",
    "_top.pwned='g'", "_top.eval('top.pwned=1')", "_top.document.cookie", "_top.location.href='about:blank'",
    "'a' + (top.pwned='i')", "lang('common'+(top.pwned='j'),'lblNA')", "lang('common','lblNA')//",
    "lang('common','txtArg',[lang((top.pwned='k'))])", "swgTestFrame.apply()", "window.swgTestFrame.apply()",
    '<img src=x onerror="top.pwned=\'m\'">', '<script>top.pwned="n"</script>', "lang('common','lblNA'",
    "lang('common','txtArg',[7]) + (top.pwned='o')", "lang('common','no such item')", "lang('__proto__','constructor')",
    "_top.defLang.constructor.constructor('top.pwned=1')()", '_top.url_', '_top.defLang'
  ];
  const harm = await page.evaluate(async texts => {
    window.swgTestFrame = { calls: 0, apply: function () { this.calls++; } };
    const box = document.createElement('div');
    document.body.appendChild(box);
    const out = { notText: [], kinds: {} };
    texts.forEach(t => {
      [str2var(t), show(t)].forEach(v => {
        out.kinds[typeof v] = 1;
        const cell = document.createElement('div');
        cell.innerHTML = String(v);
        box.appendChild(cell);
        if (cell.children.length !== 0 || cell.textContent.replace(/ /g, ' ') !== t) { out.notText.push(t); }
      });
    });
    out.argument = str2var("lang('common','txtArg',['<img src=x onerror=top.pwned=1>'])");
    box.insertAdjacentHTML('beforeend', '<div>' + out.argument + '</div>');
    out.called = [swgCall("top.pwned='p'"), swgCall('alert(1)'), swgCall("swgTestFrame.apply(top.pwned='q')"),
      swgCall('swgTestFrame.calls()'), swgCall('swgTestFrame.missing()'), swgCall('nobody.apply()')];
    await new Promise(resolve => setTimeout(resolve, 400));
    out.pwned = top.pwned;
    out.calls = window.swgTestFrame.calls;
    out.images = box.querySelectorAll('img').length;
    return out;
  }, hostile);
  /* "_top.url_" and "_top.defLang" are names, of nothing and of the table. */
  check('hostile texts that came back as anything but their own text',
    harm.notText.filter(t => t !== '_top.url_' && t !== '_top.defLang'), []);
  check('a value of a language text is put in as text', harm.argument, '&lt;img src=x onerror=top.pwned=1&gt;');
  check('nothing ran, nothing was called, no element was made',
    [harm.pwned === undefined, harm.calls, harm.images, harm.called], [true, 0, 0, [null, null, null, null, null, null]]);
  check('no message box opened by the new code', dialogs, quiet);
  check('the same text runs in the vendor code', await page.evaluate(() => {
    try { stockShow("lang((top.pwnedStock='x'))"); } catch (e) { /* the vendor lang() fails after the harm is done */ }
    return top.pwnedStock;
  }), 'x');

  /* ---- 3. the Enter key ------------------------------------------------ */
  check('Enter runs the function the page named', await page.evaluate(() => {
    window.swgTestFrame.calls = 0;
    EnterKeyEvent('apply', 'swgTestFrame');
    $(document).trigger($.Event('keypress', { keyCode: 13 }));
    $(document).trigger($.Event('keypress', { keyCode: 65 }));
    return window.swgTestFrame.calls;
  }), 1);
  const main = page.frames().find(f => f.url().includes('port_port.html'));
  await main.locator('#selEntry_0').check();
  await main.locator('#selEntry_0').focus();
  await page.keyboard.press('Enter');
  await page.waitForFunction(() => Array.from(window.frames).some(w =>
    Array.from(w.frames).some(d => d.location.href.includes('port_portEdit.html') && d.document.getElementById('btnApply'))));
  check('Enter in the Port Setting page opens the edit dialog', true, true);
  check('no script error so far', errors, []);
  await page.close();

  /* ---- 4. pages that show text from outside --------------------------- */
  for (const spec of hostilePages()) {
    const name = spec.path.split('/').pop().split('?')[0];
    const now = await showPage(browser, BASE, spec);
    const before = await showPage(browser, STOCK, spec);
    check(name + ': no script of the answer ran, every text is shown as text',
      [now.ran, now.images, now.asText], [[], 0, now.texts]);
    /* The neighbour detail dialog calls a table plugin that it does not
     * load, in the vendor image as well. */
    check(name + ': no script error that the vendor page does not have',
      now.errors.filter(e => before.errors.indexOf(e) === -1), []);
    check(name + ': the vendor page runs every one of them', before.ran, spec.shown);
  }

  /* ---- 5. the login page keeps no password ---------------------------- */
  async function login(base) {
    const context = await browser.newContext();
    await context.addCookies([{ name: 'password', value: 'hunter2', url: base + '/login.html' },
      { name: 'username', value: 'operator', url: base + '/login.html' }]);
    const p = await context.newPage();
    p.on('dialog', d => d.dismiss());
    await p.goto(base + '/login.html');
    await p.waitForFunction(() => document.getElementById('btnLogin') && document.getElementById('username').value !== '');
    const first = await p.evaluate(() => ({
      user: document.getElementById('username').value, password: document.getElementById('password').value,
      box: document.getElementById('save_pass').offsetParent !== null,
      nameBox: document.getElementById('save_name').offsetParent !== null
    }));
    await p.fill('#password', 'correct horse');
    await p.evaluate(() => { const b = document.getElementById('save_pass'); b.checked = true; });
    await p.click('#btnLogin').catch(() => {});
    await sleep(300);
    const cookies = (await context.cookies(base + '/login.html')).filter(c => c.name === 'password').map(c => c.value);
    await context.close();
    return { first, cookies };
  }
  const mine = await login(BASE);
  check('login page: an old password cookie is not used and is gone, the box is hidden, the user name stays',
    mine.first, { user: 'operator', password: '', box: false, nameBox: true });
  check('login page: no password cookie after a login, even with the hidden box ticked', mine.cookies, []);
  const theirs = await login(STOCK);
  check('the vendor login page fills the password in from the cookie and stores what was typed',
    [theirs.first.password, theirs.first.box, theirs.cookies], ['hunter2', true, ['correct horse']]);

  await browser.close();
  console.log(failed ? 'RESULT: ' + failed + ' FAILED' : 'RESULT: all pass');
  process.exit(failed ? 1 : 0);
})().catch(e => { console.error(e); process.exit(2); });
