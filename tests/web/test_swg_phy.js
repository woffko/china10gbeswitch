/*
 * Checks of the text and form functions of src/web/swg_phy.js, without a
 * browser:   node tests/web/test_swg_phy.js
 */
const fs = require('fs');
const path = require('path');
const source = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'web', 'swg_phy.js'), 'utf8');
const swgPhy = new Function(source + '; return swgPhy;')();

let failed = 0;
let count = 0;
function eq(got, want, name) {
  count++;
  if (JSON.stringify(got) !== JSON.stringify(want)) {
    failed++;
    console.log('FAIL', name, JSON.stringify(got), JSON.stringify(want));
  }
}
const base = { en: 0, role: 0, offer: 7, ok: 1, link: 1, speed: 10000, master: 0, force: 0,
               adv: 7, lp: 7, lp1g: 1, lp100: 1 };
const port = changes => Object.assign({}, base, changes);

eq(swgPhy.offerText(7), '10G 5G 2.5G', 'offer: all');
eq(swgPhy.offerText(2), '5G', 'offer: 5G');
eq(swgPhy.offerText(5), '10G 2.5G', 'offer: 10G and 2.5G');
eq(swgPhy.offerText(0), 'none', 'offer: none');

eq(swgPhy.roleText(port({})), 'Auto (slave)', 'role: automatic, slave');
eq(swgPhy.roleText(port({ master: 1 })), 'Auto (master)', 'role: automatic, master');
eq(swgPhy.roleText(port({ link: 0 })), 'Auto', 'role: no link');
eq(swgPhy.roleText(port({ speed: 100 })), 'Auto', 'role: 100M has no roles');
eq(swgPhy.roleText(port({ force: 1 })), 'Slave, until restart', 'role: forced, not stored');
eq(swgPhy.roleText(port({ force: 1, en: 1, role: 1 })), 'Slave', 'role: stored slave');
eq(swgPhy.roleText(port({ force: 2, en: 1, role: 2, master: 1 })), 'Master', 'role: stored master');
eq(swgPhy.roleText(port({ en: 1, role: 0 })), 'Auto (slave)', 'role: stored automatic');

eq(swgPhy.advText(port({})), '10G 5G 2.5G', 'offers: default');
eq(swgPhy.advText(port({ adv: 5 })), '10G 2.5G', 'offers: no override, 5G lost');
eq(swgPhy.advText(port({ en: 1, adv: 0 })), 'none (stored: 10G 5G 2.5G)', 'offers: PHY stepped down');
eq(swgPhy.advText(port({ en: 1, offer: 2, adv: 2 })), '5G', 'offers: as stored');

eq(swgPhy.partnerText(port({})), '10G 5G 2.5G', 'partner: all');
eq(swgPhy.partnerText(port({ lp: 4 })), '10G', 'partner: 10G only');
eq(swgPhy.partnerText(port({ lp: 0 })), '1G at most', 'partner: 1G');
eq(swgPhy.partnerText(port({ lp: 0, lp1g: 0 })), '100M at most', 'partner: 100M');
eq(swgPhy.partnerText(port({ lp: 0, lp1g: 0, lp100: 0 })), 'none', 'partner: nothing');
eq(swgPhy.partnerText(port({ link: 0 })), '-', 'partner: no link');

eq(swgPhy.tempText(port({ temp: 783 })), '78 \u00b0C', 'temperature: rounded down');
eq(swgPhy.tempText(port({ temp: 785 })), '79 \u00b0C', 'temperature: rounded up');
eq(swgPhy.tempText(port({ temp: 1220 })), '122 \u00b0C', 'temperature: three digits');
eq(swgPhy.tempText(port({ temp: 4 })), '0 \u00b0C', 'temperature: below half a degree');
eq(swgPhy.tempText(port({ temp: -1 })), '-', 'temperature: no reading');
eq(swgPhy.tempText(port({ temp: 0 })), '-', 'temperature: zero is no reading');
eq(swgPhy.tempText(port({})), '-', 'temperature: field absent');

eq(swgPhy.socText(57), 'Switch chip (RTL9303): 57 \u00b0C', 'switch chip: reading');
eq(swgPhy.socText(127), 'Switch chip (RTL9303): 127 \u00b0C', 'switch chip: highest');
eq(swgPhy.socText(-1), '', 'switch chip: no reading');
eq(swgPhy.socText(0), '', 'switch chip: zero is no reading');
eq(swgPhy.socText(undefined), '', 'switch chip: field absent');

eq(swgPhy.physicalPorts('0,6', 8), '0,6', 'ports: two');
eq(swgPhy.physicalPorts('6,8,9', 8), '6', 'ports: LAG entries dropped');
eq(swgPhy.physicalPorts('8', 8), '', 'ports: LAG only');
eq(swgPhy.physicalPorts('', 8), '', 'ports: empty');
eq(swgPhy.physicalPorts('1,x,-2,3', 8), '1,3', 'ports: junk dropped');
eq(swgPhy.physicalPorts('0,9', 24), '0', 'ports: never past the eight PHYs');

eq(swgPhy.speedOffer('auto'), -1, 'speed: Auto leaves the offers to the boxes');
eq([swgPhy.speedOffer('10000'), swgPhy.speedOffer('5000'), swgPhy.speedOffer('2500')], [4, 2, 1], 'speed: fixed above 1G');
eq([swgPhy.speedOffer('1000'), swgPhy.speedOffer('100'), swgPhy.speedOffer('10'), swgPhy.speedOffer('undefined')],
   [0, 0, 0, 0], 'speed: 1G and below offer nothing above 1G');

eq(swgPhy.choice('auto', 0, 7), { en: 0, role: 0, offer: 7 }, 'choice: plain Auto stores nothing');
eq(swgPhy.choice('auto', 1, 7), { en: 1, role: 1, offer: 7 }, 'choice: Auto as slave');
eq(swgPhy.choice('auto', 0, 3), { en: 1, role: 0, offer: 3 }, 'choice: Auto without 10G');
eq(swgPhy.choice('auto', 0, 0), { en: 1, role: 0, offer: 0 }, 'choice: Auto with nothing above 1G');
eq(swgPhy.choice('5000', 0, 7), { en: 1, role: 0, offer: 2 }, 'choice: 5G ignores the boxes');
eq(swgPhy.choice('5000', 2, 0), { en: 1, role: 2, offer: 2 }, 'choice: 5G as master');
eq(swgPhy.choice('10000', 1, 7), { en: 1, role: 1, offer: 4 }, 'choice: 10G as slave');
eq(swgPhy.choice('2500', 0, 7), { en: 1, role: 0, offer: 1 }, 'choice: 2500M alone');
eq(swgPhy.choice('1000', 0, 7), { en: 1, role: 0, offer: 0 }, 'choice: 1000M offers nothing above');

eq(swgPhy.shownSpeed('2500', port({ en: 1, offer: 2 })), '5000', 'shown: stored 5G');
eq(swgPhy.shownSpeed('2500', port({ en: 1, offer: 1 })), '2500', 'shown: stored 2500M');
eq(swgPhy.shownSpeed('2500', port({ en: 0, offer: 7 })), '2500', 'shown: nothing stored');
eq(swgPhy.shownSpeed('auto', port({ en: 1, offer: 2 })), 'auto', 'shown: Auto with 5G as the only box');
eq(swgPhy.shownSpeed('10000', port({ en: 1, offer: 2 })), '10000', 'shown: stock speed changed elsewhere');

eq(swgPhy.vendorForm('_ds=1&portList=TE1&adminSpeed=5000&adminDuplex=auto&_de=1'),
   '_ds=1&portList=TE1&adminSpeed=2500&adminDuplex=auto&_de=1', 'vendor form: 5G becomes 2500');
eq(swgPhy.vendorForm('adminSpeed=5000'), 'adminSpeed=2500', 'vendor form: only pair');
eq(swgPhy.vendorForm('_ds=1&adminSpeed=10000&_de=1'), '_ds=1&adminSpeed=10000&_de=1', 'vendor form: other speed');
eq(swgPhy.vendorForm('_ds=1&descp=adminSpeed%3D5000&xadminSpeed=5000&adminSpeed=50000&_de=1'),
   '_ds=1&descp=adminSpeed%3D5000&xadminSpeed=5000&adminSpeed=50000&_de=1', 'vendor form: look-alikes stay');

eq(swgPhy.speedCellText('Auto (10G)', port({})), 'Auto (10G)', 'cell: plain');
eq(swgPhy.speedCellText('Auto', port({ link: 0 })), 'Auto', 'cell: no link');
eq(swgPhy.speedCellText('2500M (2500M)', port({ en: 1, offer: 1, speed: 2500 })), '2500M (2500M)', 'cell: 2500M');
eq(swgPhy.speedCellText('2500M (5G)', port({ en: 1, offer: 2, speed: 5000 })), '5G (5G)', 'cell: 5G set and linked');
eq(swgPhy.speedCellText('2500M', port({ en: 1, offer: 2, speed: 5000 })), '5G (5G)', 'cell: stock page has no text for the link');
eq(swgPhy.speedCellText('2500M ()', port({ en: 1, offer: 2, speed: 5000 })), '5G (5G)', 'cell: empty text for the link');
eq(swgPhy.speedCellText('2500M (1000M)', port({ en: 1, offer: 2, speed: 1000 })), '5G (1000M)', 'cell: 5G set, linked lower');
eq(swgPhy.speedCellText('2500M', port({ en: 1, offer: 2, link: 0 })), '5G', 'cell: 5G set, no link');
eq(swgPhy.speedCellText('Auto (2500M)', port({ en: 1, offer: 2, speed: 5000 })), 'Auto (5G)', 'cell: Auto capped at 5G');
eq(swgPhy.speedCellText('2500M (2500M)', port({ en: 0, speed: 2500 })), '2500M (2500M)', 'cell: nothing stored');

eq(swgPhy.formBody('0,6', true, '1', 7), '_ds=1&swgPorts=0,6&swgEn=1&swgRole=1&swgOffer=7&_de=1', 'form: on');
eq(swgPhy.formBody('6', false, '0', 0), '_ds=1&swgPorts=6&swgEn=0&swgRole=0&swgOffer=0&_de=1', 'form: off');

console.log(failed ? failed + ' of ' + count + ' failed' : count + ' checks passed');
process.exit(failed ? 1 : 0);
