/*
 * PHY options in the Port Setting pages of the hardened image: the speed
 * 5G, the master/slave role and, for Auto, the speeds above 1G that a port
 * offers, and with the table the temperatures of the port's PHY chip and
 * of the switch chip. The vendor software has none of them. The data comes
 * from the
 * command swg_phy, which the request filter (src/swguard.c) answers itself.
 *
 * Loaded by port_port.html and port_portEdit.html next to the vendor
 * scripts; uses jQuery and, at call time only, the vendor helpers
 * urlParamGetVals, _resp_status_print and logoutCheck.
 *
 * The filter keeps a choice for every port that is not plain "Auto, role
 * negotiated, all speeds". For such a port it owns the role and the 10G,
 * 5G and 2.5G offers; the vendor handler gets its nearest own speed.
 */
var swgPhy = (function () {
  var OFFER_2G5 = 1, OFFER_5G = 2, OFFER_10G = 4, OFFER_ALL = 7;
  var ROLE_NAMES = ['Auto', 'Slave', 'Master'];
  var PORTS = 8;
  /* Value of the added Speed choice; the vendor handler is given 2500. */
  var SPEED_5G = '5000';
  var SPEED_5G_VENDOR = '2500';

  var dialogPorts = '';        /* physical ports selected in the dialog, "0,6" */
  var dialogDirty = false;
  var dialogAutoOffer = OFFER_ALL;  /* the boxes as they were last with Auto */

  function offerText(bits) {
    var names = [];
    if (bits & OFFER_10G) { names.push('10G'); }
    if (bits & OFFER_5G) { names.push('5G'); }
    if (bits & OFFER_2G5) { names.push('2.5G'); }
    return names.length ? names.join(' ') : 'none';
  }

  /* Role of a port: what is forced, and what the link settled on. */
  function roleText(port) {
    var text = ROLE_NAMES[port.force];
    if (port.force !== 0 && !port.en) {
      text += ', until restart';
    } else if (port.force === 0 && port.link && port.speed >= 1000) {
      text += ' (' + (port.master ? 'master' : 'slave') + ')';
    }
    return text;
  }

  /* Speeds above 1G the port offers now; the stored choice when the PHY
   * has moved away from it, as it does after failed link attempts. */
  function advText(port) {
    var text = offerText(port.adv);
    if (port.en && port.adv !== port.offer) {
      text += ' (stored: ' + offerText(port.offer) + ')';
    }
    return text;
  }

  function partnerText(port) {
    if (!port.link) { return '-'; }
    if (port.lp) { return offerText(port.lp); }
    if (port.lp1g) { return '1G at most'; }
    if (port.lp100) { return '100M at most'; }
    return 'none';
  }

  /* Temperature of the port's PHY chip; the filter gives tenths of a
   * degree, or -1 when the chip has no reading. */
  function tempText(port) {
    if (!(port.temp > 0)) { return '-'; }
    return Math.round(port.temp / 10) + ' \u00b0C';
  }

  /* Line under the table for the thermal meter of the switch chip; empty
   * when the filter has no reading (-1). */
  function socText(soc) {
    if (!(soc > 0)) { return ''; }
    return 'Switch chip (RTL9303): ' + soc + ' \u00b0C';
  }

  /* Port numbers below the count of physical ports, from "0,6,9". */
  function physicalPorts(list, portCount) {
    var parts = String(list).split(',');
    var result = [];
    var i, n;
    for (i = 0; i < parts.length; i++) {
      if (!/^[0-9]+$/.test(parts[i])) { continue; }
      n = parseInt(parts[i], 10);
      if (n < portCount && n < PORTS) { result.push(n); }
    }
    return result.join(',');
  }

  /* The offers that a fixed speed stands for; -1 for Auto, where the
   * boxes decide. */
  function speedOffer(speed) {
    if (speed === 'auto') { return -1; }
    if (speed === '10000') { return OFFER_10G; }
    if (speed === SPEED_5G) { return OFFER_5G; }
    if (speed === '2500') { return OFFER_2G5; }
    return 0;
  }

  /* What to store for a port: speed is the value of the Speed choice, role
   * 0 to 2, boxes the ticked offers. Plain Auto stores nothing. */
  function choice(speed, role, boxes) {
    var fixed = speedOffer(speed);
    var offer = fixed < 0 ? boxes : fixed;
    if (fixed < 0 && role === 0 && offer === OFFER_ALL) {
      return { en: 0, role: 0, offer: OFFER_ALL };
    }
    return { en: 1, role: role, offer: offer };
  }

  /* The Speed choice to show: the vendor's 2500M is the added 5G when the
   * stored offers say so. */
  function shownSpeed(vendorSpeed, port) {
    if (vendorSpeed === SPEED_5G_VENDOR && port.en && port.offer === OFFER_5G) { return SPEED_5G; }
    return vendorSpeed;
  }

  /* The vendor form with the added Speed choice replaced by the speed the
   * vendor handler knows. */
  function vendorForm(form) {
    return String(form).replace(/(^|&)adminSpeed=5000(?=&|$)/, '$1adminSpeed=' + SPEED_5G_VENDOR);
  }

  /* Text of the Speed cell of the table, "set (linked)": the vendor page
   * knows neither the 5G choice nor, perhaps, a link at 5G. */
  function speedCellText(text, port) {
    var match = /^\s*([^()]*?)\s*(?:\((.*)\))?\s*$/.exec(String(text));
    var set, linked;
    if (!match) { return text; }
    set = match[1];
    linked = match[2];
    if (port.en && port.offer === OFFER_5G && /^(2500M|2\.5G)$/i.test(set)) { set = '5G'; }
    if (port.link && port.speed === 5000) { linked = '5G'; }
    return set + (linked === undefined ? '' : ' (' + linked + ')');
  }

  function formBody(ports, enabled, role, offer) {
    return '_ds=1&swgPorts=' + ports + '&swgEn=' + (enabled ? 1 : 0) + '&swgRole=' + role +
           '&swgOffer=' + offer + '&_de=1';
  }

  function fetchStatus(done) {
    $.ajax({
      url: '../cgi/get.cgi?cmd=swg_phy&dummy=' + (new Date().getTime()),
      dataType: 'json',
      success: function (resp) {
        if (resp && resp.data && resp.data.ports) { done(resp.data.ports, resp.data.soc); }
      }
    });
  }

  /* Port Setting table: fill the four added columns and the line under the
   * table, correct the Speed cell. */
  function fillTable() {
    fetchStatus(function (ports, soc) {
      var line = socText(soc);
      $('#swgSoc').text(line).toggle(line !== '');
      $.each(ports, function (idx, port) {
        var cell = $('#swgSpeed_' + idx);
        if (!port.ok) { return; }
        $('#swgRole_' + idx).text(roleText(port));
        $('#swgAdv_' + idx).text(advText(port));
        $('#swgLp_' + idx).text(partnerText(port));
        $('#swgTemp_' + idx).text(tempText(port));
        if (cell.length) { cell.text(speedCellText(cell.text(), port)); }
      });
    });
  }

  function dialogSpeed() {
    return String($('input[name=adminSpeed]:checked').val());
  }

  function dialogBoxes() {
    return ($('#swgOffer10g').prop('checked') ? OFFER_10G : 0) +
           ($('#swgOffer5g').prop('checked') ? OFFER_5G : 0) +
           ($('#swgOffer2g5').prop('checked') ? OFFER_2G5 : 0);
  }

  /* The boxes follow the Speed choice: free with Auto, fixed otherwise. */
  function dialogShowBoxes() {
    var fixed = speedOffer(dialogSpeed());
    var bits = fixed < 0 ? dialogAutoOffer : fixed;
    $('#swgOffer10g').prop('checked', (bits & OFFER_10G) !== 0);
    $('#swgOffer5g').prop('checked', (bits & OFFER_5G) !== 0);
    $('#swgOffer2g5').prop('checked', (bits & OFFER_2G5) !== 0);
    $('#swgOffer10g,#swgOffer5g,#swgOffer2g5').prop('disabled', fixed >= 0);
  }

  /* Edit dialog: show the added rows with the choice of the first selected
   * port. The added Speed choice stays disabled until the state is known. */
  function initDialog() {
    dialogPorts = physicalPorts(urlParamGetVals('port'), _top.devPortNum);
    dialogDirty = false;
    dialogAutoOffer = OFFER_ALL;
    if (dialogPorts === '') { return; }
    fetchStatus(function (ports) {
      var port = ports[parseInt(dialogPorts.split(',')[0], 10)];
      var vendorSpeed = dialogSpeed();
      if (!port || !port.ok) { return; }
      if (port.en && vendorSpeed === 'auto') { dialogAutoOffer = port.offer; }
      $('#adminSpeed_' + SPEED_5G).prop('disabled', false);
      $('#adminSpeed_' + SPEED_5G + '_label').removeClass('disabled');
      if (shownSpeed(vendorSpeed, port) === SPEED_5G) {
        $('#adminSpeed_' + SPEED_5G).prop('checked', true);
      }
      $('#swgRole').val(String(port.en ? port.role : 0));
      $('#swgNow').text('Now: ' + roleText(port) + '; offers ' + advText(port) +
                        '; partner offers ' + partnerText(port));
      dialogShowBoxes();
      $('input[name=adminSpeed]').on('change', function () {
        dialogDirty = true;
        dialogShowBoxes();
      });
      $('#swgOffer10g,#swgOffer5g,#swgOffer2g5').on('change', function () {
        dialogDirty = true;
        dialogAutoOffer = dialogBoxes();
      });
      $('#swgRole').on('change', function () {
        dialogDirty = true;
      });
      $('.swgRow').show();
    });
  }

  /* Edit dialog, Apply: save the choice when it was changed, before the
   * vendor form is sent. Returns false when the dialog must stay open. */
  function saveDialog() {
    var saved = false;
    var answer = null;
    var wanted;
    if (!dialogDirty || dialogPorts === '') { return true; }
    wanted = choice(dialogSpeed(), parseInt($('#swgRole').val(), 10), dialogBoxes());
    $.ajax({
      type: 'POST',
      url: '../cgi/set.cgi?cmd=swg_phy&dummy=' + (new Date().getTime()),
      data: formBody(dialogPorts, wanted.en, wanted.role, wanted.offer),
      processData: false,
      contentType: 'application/x-www-form-urlencoded',
      dataType: 'json',
      async: false,
      success: function (resp) {
        answer = resp;
        saved = !!resp && resp.status === 'ok';
      }
    });
    if (saved) {
      dialogDirty = false;
      return true;
    }
    if (answer && answer.logout) {
      logoutCheck(answer, top);
    } else if (answer && answer.status === 'error') {
      _resp_status_print(answer, true);
    } else {
      alert('The PHY options were not saved.');
    }
    return false;
  }

  return {
    offerText: offerText,
    roleText: roleText,
    advText: advText,
    partnerText: partnerText,
    tempText: tempText,
    socText: socText,
    physicalPorts: physicalPorts,
    speedOffer: speedOffer,
    choice: choice,
    shownSpeed: shownSpeed,
    vendorForm: vendorForm,
    speedCellText: speedCellText,
    formBody: formBody,
    fillTable: fillTable,
    initDialog: initDialog,
    saveDialog: saveDialog
  };
}());
