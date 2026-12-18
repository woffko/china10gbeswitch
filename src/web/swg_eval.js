/*
 * Hardened image: texts as values, without eval().
 *
 * The device sends texts such as lang('port','lblSpeed'), and the pages name
 * their URLs and language strings as text. The vendor code ran every such
 * text through eval(), and with it whatever a neighbour had put into an LLDP
 * frame. swgValue() reads the few forms that occur and runs nothing; any
 * other text comes back as plain text, safe to put into a page.
 *
 * tools/build_hardened.py puts this file in place of the vendor's str2var()
 * in utility.js and login.js. show() in utility.js is replaced as well, and
 * styling.js calls swgCall() for the Enter key.
 */
function swgEscape(text) {
  return String(text).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

/* The value behind a name with dots, looked up from the window; undefined
 * when a part of the name does not exist. */
function swgName(name) {
  var parts = name.split('.');
  var value = window;
  var i;
  for (i = 0; i < parts.length; i++) {
    if (value === null || value === undefined) { return undefined; }
    value = value[parts[i]];
  }
  return value;
}

/* The values of "1,'two',3": numbers, and quoted texts made safe for a page.
 * null when the text holds anything else. */
function swgList(text) {
  var rest = String(text).replace(/^\s+|\s+$/g, '');
  var values = [];
  var m;
  if (rest === '') { return values; }
  for (;;) {
    m = /^(?:(-?[0-9]+(?:\.[0-9]+)?)|'([^'\\]*)'|"([^"\\]*)")\s*(,\s*)?/.exec(rest);
    if (!m) { return null; }
    if (m[1] !== undefined && m[1] !== '') {
      values.push(Number(m[1]));
    } else {
      values.push(swgEscape(rest.charAt(0) === "'" ? m[2] : m[3]));
    }
    rest = rest.substr(m[0].length);
    if (m[4] === undefined || m[4] === '') { return rest === '' ? values : null; }
    if (rest === '') { return null; }
  }
}

/* The language string that lang('category','item') or
 * lang('category','item',[values]) stands for, with the values put in.
 * null when the text is not of that form or names no string. Unlike the
 * vendor's lang() it never opens a message box. */
function swgLang(text) {
  var m, message, values, i;
  if (typeof text !== 'string') { return null; }
  m = /^lang\(\s*(['"])([0-9A-Za-z_]+)\1\s*,\s*(['"])([0-9A-Za-z_]+)\3\s*(?:,\s*\[(.*)\]\s*)?\)$/
    .exec(text);
  if (!m) { return null; }
  message = swgName('_top.defLang.lang_' + m[2] + '.' + m[4]);
  if (typeof message !== 'string') { return null; }
  values = (m[5] === undefined) ? [] : swgList(m[5]);
  if (values === null) { return null; }
  for (i = 0; i < values.length; i++) {
    message = message.replace('$' + (i + 1), swgConstant(values[i]));
  }
  return message;
}

/* A replacement for String.replace that is taken as it is. */
function swgConstant(value) {
  return function () { return String(value); };
}

/* Run "frame.name()", the form in which the pages keep the action of the
 * Enter key. The text comes from the pages, never from the device. */
function swgCall(text) {
  var m = /^([A-Za-z_$][0-9A-Za-z_$]*(?:\.[A-Za-z_$][0-9A-Za-z_$]*)*)\.([A-Za-z_$][0-9A-Za-z_$]*)\(\)$/
    .exec(String(text));
  var owner;
  if (!m) { return undefined; }
  owner = swgName(m[1]);
  if (owner === null || owner === undefined || typeof owner[m[2]] !== 'function') {
    return undefined;
  }
  return owner[m[2]]();
}

function swgValue(text) {
  var s = String(text);
  var value, m;
  if (s === 'true') { return true; }
  if (s === 'false') { return false; }
  if (s === 'null') { return null; }
  /* The two kinds of names the pages ask for: _top.url_get_x and
   * _top.defLang.lang_port.lblSpeed. */
  if (/^_top\.(url_[0-9A-Za-z_]+|defLang(\.[A-Za-z_$][0-9A-Za-z_$]*)+)$/.test(s)) {
    return swgName(s);
  }
  value = swgLang(s);
  if (value !== null) { return value; }
  m = /^'([^'\\]*)'$/.exec(s) || /^"([^"\\]*)"$/.exec(s);
  if (m) { return swgEscape(m[1]); }
  if (/^-?[0-9]+(\.[0-9]+)?$/.test(s)) { return Number(s); }
  return swgEscape(s);
}

function str2var(str){if(IsUndefOrNull(str)||('' == str)){return '';}return swgValue(str);}
