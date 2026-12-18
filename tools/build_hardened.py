#!/usr/bin/env python3
"""Build the hardened variant of the vendor image 3.5.0.10 for the GS9303-8.

Input is the vendor image; nothing else from the vendor is needed. The
script unpacks it, makes the changes listed below, packs it again with
tools/repack.py and writes

    OUT/system-firmware-hardened.bin   the image
    OUT/manifest.txt                   what was changed, sizes, check sums
    OUT/secrets.txt                    the three generated passwords (mode 0600)

Changes:
  - src/swguard.c in front of the seven web CGI programs, which move to
    /sqfs/home/cgi.real, and as "swguard boot" and "swguard phy" in /etc/rc;
    a link /bin/swguard for the console;
  - Port Setting pages: speed 5G, master/slave role and the speeds above 1G
    that Auto offers, for every port (src/web/swg_phy.js and the edits in
    PAGE_EDITS);
  - page scripts: no eval() of texts from the device (src/web/swg_eval.js in
    place of str2var(), a new show()); the LLDP neighbour pages and the log
    page print what they got from outside as text; the login page keeps no
    password in a cookie; a new file version, so that browsers fetch the
    changed files;
  - /etc/boa.conf, /etc/boa_webauth.conf: no per-user directory
    (it exposed /tmp as /~root/);
  - /etc/sshd_config from src/etc/sshd_config;
  - defdb.ko: own recovery, debug and default account passwords, no debug
    mode over the network, HTTPS on and HTTP off by default, version tag;
  - Telnet server and BIND command line tools removed (nothing refers to
    the tools; the space is needed for swguard);
  - libsal.so: inetd is stopped with SIGKILL, so that SSH switched off in
    the CLI really goes away.

usage: build_hardened.py --stock VENDOR.bin --cc MIPS-GCC [--out DIR]
           [--version-tag S] [--keep-http] [--time EPOCH] [--keep-work]

MIPS-GCC is a MIPS32r2 big-endian soft-float musl cross compiler, for
example mips-openwrt-linux-musl-gcc of an OpenWrt ath79 SDK (set
STAGING_DIR for it). Needs xz, gzip, unsquashfs and mksquashfs 4.4+.
An existing OUT/secrets.txt is reused, so a rebuild keeps the passwords.
"""
import argparse
import gzip
import hashlib
import os
import re
import secrets
import shutil
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import cgitable  # noqa: E402
import repack  # noqa: E402

STOCK_SHA256 = "2309698fb6ea3fdefe22406456d65e3a7777e5bfb71fc238ff59b6df94e63d96"

CGI_PROGRAMS = [
    "home/web/cgi/get.cgi",
    "home/web/cgi/set.cgi",
    "home/web/cgi/login.cgi",
    "home/web/cgi/httprestorecfg.cgi",
    "home/web/cgi/httpuploadbakcfg.cgi",
    "home/web/cgi/httpuploadruncfg.cgi",
    "home/web/cgi-bin/httpupload.cgi",
]
REAL_CGI_DIR = "home/cgi.real"

# Programs in /sqfs/bin with a link in /bin. No program, library, script or
# page of the image names any of the BIND tools; telnetd is named only by
# the code that writes inetd.conf when Telnet is switched on.
REMOVED_PROGRAMS = [
    "arpaname", "bind9-config", "ddns-confgen", "delv", "dnssec-dsfromkey",
    "dnssec-importkey", "dnssec-keyfromlabel", "dnssec-keygen", "dnssec-revoke",
    "dnssec-settime", "dnssec-signzone", "dnssec-verify", "genrandom", "isc-config.sh",
    "isc-hmac-fixup", "mdig", "named-checkconf", "named-checkzone", "named-journalprint",
    "named-rrchecker", "nsec3hash", "nslookup", "nsupdate", "rndc-confgen", "telnetd",
]

# The vendor code stops inetd with SIGTERM before it starts a new one. An
# inetd started from the CLI inherits the CLI's ignored SIGTERM, so SSH
# switched off there stayed reachable until a restart (seen on the unit).
# The replacement has the same length and is written in place.
INETD_STOP = ("lib/libsal.so.0.0",
              b"killall -q inetd 1> /dev/null 2> /dev/null\0",
              b"killall -q -9 inetd >/dev/null 2>/dev/null\0")

RC_ANCHOR = b"\ninitd\ninetd &\n"
RC_HOOK = (b"\n# Hardened image: state directory of the web filter, TLS key of this\n"
           b"# unit instead of the factory one, ECDSA host key for SSH.\n"
           b"test -x /sqfs/bin/swguard && /sqfs/bin/swguard boot\n")
RC_PHY_HOOK = (b"# Hardened image: stored master/slave role and speeds of the ports.\n"
               b"test -x /sqfs/bin/swguard && /sqfs/bin/swguard phy &\n")
RC_NEW = RC_HOOK + b"\ninitd\n" + RC_PHY_HOOK + b"inetd &\n"

# The page script is a new file; the two Port Setting pages get the columns,
# the rows and the calls. Every old text must occur exactly once.
PAGE_SCRIPT = ("src/web/swg_phy.js", "home/web/js/swg_phy.js")
SCRIPT_TAG_OLD = b'<script src="../js/fileload.js" type="text/javascript"></script>\n'
SCRIPT_TAG_NEW = (SCRIPT_TAG_OLD +
                  b'<script src="../js/swg_phy.js?v=@TAG@" type="text/javascript"></script>\n')
PAGE_EDITS = {
    "home/web/html/port_port.html": [
        (SCRIPT_TAG_OLD, SCRIPT_TAG_NEW),
        (b"        PagePostInit();\n\n        if (!IsUndefOrNull(selVal)) {\n",
         b"        PagePostInit();\n        swgPhy.fillTable();\n\n"
         b"        if (!IsUndefOrNull(selVal)) {\n"),
        (b"    <th><%= lang('port','lblFlowCtrl') %></th>\n    <%= TableLastTh() %>\n",
         b"    <th><%= lang('port','lblFlowCtrl') %></th>\n"
         b"    <th>Master/Slave</th>\n"
         b"    <th>Offers above 1G</th>\n"
         b"    <th>Partner offers</th>\n"
         b"    <th>Temperature</th>\n"
         b"    <%= TableLastTh() %>\n"),
        (b'    <td class="StringCell"><%= show(port.adminSpeed) + ',
         b'    <td class="StringCell" id="swgSpeed_<%= idx %>"><%= show(port.adminSpeed) + '),
        (b" + ')') %></td>\n    <%= TableLastTd() %>\n",
         b" + ')') %></td>\n"
         b'    <td class="StringCell" id="swgRole_<%= idx %>">-</td>\n'
         b'    <td class="StringCell" id="swgAdv_<%= idx %>">-</td>\n'
         b'    <td class="StringCell" id="swgLp_<%= idx %>">-</td>\n'
         b'    <td class="StringCell" id="swgTemp_<%= idx %>">-</td>\n'
         b"    <%= TableLastTd() %>\n"),
        (b"<%= TableFoot(ButtonEdit('btnEdit')) %>\n",
         b"<%= TableFoot(ButtonEdit('btnEdit')) %>\n"
         b'<div id="swgSoc" style="display: none; padding: 8px 6px"></div>\n'),
    ],
    "home/web/html/port_portEdit.html": [
        (SCRIPT_TAG_OLD, SCRIPT_TAG_NEW),
        (b"\t\tthat.speedChk();\n", b"\t\tthat.speedChk();\n        swgPhy.initDialog();\n"),
        (b"      dataSet(url('set_portPortEdit'), formDataGet('setform'));\n",
         b"      if (!swgPhy.saveDialog())\n        return;\n"
         b"      dataSet(url('set_portPortEdit'), swgPhy.vendorForm(formDataGet('setform')));\n"),
        # 5G behaves like 2500M and 10G here: no duplex choice.
        (b"    if (IsCheckboxChecked('adminSpeed_2500') || IsCheckboxChecked('adminSpeed_10000'))\n",
         b"    if (IsCheckboxChecked('adminSpeed_2500') || IsCheckboxChecked('adminSpeed_5000') ||"
         b" IsCheckboxChecked('adminSpeed_10000'))\n"),
        # The added choice is disabled until swg_phy.js knows the port's state.
        (b"['2500','2500M',data.type>=2500 ? false:true], ['10000','10G',",
         b"['2500','2500M',data.type>=2500 ? false:true], ['5000','5G',true], ['10000','10G',"),
        (b"['disable',lang('common','txtDisable')]) %>\n      </td>\n    </tr>\n    </tbody>\n",
         b"['disable',lang('common','txtDisable')]) %>\n      </td>\n    </tr>\n"
         b'    <tr class="swgRow" style="display:none"><td>&nbsp;</td></tr>\n'
         b'    <tr class="swgRow" style="display:none">\n'
         b"      <th><%= LabelLeft('Master/Slave') %></th>\n"
         b'      <td class="formContentTD">\n'
         b'        <select id="swgRole"><option value="0">Auto</option>'
         b'<option value="1">Slave</option><option value="2">Master</option></select>\n'
         b"      </td>\n"
         b"    </tr>\n"
         b'    <tr class="swgRow" style="display:none">\n'
         b"      <th><%= LabelLeft('Offer above 1G') %></th>\n"
         b'      <td class="formContentTD">\n'
         b'        <input type="checkbox" id="swgOffer10g"> <label for="swgOffer10g">10G</label>\n'
         b'        <input type="checkbox" id="swgOffer5g"> <label for="swgOffer5g">5G</label>\n'
         b'        <input type="checkbox" id="swgOffer2g5"> <label for="swgOffer2g5">2.5G</label>\n'
         b"      </td>\n"
         b"    </tr>\n"
         b'    <tr class="swgRow" style="display:none">\n'
         b"      <th></th>\n"
         b'      <td class="formContentTD">\n'
         b'        <span id="swgNow"></span><br>\n'
         b"        Speed 5G, Master/Slave and Offer above 1G are additions of this image:<br>\n"
         b"        saved on Apply and kept across restarts. The boxes can be changed with<br>\n"
         b"        Speed Auto. The link restarts when one of them changes.\n"
         b"      </td>\n"
         b"    </tr>\n"
         b"    </tbody>\n"),
    ],
}

# Slots of the command tables in the stock programs (see tools/cgitable.py)
# and the tables of the filter that must hold the same names.
COMMAND_TABLES = (
    ("home/web/cgi/get.cgi", 0x477428, "STOCK_GET_COMMANDS"),
    ("home/web/cgi/set.cgi", 0x448B40, "STOCK_SET_COMMANDS"),
)

# The vendor pages run texts from the device through eval(). The function
# that does it is replaced by src/web/swg_eval.js; "@EVAL@" stands for that
# file. Every old text must occur exactly once; "@TAG@" becomes the letters
# after the dash of the version tag.
STR2VAR_OLD = (b"function str2var(str){if(IsUndefOrNull(str)||('' == str)){return '';}"
               b"return eval('('+str+')');}")
SHOW_OLD = (b"function show(txt)\n{\n  if (IsUndefOrNull(txt))\n    return '';\n\n"
            b"  if (strncmp(txt,'lang(',5))\n    return str2var(txt);\n  else\n  {\n"
            b"    /* repalce & to ? first. To avoid matching error */\n"
            b'    while (-1 != txt.indexOf("&"))\n      txt = txt.replace("&", "???");\n\n'
            b'    while (-1 != txt.indexOf(">"))\n      txt = txt.replace(">", "&gt;");\n\n'
            b'    while (-1 != txt.indexOf("<"))\n      txt = txt.replace("<", "&lt;");\n\n'
            b'    while (-1 != txt.indexOf(" "))\n      txt = txt.replace(" ", "&nbsp;");\n\n'
            b'    while (-1 != txt.indexOf("???"))\n      txt = txt.replace("???", "&amp;");\n\n'
            b"    //console.log(txt);\n    return txt;\n  }\n}\n")
# A text of the form lang('a','b') becomes its language string; every other
# text is shown as it is, with the characters that mean something in a page
# replaced. The vendor function passed the first kind to eval().
SHOW_NEW = (b"function show(txt)\n{\n  var swgText;\n\n  if (IsUndefOrNull(txt))\n    return '';\n\n"
            b"  swgText = swgLang(txt);\n  if (swgText !== null)\n    return swgText;\n"
            b"  return swgEscape(txt).replace(/ /g, '&nbsp;');\n}\n")
# Texts the vendor programs name and the language tables do not have (the
# cable test result "impedance mismatch" is spelled lblCopperMisMatch in the
# tables; the two LLDP-MED texts and the password error have no entry at
# all). The pages showed a message box and "undefined" for them.
def language_edits(mismatch, auto, manual, old_password):
    def entry(name, text):
        return b'  ' + name + b':"' + text.encode("utf-8") + b'",\n'
    return [(b"lang_diag: {\n", b"lang_diag: {\n" + entry(b"lblCopperMismatch", mismatch)),
            (b"lang_lldp: {\n", b"lang_lldp: {\n" + entry(b"lblAuto", auto)
             + entry(b"lblManual", manual)),
            (b"lang_sys:{\n", b"lang_sys:{\n" + entry(b"errInavlidOldPassword", old_password))]


FORGET_PASSWORD = b'document.cookie = "password=; expires=Thu, 01 Jan 1970 00:00:00 GMT";\n'
SCRIPT_EDITS = {
    "home/web/lang/defLang_en.js": (
        "four texts the programs name and the table lacked",
        language_edits("Impedance Mismatch", "Auto", "Manual", "The old password is not correct.")),
    "home/web/lang/defLang_cn.js": (
        "four texts the programs name and the table lacked",
        language_edits("\u963b\u6297\u4e0d\u5339\u914d", "\u81ea\u52a8", "\u624b\u52a8",
                       "\u65e7\u5bc6\u7801\u4e0d\u6b63\u786e\u3002")),
    "home/web/js/utility.js": ("str2var() and show() without eval()",
                               [(STR2VAR_OLD, b"@EVAL@"), (SHOW_OLD, SHOW_NEW)]),
    "home/web/js/login.js": ("str2var() without eval()", [(STR2VAR_OLD, b"@EVAL@")]),
    "home/web/js/styling.js": ("the Enter key calls the page function without eval()",
                               [(b"str2var(enterKeyEventStr);", b"swgCall(enterKeyEventStr);")]),
    # The pages and scripts are fetched with this text in their address, so
    # a browser cannot go on with the copies it kept from an earlier image.
    "home/web/home.html": ("new file version",
                           [(b"var fileVer = '3.1.0';\n", b"var fileVer = '3.1.0-@TAG@';\n")]),
    # The login page kept the password, as typed, in a cookie that every
    # script of the site can read. The box is gone and a cookie left by an
    # earlier image is emptied.
    "home/web/login.html": ("no password kept in a cookie", [
        (b'<script src="js/login.js" type="text/javascript"></script>',
         b'<script src="js/login.js?v=@TAG@" type="text/javascript"></script>'),
        (b'\tsave_name_cookie("save_pass","password");\n', b"\t" + FORGET_PASSWORD),
        (b'\tvar pass= get_cookie("password");\n',
         b"\t" + FORGET_PASSWORD + b'\tvar pass= "";\n'),
        (b'<input style="width:10px; height:8px;" name="save_pass" id="save_pass"  type="checkbox"'
         b" onclick=\"save_name_cookie('save_pass','password');\" />"
         b"<span id=\"passwd_span\"><%= lang('login','lblsavePass') %></span>",
         b'<input style="display:none" name="save_pass" id="save_pass"  type="checkbox" />'
         b'<span id="passwd_span" style="display:none"></span>'),
    ]),
}

# Pages that show what the switch got from outside, without a login: LLDP
# and UDLD frames of the neighbours, log lines (they hold the user names of
# failed logins) and names from DNS answers. Every plain value in them is
# printed as text ("<%- %>" of the template engine) instead of as markup
# ("<%= %>").
ESCAPED_PAGES = [
    "home/web/html/discovery_lldp_neighborInfo.html",
    "home/web/html/discovery_lldp_neighborDetail.html",
    "home/web/html/diag_udld_neighbor.html",
    "home/web/html/network_dnsHosts.html",
    "home/web/html/status_syslog.html",
]
VALUE = rb"(?:data|entry|log|neighbor|host)\.[A-Za-z0-9_]+"
LANG_TEXT = rb"lang\('[A-Za-z0-9_]+','[A-Za-z0-9_]+'\)"
# A value, two values joined into an identifier, or a value with "N/A" for none.
ESCAPED_FORMS = re.compile(
    rb"<%=(\s*(?:" + VALUE + rb"(?:\s*\+\s*'[-_]'\s*\+\s*" + VALUE + rb")?"
    rb"|IsUndefOrNull\(" + VALUE + rb"\)\s*\?\s*" + LANG_TEXT + rb"\s*:\s*" + VALUE +
    rb")\s*)%>")
# What may stay markup in those pages: language texts, page furniture made of
# helper calls with names and language texts, counters, and values that go
# through show() or only decide where a comma is put. Anything else stops
# the build, so a later change of a page cannot bring a plain value back.
MARKUP_FORMS = re.compile(
    rb"(?:" + LANG_TEXT +
    rb"|[A-Z][A-Za-z]*\((?:[A-Z][A-Za-z]*\(|" + LANG_TEXT + rb"|'[A-Za-z0-9_]+'|[0-9]+|[(),\s])*\)"
    rb"|\"(?:selEntry|hosts)_\"\s*\+\s*idx|idx \+ 1"
    rb"|\(targetVal == [01]\) \? \"selected\" : \"\""
    rb"|\(host\.type == \"0\"\) \? \"IPv4\": \"IPv6\""
    rb"|(?:IsUndefOrNull\(" + VALUE + rb"\) \? " + LANG_TEXT + rb" : )?show\(" + VALUE + rb"\)"
    rb"|show\(bistate\[neighbor\.curneiState\]\)"
    rb"|\(data\.[A-Za-z0-9_]+\.length != \(idx \+ 1\)\) \? ',' : ''"
    rb")")

USER_DIR_LINES = {
    "etc/boa.conf": (b"VirtualHost localhost * /home/web /tmp\n",
                     b"VirtualHost localhost * /home/web nouserdir\n"),
    "etc/boa_webauth.conf": (b"VirtualHost localhost * /home/webauth/ /tmp\n",
                             b"VirtualHost localhost * /home/webauth/ nouserdir\n"),
}

PASSWORD_ALPHABET = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789"
SQUASHFS_OPTIONS = ["-comp", "xz", "-b", "131072", "-no-fragments", "-force-uid", "1005",
                    "-force-gid", "1005", "-noappend", "-no-progress"]


class BuildError(Exception):
    pass


def run(cmd, **kwargs):
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **kwargs)
    if proc.returncode != 0:
        raise BuildError("%s failed:\n%s" % (cmd[0], proc.stdout.decode(errors="replace")[-2000:]))
    return proc.stdout


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def new_password(length):
    return "".join(secrets.choice(PASSWORD_ALPHABET) for _ in range(length))


def load_or_make_secrets(path):
    wanted = (("recovery_password", 18), ("debug_password", 7), ("admin_password", 12))
    values = {}
    if os.path.exists(path):
        with open(path) as f:
            for line in f:
                if "=" in line and not line.startswith("#"):
                    key, value = line.rstrip("\n").split("=", 1)
                    values[key.strip()] = value.strip()
    created = False
    for key, length in wanted:
        if key not in values:
            values[key] = new_password(length)
            created = True
    if created:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write("# Passwords built into system-firmware-hardened.bin. Keep this file private.\n"
                    "# recovery_password: console password recovery procedure (was switch@realtek.com)\n"
                    "# debug_password:    hidden CLI debug mode, console only (was rtk2379)\n"
                    "# admin_password:    account admin after a factory reset (was admin)\n")
            for key, _ in wanted:
                f.write("%s=%s\n" % (key, values[key]))
    os.chmod(path, 0o600)
    return values


def unpack_stock(stock_path, work):
    """Returns (kernel bytes, cpio bytes); writes kernel.bin and both squashfs images."""
    with open(stock_path, "rb") as f:
        image = f.read()
    if hashlib.sha256(image).hexdigest() != STOCK_SHA256:
        raise BuildError("the input is not the vendor image 3.5.0.10 this script was written for")
    kernel = run(["xz", "--format=lzma", "-d", "-c"], input=image[64:])
    if len(kernel) != repack.KERNEL_LEN:
        raise BuildError("unexpected kernel size")
    with open(os.path.join(work, "kernel.bin"), "wb") as f:
        f.write(kernel)
    cpio = gzip.decompress(kernel[repack.INITRD_OFF:repack.INITRD_OFF + repack.INITRD_LEN])
    members = {}
    for name, fields, data, _ in repack.cpio_entries(cpio):
        members[name] = (fields, data)
    for name in ("sqfs.img", "modsqfs.img"):
        with open(os.path.join(work, name + ".stock"), "wb") as f:
            f.write(members[name][1])
    return members


def unsquash(image, target):
    """Unpack with the modes the image has: unsquashfs leaves them to the
    umask, and the usual 022 took the group write bit off 470 entries."""
    run(["unsquashfs", "-no-progress", "-d", target, image], umask=0)


def directory_times(tree):
    return {base: int(os.lstat(base).st_mtime) for base, _, _ in os.walk(tree)}


def settle_directory_times(tree, before, build_time):
    """Give the directories the build changed the build time. They would keep
    the time of the run otherwise, and two builds of one source would differ."""
    changed = 0
    for base, _, _ in os.walk(tree):
        if before.get(base) != int(os.lstat(base).st_mtime):
            os.utime(base, (build_time, build_time))
            changed += 1
    return changed


def filter_command_tables():
    """The command names in the tables of src/swguard.c, by table name."""
    with open(os.path.join(PROJECT, "src", "swguard.c")) as f:
        text = f.read()
    tables = {}
    for _, _, name in COMMAND_TABLES:
        found = re.search(r"static const char \*const %s\[\] = \{(.*?)\};" % name, text, re.S)
        if found is None:
            raise BuildError("no table %s in src/swguard.c" % name)
        tables[name] = re.findall(r'"([^"]*)"', found.group(1))
    return tables


def check_command_tables(tree, notes):
    """The filter passes on only the commands in its tables, and looks them
    up by binary search. Both tables must hold exactly the names of the
    program they stand for, in the order strcmp() gives."""
    tables = filter_command_tables()
    for rel, slot, name in COMMAND_TABLES:
        with open(os.path.join(tree, rel), "rb") as f:
            stock = set(command for command, _ in cgitable.commands(f.read(), slot))
        mine = tables[name]
        if mine != sorted(set(mine), key=lambda text: text.encode()):
            raise BuildError("%s in src/swguard.c is not sorted or holds a name twice" % name)
        if set(mine) != stock:
            raise BuildError("%s in src/swguard.c differs from the table of /%s: %s"
                             % (name, rel, " ".join(sorted(set(mine) ^ stock))))
        notes.append("swguard: %s holds the %d commands of /%s" % (name, len(mine), rel))


def make_squashfs(tree, image, build_time):
    run(["mksquashfs", tree, image] + SQUASHFS_OPTIONS + ["-mkfs-time", str(build_time)])


def install(src, dst, build_time):
    shutil.copyfile(src, dst)
    os.chmod(dst, 0o755)
    os.utime(dst, (build_time, build_time))


def edit_file(tree, rel, edits, build_time):
    """Apply (old, new) pairs to a file; every old text must occur once."""
    path = os.path.join(tree, rel)
    with open(path, "rb") as f:
        data = f.read()
    for old, new in edits:
        if data.count(old) != 1:
            raise BuildError("unexpected content of %s near %r" % (rel, old[:40]))
        data = data.replace(old, new)
    with open(path, "wb") as f:
        f.write(data)
    os.utime(path, (build_time, build_time))


def edit_scripts(tree, tag, build_time, notes):
    with open(os.path.join(PROJECT, "src", "web", "swg_eval.js"), "rb") as f:
        eval_script = f.read().rstrip(b"\n")
    for rel, (what, edits) in sorted(SCRIPT_EDITS.items()):
        filled = [(old, new.replace(b"@EVAL@", eval_script).replace(b"@TAG@", tag))
                  for old, new in edits]
        edit_file(tree, rel, filled, build_time)
        notes.append("sqfs: /%s: %s, %d edits" % (rel, what, len(edits)))
    for rel in ESCAPED_PAGES:
        path = os.path.join(tree, rel)
        with open(path, "rb") as f:
            data = f.read()
        if b"<%-" in data:
            raise BuildError("unexpected content of %s: it escapes already" % rel)
        data, count = ESCAPED_FORMS.subn(rb"<%-\1%>", data)
        left = [found.group(1).strip() for found in re.finditer(rb"<%=(.*?)%>", data, re.S)
                if not MARKUP_FORMS.fullmatch(found.group(1).strip())]
        if count == 0 or left:
            raise BuildError("%s: %d values made text, not known as markup: %r"
                             % (rel, count, left[:5]))
        with open(path, "wb") as f:
            f.write(data)
        os.utime(path, (build_time, build_time))
        notes.append("sqfs: /%s: %d values from outside are printed as text" % (rel, count))


def edit_sqfs(tree, swguard, build_time, tag, notes):
    check_command_tables(tree, notes)
    real_dir = os.path.join(tree, REAL_CGI_DIR)
    os.mkdir(real_dir, 0o755)
    for rel in CGI_PROGRAMS:
        path = os.path.join(tree, rel)
        if not os.path.isfile(path) or os.path.islink(path):
            raise BuildError("missing in the vendor image: " + rel)
        os.rename(path, os.path.join(real_dir, os.path.basename(rel)))
        install(swguard, path, build_time)
        notes.append("sqfs: /%s -> /%s/%s, swguard in its place"
                     % (rel, REAL_CGI_DIR, os.path.basename(rel)))
    install(swguard, os.path.join(tree, "bin/swguard"), build_time)
    os.utime(real_dir, (build_time, build_time))
    notes.append("sqfs: /bin/swguard added")
    src, rel = PAGE_SCRIPT
    path = os.path.join(tree, rel)
    if os.path.lexists(path):
        raise BuildError("already in the vendor image: " + rel)
    shutil.copyfile(os.path.join(PROJECT, src), path)
    os.chmod(path, 0o644)
    os.utime(path, (build_time, build_time))
    notes.append("sqfs: /%s added" % rel)
    for rel, edits in sorted(PAGE_EDITS.items()):
        edit_file(tree, rel, [(old, new.replace(b"@TAG@", tag)) for old, new in edits],
                  build_time)
        notes.append("sqfs: /%s: PHY options, %d edits" % (rel, len(edits)))
    edit_scripts(tree, tag, build_time, notes)
    freed = 0
    for name in REMOVED_PROGRAMS:
        path = os.path.join(tree, "bin", name)
        if not os.path.isfile(path):
            raise BuildError("missing in the vendor image: bin/" + name)
        freed += os.path.getsize(path)
        os.unlink(path)
    notes.append("sqfs: %d programs removed from /bin (%d bytes): %s"
                 % (len(REMOVED_PROGRAMS), freed, " ".join(REMOVED_PROGRAMS)))
    rel, old, new = INETD_STOP
    path = os.path.join(tree, rel)
    with open(path, "rb") as f:
        data = f.read()
    if len(old) != len(new) or data.count(old) != 1:
        raise BuildError("unexpected inetd stop command in " + rel)
    with open(path, "wb") as f:
        f.write(data.replace(old, new))
    os.utime(path, (build_time, build_time))
    notes.append("sqfs: /%s: inetd is stopped with SIGKILL" % rel)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--stock", required=True)
    ap.add_argument("--cc", required=True)
    ap.add_argument("--out", default=os.path.join(PROJECT, "build"))
    ap.add_argument("--version-tag", default="3.5.0.10-h7")
    ap.add_argument("--keep-http", action="store_true",
                    help="leave HTTP on by default (HTTPS is switched on as well)")
    ap.add_argument("--time", type=int, default=int(time.time()))
    ap.add_argument("--keep-work", action="store_true")
    opts = ap.parse_args()

    out_dir = os.path.abspath(opts.out)
    os.makedirs(out_dir, exist_ok=True)
    work = os.path.join(out_dir, "work")
    if os.path.exists(work):
        shutil.rmtree(work)
    os.mkdir(work)
    notes = []
    try:
        for tool in ("xz", "gzip", "unsquashfs", "mksquashfs"):
            if shutil.which(tool) is None:
                raise BuildError("%s not found" % tool)
        tag = opts.version_tag.rsplit("-", 1)[-1].encode()
        if "-" not in opts.version_tag or not re.fullmatch(rb"[A-Za-z0-9]+", tag):
            raise BuildError("the version tag must end with a dash and letters or digits")
        secrets_path = os.path.join(out_dir, "secrets.txt")
        load_or_make_secrets(secrets_path)
        members = unpack_stock(opts.stock, work)

        swguard = os.path.join(work, "swguard")
        run([opts.cc, "-std=c89", "-pedantic", "-Wall", "-Wextra", "-Wshadow", "-Wconversion",
             "-Wstrict-prototypes", "-Wmissing-prototypes", "-Werror", "-Os",
             "-fstack-protector-strong", "-static", "-s",
             "-o", swguard, os.path.join(PROJECT, "src", "swguard.c")])
        notes.append("swguard: %d bytes, sha256 %s" % (os.path.getsize(swguard),
                                                       sha256_file(swguard)))

        sqfs_tree = os.path.join(work, "sqfs")
        mod_tree = os.path.join(work, "modsqfs")
        unsquash(os.path.join(work, "sqfs.img.stock"), sqfs_tree)
        unsquash(os.path.join(work, "modsqfs.img.stock"), mod_tree)
        stock_times = directory_times(sqfs_tree)
        edit_sqfs(sqfs_tree, swguard, opts.time, tag, notes)
        notes.append("sqfs: %d changed directories carry the build time"
                     % settle_directory_times(sqfs_tree, stock_times, opts.time))

        defdb = os.path.join(mod_tree, "lib/modules/3.18.24/extra/defdb.ko")
        defdb_new = os.path.join(work, "defdb.ko")
        # The passwords go by file: a command line can be read by every
        # user of the build machine while the command runs.
        cmd = [sys.executable, os.path.join(HERE, "defdb_patch.py"), defdb, defdb_new,
               "--secrets", secrets_path,
               "--version", opts.version_tag, "--remote-debug", "0", "--https", "1"]
        if not opts.keep_http:
            cmd += ["--http", "0"]
        for line in run(cmd).decode().splitlines():
            notes.append("defdb.ko: " + line)
        mode = os.stat(defdb).st_mode & 0o7777
        shutil.copyfile(defdb_new, defdb)
        os.chmod(defdb, mode)
        os.utime(defdb, (opts.time, opts.time))

        sqfs_img = os.path.join(work, "sqfs.img")
        mod_img = os.path.join(work, "modsqfs.img")
        make_squashfs(sqfs_tree, sqfs_img, opts.time)
        make_squashfs(mod_tree, mod_img, opts.time)
        notes.append("sqfs.img: %d -> %d bytes" % (len(members["sqfs.img"][1]),
                                                  os.path.getsize(sqfs_img)))
        notes.append("modsqfs.img: %d -> %d bytes" % (len(members["modsqfs.img"][1]),
                                                     os.path.getsize(mod_img)))

        replace = {"sqfs.img": sqfs_img, "modsqfs.img": mod_img}
        for name, (old, new) in USER_DIR_LINES.items():
            text = members[name][1]
            if text.count(old) != 1:
                raise BuildError("unexpected content of " + name)
            path = os.path.join(work, os.path.basename(name))
            with open(path, "wb") as f:
                f.write(text.replace(old, new))
            replace[name] = path
            notes.append("%s: per-user directory /tmp -> nouserdir" % name)
        rc = members["etc/rc"][1]
        if rc.count(RC_ANCHOR) != 1:
            raise BuildError("unexpected content of etc/rc")
        path = os.path.join(work, "rc")
        with open(path, "wb") as f:
            f.write(rc.replace(RC_ANCHOR, RC_NEW))
        replace["etc/rc"] = path
        notes.append("etc/rc: runs 'swguard boot' before initd and 'swguard phy &' after it")
        replace["etc/sshd_config"] = os.path.join(PROJECT, "src", "etc", "sshd_config")
        notes.append("etc/sshd_config: replaced by src/etc/sshd_config")

        image = os.path.join(out_dir, "system-firmware-hardened.bin")
        cmd = [sys.executable, os.path.join(HERE, "repack.py"), os.path.join(work, "kernel.bin"),
               opts.stock, image, "--time", str(opts.time)]
        for name, path in sorted(replace.items()):
            cmd += ["--replace", "%s=%s" % (name, path)]
        for name in REMOVED_PROGRAMS:
            if "bin/" + name not in members:
                raise BuildError("no link /bin/%s in the vendor image" % name)
            cmd += ["--remove", "bin/" + name]
        cmd += ["--link", "bin/swguard=/sqfs/bin/swguard"]
        repack_out = run(cmd).decode()
        notes.append("initramfs: %d links removed from /bin" % len(REMOVED_PROGRAMS))
        notes.append("initramfs: link /bin/swguard -> /sqfs/bin/swguard added")

        with open(os.path.join(out_dir, "manifest.txt"), "w") as f:
            f.write("system-firmware-hardened.bin\n")
            f.write("built from the vendor image sha256 %s\n" % STOCK_SHA256)
            f.write("build time stamp %d, version tag %s, HTTP by default %s\n"
                    % (opts.time, opts.version_tag, "on" if opts.keep_http else "off"))
            f.write("size %d bytes, sha256 %s\n\n" % (os.path.getsize(image), sha256_file(image)))
            for note in notes:
                f.write(note + "\n")
            f.write("\nrepack.py:\n" + repack_out)
        print(open(os.path.join(out_dir, "manifest.txt")).read())
    except BuildError as exc:
        print("build_hardened: %s" % exc, file=sys.stderr)
        return 1
    finally:
        if not opts.keep_work:
            shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
