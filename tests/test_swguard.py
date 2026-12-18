#!/usr/bin/env python3
"""Tests for src/swguard.c.

The filter is built twice with ROOT_PREFIX pointing into a scratch
directory: natively with the address and undefined-behaviour sanitizers,
and for MIPS (run under qemu-user) when a cross compiler and qemu are
given. The stock CGI programs are replaced by a shell script that reports
how it was called.

    python3 tests/test_swguard.py
    SWGUARD_MIPS_CC=/path/mips-openwrt-linux-musl-gcc \
    SWGUARD_QEMU=/path/qemu-mips-static python3 tests/test_swguard.py

Waiting times are shortened at compile time, so the run takes about a
minute.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "..", "src", "swguard.c")

WARN = ["-std=c89", "-pedantic", "-Wall", "-Wextra", "-Wshadow", "-Wconversion",
        "-Wstrict-prototypes", "-Wmissing-prototypes", "-Werror"]
TIMING = ["-DLOGIN_PENDING_SECONDS=6L", "-DLOGIN_START_SECONDS=2L",
          "-DLINK_LIFETIME_SECONDS=3L", "-DSWEEP_IDLE_SECONDS=2L",
          "-DSWEEP_TOTAL_SECONDS=20L", "-DPHY_FAKE", "-DPHY_BOOT_SECONDS=5L",
          "-DPHY_BOOT_STEP_SECONDS=1L"]

FAKE_CGI = """#!/bin/sh
name=$(basename "$0")
root=$(dirname "$0")/../../..
# Plays the stock session check that the filter asks for before it answers
# its own command: alive unless the test has put tmp/session-dead there.
if [ "$name" = get.cgi ] && [ "$QUERY_STRING" = cmd=home_empty ]; then
    echo "$REQUEST_METHOD $REMOTE_ADDR ${CONTENT_LENGTH:-none}" >> "$root/tmp/probe.log"
    if [ -f "$root/tmp/session-dead" ]; then
        printf '\\n\\n{"logout":true,"reason":"timeout"}'
    else
        printf '\\n\\n{\\n\\t"data":\\t{\\n\\t\\t"empty":\\ttrue\\n\\t}\\n}'
    fi
    exit 0
fi
echo "REAL $name argc=$# args=$*"
case "$name" in
set.cgi|http*) printf 'BODY-SHA '; sha256sum | cut -d' ' -f1 ;;
esac
# Plays the vendor port handler, which rewrites the speed bits of a PHY.
fake=$(dirname "$0")/../../../phyfake
if [ "$name" = set.cgi ] && [ -f "$fake/vendor-sets" ]; then
    cp "$fake/vendor-sets" "$fake/26.7.20"
fi
"""

# SDK port numbers of te1 to te8.
SDK_PORTS = [0, 8, 16, 20, 24, 25, 26, 27]

CHROME = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130.0 Safari/537.36"
FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0"
HOST = "192.0.2.10"


class Sandbox:
    """One build of the filter with its own fake device root."""

    def __init__(self, label, base, cc, extra_flags, runner):
        self.label = label
        self.root = os.path.join(base, label)
        self.runner = runner
        for sub in ("sqfs/home/cgi.real", "tmp", "webtmp", "var", "mnt/ssh", "etc", "dev",
                    "bin", "usr/local/ssl", "proc"):
            os.makedirs(os.path.join(self.root, sub))
        os.symlink("/dev/urandom", self.path("dev/urandom"))
        os.symlink("/dev/null", self.path("dev/null"))
        for name in ("get.cgi", "set.cgi", "login.cgi", "httpupload.cgi", "httprestorecfg.cgi",
                     "httpuploadbakcfg.cgi", "httpuploadruncfg.cgi"):
            target = self.path("sqfs/home/cgi.real/" + name)
            with open(target, "w") as f:
                f.write(FAKE_CGI)
            os.chmod(target, 0o755)
        self.binary = os.path.join(self.root, "swguard")
        cmd = [cc] + WARN + TIMING + extra_flags + [
            '-DROOT_PREFIX="%s"' % self.root, "-o", self.binary, SRC]
        subprocess.run(cmd, check=True)

    def path(self, rel):
        return os.path.join(self.root, rel)

    def reset(self):
        for sub in ("tmp", "webtmp", "var/cg", "mnt", "phyfake"):
            d = self.path(sub)
            if os.path.isdir(d):
                shutil.rmtree(d)
        for sub in ("tmp", "webtmp", "mnt/ssh", "phyfake"):
            os.makedirs(self.path(sub))

    def phy_set(self, te, mmd, reg, value):
        """Give register MMD.REG of port te (1 to 8) a value, None removes it."""
        path = self.path("phyfake/%d.%d.%x" % (SDK_PORTS[te - 1], mmd, reg))
        if value is None:
            if os.path.exists(path):
                os.unlink(path)
            return
        with open(path, "w") as f:
            f.write("%04x\n" % value)

    def phy_get(self, te, mmd, reg):
        with open(self.path("phyfake/%d.%d.%x" % (SDK_PORTS[te - 1], mmd, reg))) as f:
            return int(f.read(), 16)

    def phy_port(self, te, control=0x7181, status=0x320c, partner=0x3c00, partner_base=0xd101,
                 giga=0x0800, an=0x3000):
        """A PHY that answers, by default linked at 10G as slave."""
        for mmd, reg, value in ((7, 0x20, control), (31, 0xa434, status), (7, 0x21, partner),
                                (7, 0x13, partner_base), (31, 0xa414, giga), (7, 0, an)):
            self.phy_set(te, mmd, reg, value)

    def soc_set(self, offset, values):
        """Give switch core register OFFSET its values, one for each read; None removes it."""
        path = self.path("phyfake/soc.%x" % offset)
        if values is None:
            if os.path.exists(path):
                os.unlink(path)
            return
        with open(path, "w") as f:
            f.write("".join("%08x\n" % v for v in values))

    def soc_get(self, offset):
        with open(self.path("phyfake/soc.%x" % offset)) as f:
            return int(f.read().split()[0], 16)

    def soc_writes(self):
        """Switch core register writes so far as (offset, value)."""
        path = self.path("phyfake/soc-log")
        if not os.path.exists(path):
            return []
        with open(path) as f:
            return [tuple(int(x, 16) for x in line.split("=")) for line in f]

    def phy_writes(self):
        """Register writes so far as (te, "MMD.REG", value)."""
        path = self.path("phyfake/log")
        if not os.path.exists(path):
            return []
        result = []
        with open(path) as f:
            for line in f:
                port, rest = line.split()
                name, value = rest.split("=")
                result.append((SDK_PORTS.index(int(port)) + 1, name, int(value, 16)))
        return result

    def phy_conf(self):
        path = self.path("mnt/swguard_phy.conf")
        if not os.path.exists(path):
            return None
        with open(path) as f:
            return f.read()

    def run(self, name, env, body=None, args=(), stdin_pipe=False):
        """Run the filter as NAME. Returns (exit code, stdout bytes)."""
        full_env = {"PATH": "/usr/bin:/bin"}
        full_env.update(env)
        if self.runner:
            cmd = self.runner + ["-0", "./" + name, self.binary] + list(args)
            exe = None
        else:
            cmd = ["./" + name] + list(args)
            exe = self.binary
        if body is None:
            stdin = subprocess.DEVNULL
            proc = subprocess.run(cmd, executable=exe, env=full_env, stdin=stdin,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        elif stdin_pipe:
            proc = subprocess.run(cmd, executable=exe, env=full_env, input=body,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        else:
            with tempfile.TemporaryFile(dir=self.root) as f:
                f.write(body)
                f.flush()
                f.seek(0)
                proc = subprocess.run(cmd, executable=exe, env=full_env, stdin=f,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        if proc.stderr:
            raise AssertionError("stderr output: %r" % proc.stderr[:2000])
        return proc.returncode, proc.stdout


class Client:
    """A browser as the web server would present it to a CGI program."""

    def __init__(self, box, addr="192.0.2.5", ua=CHROME, https=False, ua_id=1):
        self.box = box
        self.addr = addr
        self.ua = ua
        self.https = https
        self.ua_id = ua_id
        self.cookies = {}

    @property
    def proto(self):
        return "https" if self.https else "http"

    @property
    def stripped_addr(self):
        return self.addr[7:] if self.addr.startswith("::ffff:") else self.addr

    def session_file(self):
        return self.box.path("tmp/login_%s_%s_%d" % (self.proto, self.stripped_addr, self.ua_id))

    def status_file(self):
        return self.box.path("tmp/guiAuth_%s_%s_%d" % (self.proto, self.addr, self.ua_id))

    def state_file(self):
        return self.box.path("var/cg/s_%s_%s_%d" % (self.proto, self.stripped_addr, self.ua_id))

    def env(self, method, query, origin="same", extra=None):
        env = {
            "GATEWAY_INTERFACE": "CGI/1.1",
            "REQUEST_METHOD": method,
            "QUERY_STRING": query,
            "REMOTE_ADDR": self.addr,
            "HTTP_HOST": HOST,
        }
        if self.ua is not None:
            env["HTTP_USER_AGENT"] = self.ua
        if self.https:
            env["ACCESS_TYPE"] = "https"
        if origin == "same":
            env["HTTP_ORIGIN"] = "%s://%s" % (self.proto, HOST)
        elif origin is not None:
            env["HTTP_ORIGIN"] = origin
        if self.cookies:
            env["HTTP_COOKIE"] = "; ".join("%s=%s" % kv for kv in self.cookies.items())
        if extra:
            for key, value in extra.items():
                if value is None:
                    env.pop(key, None)
                else:
                    env[key] = value
        return env

    def take_cookies(self, out):
        for line in out.split(b"\n"):
            if line.startswith(b"Set-Cookie: "):
                pair = line[len(b"Set-Cookie: "):].split(b";")[0].decode()
                name, value = pair.split("=", 1)
                self.cookies[name] = value

    def get(self, cmd_query, method="GET", extra=None):
        return self.box.run("get.cgi", self.env(method, cmd_query, origin=None, extra=extra))

    def set(self, cmd_query, form, wrap=True, method="POST", origin="same", extra=None,
            stdin_pipe=False):
        body = form.encode("latin-1") if isinstance(form, str) else form
        if wrap:
            body = b'{"' + body + b'":{}}'
        code, out = self.box.run("set.cgi", self.env(method, cmd_query, origin=origin, extra=extra),
                                 body=body, stdin_pipe=stdin_pipe)
        self.take_cookies(out)
        return code, out, body

    def login(self, privilege=15):
        """Log in the way the stock programs would, playing their part."""
        code, out, _ = self.set("cmd=home_loginAuth&dummy=1",
                                "_ds=1&username=admin&password=secret&_de=1")
        assert b"REAL set.cgi" in out, out
        with open(self.status_file(), "w") as f:
            f.write("1")
        with open(self.session_file(), "w") as f:
            f.write("%d\n100\n100\n0\nadmin\n" % privilege)
        code, out = self.get("cmd=home_loginStatus&dummy=2")
        assert out == b'\n\n{"data":{"status":"ok"}}', out


NOT_AUTH = b'\n\n{"logout":true,"reason":"notAuth"}'
FORM = "_ds=1&descr=uplink+port&_de=1"


def refused(out):
    return b"REAL" not in out and b'"status":"error"' in out


def test_get_basics(box):
    c = Client(box)
    code, out = c.get("dummy=1")
    assert refused(out), out
    code, out = c.get("cmd=home_login&dummy=1")
    assert out.startswith(b"REAL get.cgi argc=0"), out
    code, out = c.get("cmd=home_login", method="POST")
    assert refused(out) and b"method not allowed" in out, out
    code, out = c.get("cmd=sys_sysinfo&dummy=1")
    assert out == NOT_AUTH, out
    for query in ("cmd=nounderscore", "cmd=_x", "cmd=x_", "cmd=a_b_c", "cmd=a_b&cmd=c_d",
                  "cmd=sys_sysinfo%0a", "cmd=sys%5fsysinfo;x", "cmd", "cmd=sys_sysinfo&junk",
                  "cmd=sys_sysinfo&x=%zz", "cmd=sys_sysinfo&x=%4", "cmd=sys_sysinfo&x=a%00b",
                  "cmd=sys_sysinfo&x=`id`", "cmd=sys_sysinfo&x=$(id)", "=1&cmd=sys_sysinfo"):
        code, out = c.get(query)
        assert refused(out), (query, out)
    code, out = c.get("cmd=sys_sysinfo&" + "&".join("p%d=1" % i for i in range(70)))
    assert refused(out) and b"too many parameters" in out, out
    # The stock programs read the last parameter as written: an encoded
    # command would be another command to them, and crashes them.
    for query in ("cmd=home%5flogin", "cmd=home%5Flogin&dummy=1", "cmd=home_logi%6e",
                  "cmd=home_login+", "cmd=%68ome_login", "dummy=1&cmd=home%5flogin"):
        code, out = c.get(query)
        assert refused(out) and b"malformed request" in out, (query, out)
    code, out = c.get("dummy=%31&cmd=home_login")
    assert out.startswith(b"REAL get.cgi"), out


def test_login_ok(box):
    c = Client(box)
    code, out, body = c.set("cmd=home_loginAuth&dummy=1", "_ds=1&username=admin&password=se%2Bcret&_de=1")
    assert code == 0
    lines = out.split(b"\n")
    assert lines[0].startswith(b"Set-Cookie: swsid=") and lines[0].endswith(b"\r"), out
    assert b"HttpOnly" in lines[0] and b"SameSite=Strict" in lines[0], out
    assert b"Secure" not in lines[0], out
    assert lines[1] == b"REAL set.cgi argc=0 args=", out
    assert lines[2] == b"BODY-SHA " + hashlib.sha256(body).hexdigest().encode(), out
    token = c.cookies["swsid"]
    assert len(token) == 32 and all(ch in "0123456789abcdef" for ch in token)
    assert not os.path.exists(c.status_file())
    assert oct(os.stat(box.path("var/cg")).st_mode & 0o777) == "0o700"
    assert oct(os.stat(c.state_file()).st_mode & 0o777) == "0o600"

    code, out = c.get("cmd=home_loginStatus&dummy=2")
    assert out == b'\n\n{"data":{"status":"authing"}}', out
    with open(c.status_file(), "w") as f:
        f.write("0")
    code, out = c.get("cmd=home_loginStatus&dummy=2")
    assert out == b'\n\n{"data":{"status":"authing"}}', out
    code, out = c.get("cmd=sys_sysinfo")
    assert out == NOT_AUTH, out

    with open(c.status_file(), "w") as f:
        f.write("1")
    with open(c.session_file(), "w") as f:
        f.write("15\n100\n100\n0\nadmin\n")
    # Another browser of the same family at the same address has the stock
    # session but not the cookie.
    other = Client(box)
    code, out = other.get("cmd=sys_sysinfo")
    assert out == NOT_AUTH, out
    code, out = other.get("cmd=home_loginStatus")
    assert b'"status":"fail"' in out, out
    other.cookies["swsid"] = "0" * 32
    code, out = other.get("cmd=home_loginStatus")
    assert b'"status":"fail"' in out, out
    assert os.path.exists(c.status_file())

    code, out = c.get("cmd=home_loginStatus&dummy=3")
    assert out == b'\n\n{"data":{"status":"ok"}}', out
    assert not os.path.exists(c.status_file())
    code, out = c.get("cmd=home_loginStatus&dummy=4")
    assert out == b'\n\n{"data":{"status":"ok"}}', out
    code, out = c.get("cmd=sys_sysinfo&dummy=5")
    assert out.startswith(b"REAL get.cgi"), out
    code, out, body = c.set("cmd=port_portEdit&dummy=6", FORM)
    assert out.startswith(b"REAL set.cgi") and hashlib.sha256(body).hexdigest().encode() in out, out
    code, out = other.get("cmd=sys_sysinfo")
    assert out == NOT_AUTH, out
    code, out, _ = other.set("cmd=port_portEdit", FORM)
    assert out == NOT_AUTH, out

    # Cookie among the cookies the stock pages set themselves.
    mixed = Client(box)
    mixed.cookies = {"username": "admin", "password": "x=y", "swsid": token, "z": "1"}
    code, out = mixed.get("cmd=sys_sysinfo")
    assert out.startswith(b"REAL get.cgi"), out
    mixed.cookies = {"xswsid": token}
    code, out = mixed.get("cmd=sys_sysinfo")
    assert out == NOT_AUTH, out

    # The stock session ends: the cookie alone opens nothing.
    os.unlink(c.session_file())
    code, out = c.get("cmd=sys_sysinfo")
    assert out == NOT_AUTH, out


def test_login_refused_then_retry(box):
    c = Client(box)
    code, out, _ = c.set("cmd=home_loginAuth", "_ds=1&username=admin&password=bad&_de=1")
    assert b"REAL set.cgi" in out
    first = c.cookies["swsid"]
    with open(c.status_file(), "w") as f:
        f.write("2")
    code, out = c.get("cmd=home_loginStatus")
    assert out == b'\n\n{"data":{"status":"fail","failReason":"lang(\'login\',\'errLoginUserInvalid\')"}}', out
    assert not os.path.exists(c.status_file()) and not os.path.exists(c.state_file())
    code, out, _ = c.set("cmd=home_loginAuth", "_ds=1&username=admin&password=good&_de=1")
    assert b"REAL set.cgi" in out and c.cookies["swsid"] != first
    with open(c.status_file(), "w") as f:
        f.write("3")
    code, out = c.get("cmd=home_loginStatus")
    assert b"errLoginSessionNum" in out and b'"status":"fail"' in out, out


def test_login_overlap(box):
    victim = Client(box)
    attacker = Client(box)
    code, out, _ = victim.set("cmd=home_loginAuth", "_ds=1&username=admin&password=good&_de=1")
    assert b"REAL set.cgi" in out
    with open(victim.status_file(), "w") as f:
        f.write("0")
    # Second login while the first is being checked: nothing starts.
    code, out, _ = attacker.set("cmd=home_loginAuth", "_ds=1&username=x&password=y&_de=1")
    assert b"REAL" not in out and b"Set-Cookie" not in out and b'"status":"ok"' in out, out
    code, out = attacker.get("cmd=home_loginStatus")
    assert b"Another login" in out and b'"status":"fail"' in out, out
    with open(victim.status_file(), "w") as f:
        f.write("1")
    with open(victim.session_file(), "w") as f:
        f.write("15\n1\n1\n0\nadmin\n")
    code, out = attacker.get("cmd=home_loginStatus")
    assert b'"status":"fail"' in out, out
    # The same browser repeats the request after acceptance: still nothing new.
    code, out, _ = victim.set("cmd=home_loginAuth", "_ds=1&username=admin&password=good&_de=1")
    assert b"REAL" not in out and b"Set-Cookie" not in out, out
    # A different browser starts over; the unclaimed acceptance is dropped.
    code, out, _ = attacker.set("cmd=home_loginAuth", "_ds=1&username=x&password=y&_de=1")
    assert b"REAL set.cgi" in out and b"Set-Cookie" in out, out
    assert not os.path.exists(victim.status_file())
    code, out = victim.get("cmd=home_loginStatus")
    assert b'"status":"fail"' in out, out
    code, out = victim.get("cmd=sys_sysinfo")
    assert out == NOT_AUTH, out
    with open(attacker.status_file(), "w") as f:
        f.write("2")
    code, out = attacker.get("cmd=home_loginStatus")
    assert b'"status":"fail"' in out, out
    code, out = attacker.get("cmd=sys_sysinfo")
    assert out == NOT_AUTH, out


def test_login_never_started(box):
    c = Client(box)
    code, out, _ = c.set("cmd=home_loginAuth", "_ds=1&username=admin&password=good&_de=1")
    assert b"REAL set.cgi" in out
    other = Client(box)
    code, out, _ = other.set("cmd=home_loginAuth", "_ds=1&username=admin&password=good&_de=1")
    assert b"REAL" not in out, out
    time.sleep(3.2)
    code, out = c.get("cmd=home_loginStatus")
    assert b'"status":"fail"' in out, out
    code, out, _ = c.set("cmd=home_loginAuth", "_ds=1&username=admin&password=good&_de=1")
    assert b"REAL set.cgi" in out, out
    # A login that started but never finished is given up later.
    with open(c.status_file(), "w") as f:
        f.write("0")
    time.sleep(3.2)
    code, out = c.get("cmd=home_loginStatus")
    assert b'"status":"authing"' in out, out
    time.sleep(4.0)
    code, out = c.get("cmd=home_loginStatus")
    assert b'"status":"fail"' in out, out


def test_body_filter(box):
    c = Client(box)
    c.login()
    bad_forms = [
        "_ds=1&username=admin%0aadmin&_de=1",
        "_ds=1&username=admin%0Dadmin&_de=1",
        "_ds=1&username=a%00b&_de=1",
        "_ds=1&username=a%7fb&_de=1",
        "_ds=1&username=a\nb&_de=1",
        "_ds=1&username=a\tb&_de=1",
        "_ds=1&x=%zz&_de=1",
        "_ds=1&x=%4&_de=1",
        "_ds=1&x=1&_de=%",
        "_ds=1&novalue&_de=1",
        "_ds=1&&_de=1",
        "_ds=1&_de=1&",
        "_ds=1&=v&_de=1",
        "_ds=1&na me=v&_de=1",
        "_ds=1&srvHost=1.1.1.1;reboot&_de=1",
        "_ds=1&srvHost=1.1.1.1%3Breboot&_de=1",
        "_ds=1&srvHost=$(reboot)&_de=1",
        "_ds=1&srvHost=%60reboot%60&_de=1",
        "_ds=1&srvHost=-h&_de=1",
        "_ds=1&srvHost=a+b&_de=1",
        "_ds=1&srvHost=a%20b&_de=1",
        "_ds=1&srvHost=a|b&_de=1",
        "_ds=1&host=a/b&_de=1",
        "_ds=1&dstFileName=../etc/passwd&_de=1",
        "_ds=1&dstFileName=a/../b&_de=1",
        "_ds=1&srcFileName=a%20b&_de=1",
        "_ds=1&srcFileName=-x&_de=1",
        "_ds=1&descr=a%22b&_de=1",
        "_ds=1&descr=a'b&_de=1",
        "_ds=1&descr=a%5Cb&_de=1",
        "_ds=1&descr=a%26b&_de=1",
        "_ds=1&descr=a%3Cb&_de=1",
        "_ds=1&descr=a%24b&_de=1",
        "_ds=1&ttl=3%3Bid",
        "_ds=1&srvHost=1.1.1.1%3Bid",
        "_ds=1&srvHost=a;b",
        "_ds=1&cmd=a_b&cmd=c_d&_de=1",
    ]
    for form in bad_forms:
        for wrap in (True, False):
            code, out, _ = c.set("cmd=diag_traceroute", form, wrap=wrap)
            assert refused(out), (form, wrap, out)
    good_forms = [
        FORM,
        "_ds=1&empty=1&_de=1",
        "_ds=1&srvHost=fe80::1&ttl=30&_de=1",
        "_ds=1&srvHost=time.example.org&_de=1",
        "_ds=1&dstFileName=dir/switch-1.cfg&srcFileName=fw_3.5.bin&_de=1",
        "_ds=1&password=%24%28id%29%3B%60x%60%7C%26%22%27&community=a'b&_de=1",
        "_ds=1&descr=%D0%BF%D0%BE%D1%80%D1%82+1+(uplink)%2C+10G!&_de=1",
        "_ds=1&result=traceroute+to+1.1.1.1%0D%0A+1++*+*+*%0D%0A&srvHost=1.1.1.1&_de=1",
        "_ds=1&membership_1=on&vlan[]=5&a.b-c=1&_de=1",
        "_ds=1&x=&_de=1",
        "_ds=1&_de=1",
    ]
    for form in good_forms:
        for wrap in (True, False):
            code, out, body = c.set("cmd=diag_traceroute", form, wrap=wrap)
            assert out.startswith(b"REAL set.cgi"), (form, wrap, out)
            assert hashlib.sha256(body).hexdigest().encode() in out, (form, out)
    # The stock parser cuts the body at '&' and '=' without knowing the JSON
    # object around the form text: the brackets must land in the two
    # markers. Form text without them is fine only when sent bare.
    for form in ("_ds=1&x=1&y=", "_ds=1&srvHost=1.1.1.1", "srvHost=1.1.1.1&_de=1",
                 "srvHost=1.1.1.1", "_ds=1&srvHost=1.1.1.1&_de=2", "_ds=1&srvHost=1.1.1.1&x_de=1",
                 "x_ds=1&srvHost=1.1.1.1&_de=1", "_ds=1", "_de=1", ""):
        code, out, _ = c.set("cmd=diag_traceroute", form, wrap=True)
        assert refused(out) and b"malformed request" in out, (form, out)
    for form in ("_ds=1&x=1&y=", "_ds=1&srvHost=1.1.1.1", "srvHost=1.1.1.1&_de=1"):
        code, out, body = c.set("cmd=diag_traceroute", form, wrap=False)
        assert out.startswith(b"REAL set.cgi"), (form, out)
    for body in (b'{"_ds=1&srvHost=1.1.1.1&_de=1":{}} ', b'{"_ds=1&srvHost=1.1.1.1&_de=1":{}',
                 b'{"_ds=1&srvHost=1.1.1.1&_de=1":[]}', b' {"_ds=1&srvHost=1.1.1.1&_de=1":{}}',
                 b'{"', b'{"":{}}', b'{"_ds=1&_de=1":{}}x'):
        code, out, _ = c.set("cmd=diag_traceroute", body, wrap=False)
        assert refused(out), (body, out)
    code, out, _ = c.set("cmd=diag_traceroute", "_ds=1&password=a%0Ab&_de=1")
    assert refused(out), out

    # Body delivered through a pipe is handed on unchanged as well.
    code, out, body = c.set("cmd=port_portEdit", FORM, stdin_pipe=True)
    assert out.startswith(b"REAL set.cgi") and hashlib.sha256(body).hexdigest().encode() in out, out

    # Size limits of the stock parser.
    filler = "_ds=1&descr=" + "a" * (0xdc00 - 2 - len("_ds=1&descr=") - len("&_de=1")) + "&_de=1"
    assert len(filler) == 0xdc00 - 2
    code, out, body = c.set("cmd=port_portEdit", filler, wrap=False)
    assert out.startswith(b"REAL set.cgi") and hashlib.sha256(body).hexdigest().encode() in out
    code, out, _ = c.set("cmd=port_portEdit", filler + "a", wrap=False)
    assert refused(out) and b"too large" in out, out
    code, out, _ = c.set("cmd=port_portEdit", filler + "a" * 70000, wrap=False, stdin_pipe=True)
    assert refused(out) and b"too large" in out, out
    many = "&".join("p%d=1" % i for i in range(4097))
    code, out, _ = c.set("cmd=port_portEdit", many, wrap=False)
    assert refused(out) and b"too many" in out, out

    for query in ("dummy=1", "cmd=nounderscore", "cmd=a_b&cmd=c_d", "cmd=port_portEdit&x=%0a",
                  "cmd=port_portEdit&" + "&".join("p%d=1" % i for i in range(8))):
        code, out, _ = c.set(query, FORM)
        assert refused(out), (query, out)
    code, out, _ = c.set("cmd=port_portEdit", FORM, method="GET")
    assert refused(out) and b"method not allowed" in out, out
    with open(box.path("var/cg/guard.log")) as f:
        log = f.read()
    assert " 192.0.2.5 set.cgi diag_traceroute bad-body\n" in log, log[:400]


def uptime_now():
    with open("/proc/uptime") as f:
        return int(float(f.read().split()[0]))


def test_command_table(box):
    """Only the commands of the stock programs, spelled out in full, get through."""
    c = Client(box)
    c.login()
    # The stock dispatcher takes any beginning of a category name.
    short_get = ("sn_XXcommunity", "s_XXXcommunity", "sy_Xacct", "f_XXXcfg", "h_XXXdebug",
                 "r_XXXXXsrv", "rm_XXevent", "sys_nothing", "swg_phyx", "xswg_phy",
                 "SYS_sysinfo", "sys_SYSINFO", "a_b", "file_backup")
    for cmd in short_get:
        code, out = c.get("cmd=" + cmd)
        assert out == b"\n\n", (cmd, out)
    short_set = ("f_XXXbackup", "fi_XXbackup", "p_XXXportEdit", "sy_Xreboot", "h_XXXsave",
                 "sys_sysinfoX", "sys_acct", "a_b")
    for cmd in short_set:
        code, out, _ = c.set("cmd=" + cmd, FORM)
        assert out == b"\n\n", (cmd, out)
    with open(box.path("var/cg/guard.log")) as f:
        log = f.read()
    assert log.count(" unknown-cmd\n") == len(short_get) + len(short_set), log
    assert " get.cgi sn_XXcommunity unknown-cmd\n" in log, log
    # A browser without a session learns nothing about the tables.
    stranger = Client(box, addr="192.0.2.44")
    code, out = stranger.get("cmd=sn_XXcommunity")
    assert out == NOT_AUTH, out
    code, out, _ = stranger.set("cmd=f_XXXbackup", FORM)
    assert out == NOT_AUTH, out
    code, out, _ = stranger.set("cmd=sys_lang", "_ds=1&lang=cn&_de=1")
    assert out == NOT_AUTH, out
    # A read-only account cannot ask for a hidden page under another name.
    reader = Client(box, addr="192.0.2.45")
    reader.login(privilege=1)
    for cmd in ("sn_XXcommunity", "sy_Xacct", "f_XXXcfg", "rm_XXevent"):
        code, out = reader.get("cmd=" + cmd)
        assert out == b"\n\n", (cmd, out)
    # Every name of the tables is let through, to the right program.
    source = open(SRC).read()
    for table, run in (("STOCK_GET_COMMANDS", lambda n: c.get("cmd=" + n)[1]),
                       ("STOCK_SET_COMMANDS", lambda n: c.set("cmd=" + n, FORM)[1])):
        block = source.split("static const char *const %s[] = {" % table)[1].split("};")[0]
        names = [n.strip().strip('"') for n in block.replace("\n", " ").split(",") if n.strip()]
        assert len(names) >= 250 and names == sorted(names) and len(set(names)) == len(names), table
        for name in names[::7] + names[-1:]:
            if name in ("home_loginStatus", "home_loginAuth", "home_logout", "home_empty"):
                continue
            out = run(name)
            assert out.startswith(b"REAL "), (table, name, out)


def test_login_table_full(box):
    """Logins that were started and left do not keep the next one out."""
    now = uptime_now()
    os.makedirs(box.path("var/cg"))
    names = []
    for i in range(512):
        name = "s_http_10.9.%d.%d_1" % (i // 250, i % 250 + 1)
        names.append(name)
        with open(box.path("var/cg/" + name), "w") as f:
            f.write("A -\nP %032x\nT %d\n" % (i + 1, now - (2 if i == 300 else 0)))
    c = Client(box, addr="192.0.2.60")
    code, out, _ = c.set("cmd=home_loginAuth&dummy=1", "_ds=1&username=admin&password=x&_de=1")
    assert out.split(b"\n")[1] == b"REAL set.cgi argc=0 args=", out
    left = [n for n in os.listdir(box.path("var/cg")) if n.startswith("s_")]
    assert len(left) == 512 and names[300] not in left, (len(left), names[300] in left)
    assert os.path.exists(c.state_file())
    with open(box.path("var/cg/guard.log")) as f:
        assert " 192.0.2.60 set.cgi home_loginAuth state-evict\n" in f.read()
    # The login that made room goes on to its result.
    with open(c.status_file(), "w") as f:
        f.write("1")
    with open(c.session_file(), "w") as f:
        f.write("15\n100\n100\n0\nadmin\n")
    code, out = c.get("cmd=home_loginStatus&dummy=2")
    assert out == b'\n\n{"data":{"status":"ok"}}', out
    # A place with a stock session is not given up: with every other place
    # held by a session the next login is refused.
    for name in left:
        with open(box.path("tmp/login_" + name[2:]), "w") as f:
            f.write("15\n100\n100\n0\nadmin\n")
    late = Client(box, addr="192.0.2.61")
    code, out, _ = late.set("cmd=home_loginAuth&dummy=1", "_ds=1&username=admin&password=x&_de=1")
    assert refused(out) and b"too many login attempts" in out, out
    # A login with a start time ahead of the clock counts as given up.
    for name in left:
        os.unlink(box.path("tmp/login_" + name[2:]))
        if name != os.path.basename(c.state_file()):
            with open(box.path("var/cg/" + name), "w") as f:
                f.write("A -\nP %032x\nT %d\n" % (7, now + 100000))
    code, out, _ = late.set("cmd=home_loginAuth&dummy=1", "_ds=1&username=admin&password=x&_de=1")
    assert out.split(b"\n")[1] == b"REAL set.cgi argc=0 args=", out
    left = [n for n in os.listdir(box.path("var/cg")) if n.startswith("s_")]
    assert len(left) == 1, left


def test_origin(box):
    c = Client(box)
    c.login()
    cases = [
        ("same", None, True),
        (None, "http://%s/home.html?ver=1" % HOST, True),
        (None, "http://%s" % HOST, True),
        (None, None, False),
        ("null", None, False),
        ("null", "http://%s/home.html" % HOST, False),
        ("http://evil.example", None, False),
        ("http://evil.example", "http://%s/home.html" % HOST, False),
        ("https://%s" % HOST, None, False),
        ("http://%s.evil.example" % HOST, None, False),
        ("http://%s:8080" % HOST, None, False),
        ("http://%s@evil.example" % HOST, None, False),
        (None, "http://evil.example/http://%s/" % HOST, False),
        (None, "http://%s.evil.example/" % HOST, False),
    ]
    for origin, referer, ok in cases:
        extra = {"HTTP_REFERER": referer} if referer else None
        code, out, _ = c.set("cmd=port_portEdit", FORM, origin=origin, extra=extra)
        if ok:
            assert out.startswith(b"REAL set.cgi"), (origin, referer, out)
        else:
            assert refused(out) and b"another site" in out, (origin, referer, out)
    code, out, _ = c.set("cmd=port_portEdit", FORM, extra={"HTTP_HOST": None})
    assert refused(out), out
    code, out, _ = c.set("cmd=port_portEdit", FORM, origin="http://SWITCH.lan",
                         extra={"HTTP_HOST": "switch.lan"})
    assert out.startswith(b"REAL set.cgi"), out
    # The login request itself is bound to the origin too.
    fresh = Client(box, addr="192.0.2.6")
    code, out, _ = fresh.set("cmd=home_loginAuth", "_ds=1&username=a&password=b&_de=1",
                             origin="http://evil.example")
    assert refused(out) and not fresh.cookies, out


def test_privilege(box):
    user = Client(box, addr="192.0.2.7")
    user.login(privilege=1)
    code, out = user.get("cmd=sys_sysinfo")
    assert out.startswith(b"REAL get.cgi"), out
    code, out = user.get("cmd=home_main")
    assert out.startswith(b"REAL get.cgi"), out
    for cmd in ("sys_acct", "sys_acctAdd", "snmp_community", "snmp_user", "radius_srv",
                "tacplus_srv", "aaa_login", "authmgr_port", "file_bakStatus", "file_cfg",
                "home_debug", "rmon_event", "rmon_eventAdd"):
        code, out = user.get("cmd=" + cmd)
        assert refused(out) and b"administrator" in out, (cmd, out)
    for cmd in ("rmon_statistics", "port_port", "lldp_neighbor"):
        code, out = user.get("cmd=" + cmd)
        assert out.startswith(b"REAL get.cgi"), (cmd, out)
    for cmd in ("port_portEdit", "sys_acctAdd", "file_backup", "diag_traceroute", "sys_reboot",
                "sys_lang"):
        code, out, _ = user.set("cmd=" + cmd, FORM)
        assert refused(out) and b"administrator" in out, (cmd, out)
    for name in ("httpupload.cgi", "httprestorecfg.cgi", "httpuploadbakcfg.cgi",
                 "httpuploadruncfg.cgi"):
        code, out = box.run(name, user.env("POST", ""), body=b"image")
        assert code == 1 and out == b"\n\nNot authorized", (name, out)
    code, out, _ = user.set("cmd=home_logout", "_ds=1&empty=1&_de=1")
    assert out.startswith(b"REAL set.cgi"), out
    code, out = user.get("cmd=sys_sysinfo")
    assert out == NOT_AUTH, out


def test_upload(box):
    c = Client(box, addr="192.0.2.8")
    names = ("httpupload.cgi", "httprestorecfg.cgi", "httpuploadbakcfg.cgi", "httpuploadruncfg.cgi")
    for name in names:
        code, out = box.run(name, c.env("POST", ""), body=b"image")
        assert code == 1 and out == b"\n\nNot authorized", (name, out)
    c.login()
    image = (b"------WebKitFormBoundary7MA4YWxk\r\n"
             b'Content-Disposition: form-data; name="filename"; filename="startup.cfg"\r\n'
             b"Content-Type: application/octet-stream\r\n\r\n" +
             b"\x93\x00\x00\x00" + bytes(range(256)) * 24 +
             b"\r\n------WebKitFormBoundary7MA4YWxk--\r\n")
    assert len(image) > 4096
    sha = hashlib.sha256(image).hexdigest().encode()
    for name in names:
        code, out = box.run(name, c.env("POST", "", extra={"UP_STS": "done"}), body=image)
        assert code == 0 and out.startswith(b"REAL " + name.encode()) and sha in out, (name, out)
        code, out = box.run(name, c.env("POST", "", origin="http://evil.example"), body=image)
        assert code == 1 and out == b"\n\nNot authorized", (name, out)
        code, out = box.run(name, c.env("POST", "", origin=None), body=image)
        assert code == 1 and out == b"\n\nNot authorized", (name, out)
        code, out = box.run(name, c.env("GET", ""), body=image)
        assert code == 1 and out == b"\n\nNot authorized", (name, out)
    thief = Client(box, addr="192.0.2.8")
    code, out = box.run("httpupload.cgi", thief.env("POST", ""), body=image)
    assert code == 1 and out == b"\n\nNot authorized", out

    # The three stock programs for configuration files read lines of at
    # most 199 characters until one begins with "Content-Type" and never
    # see the end of their input: a body without such a line is kept away.
    config_names = names[1:]
    part = b"Content-Type: text/plain\r\n\r\nhostname x\r\n"
    found = [
        part,
        b"a" * 199 + part,                      # begins a buffer of the stock reader
        b"a" * 398 + part,
        b"a" * 100 + b"\n" + b"b" * 199 + part,
        b"\n" * 3000 + part,
    ]
    lost = [
        b"",
        b"image",
        b"content-type: text/plain\r\n\r\nx",   # the stock reader compares the case
        b" Content-Type: text/plain\r\n\r\nx",
        b"a" * 198 + part,                      # in the middle of a buffer
        b"a" * 200 + part,
        b"Content-Typ",
        b"x: Content-Type\r\n\r\nx",
        b"\n" * 4090 + part,                    # past the part that is looked at
        b"a\n" * 2048 + part,
    ]
    for name in config_names:
        for body in found:
            code, out = box.run(name, c.env("POST", ""), body=body)
            assert code == 0 and out.startswith(b"REAL " + name.encode()), (name, body[:40], out)
            assert hashlib.sha256(body).hexdigest().encode() in out, (name, body[:40], out)
        for body in lost:
            code, out = box.run(name, c.env("POST", ""), body=body)
            assert code == 1 and out == b"\n\nNot a file upload", (name, body[:40], out)
        # The web server hands a body of up to 4095 bytes over through a
        # pipe: it is looked at and handed on in full all the same.
        short = part + bytes(range(256)) * 15
        assert len(short) < 4096
        for body in found + [short, b"a" * (4095 - len(part)) + b"\n" + part[:-1]]:
            assert len(body) <= 4095
            code, out = box.run(name, c.env("POST", ""), body=body, stdin_pipe=True)
            assert code == 0 and out.startswith(b"REAL " + name.encode()), (name, body[:40], out)
            assert hashlib.sha256(body).hexdigest().encode() in out, (name, body[:40], out)
        for body in lost:
            code, out = box.run(name, c.env("POST", ""), body=body, stdin_pipe=True)
            assert code == 1 and out == b"\n\nNot a file upload", (name, body[:40], out)
        # A longer body from a pipe (the web server uses a file for those)
        # could not be handed on in full and is refused.
        code, out = box.run(name, c.env("POST", ""), body=image, stdin_pipe=True)
        assert code == 1 and out == b"\n\nNot a file upload", (name, out)
    # The firmware upload program has no such loop and is not looked at.
    code, out = box.run("httpupload.cgi", c.env("POST", ""), body=b"image")
    assert code == 0 and out.startswith(b"REAL httpupload.cgi"), out
    with open(box.path("var/cg/guard.log")) as f:
        assert " httprestorecfg.cgi - upload-form\n" in f.read()


def test_login_cgi(box):
    code, out = box.run("login.cgi", {}, args=["1234"])
    assert code == 0 and out == b"REAL login.cgi argc=1 args=1234\n", out
    code, out = box.run("login.cgi", {"REQUEST_METHOD": "GET", "REMOTE_ADDR": "192.0.2.5"},
                        args=["1234"])
    assert b"REAL" not in out and out.startswith(b"Status: 404"), out
    code, out = box.run("login.cgi", {"GATEWAY_INTERFACE": "CGI/1.1"}, args=["1234"])
    assert b"REAL" not in out, out
    for args in ([], ["12x"], ["1", "2"], [""], ["-1"]):
        code, out = box.run("login.cgi", {}, args=args)
        assert b"REAL" not in out and code != 0, (args, out)


def test_logout(box):
    c = Client(box, addr="192.0.2.9")
    c.login()
    code, out, _ = c.set("cmd=home_logout", "_ds=1&empty=1&_de=1")
    assert out.startswith(b"REAL set.cgi"), out
    assert os.path.exists(c.session_file())
    code, out = c.get("cmd=sys_sysinfo")
    assert out == NOT_AUTH, out
    code, out = c.get("cmd=home_loginStatus")
    assert b'"status":"fail"' in out, out


def test_changes_sent_with_get(box):
    """Save and Logout in the top bar are GET requests to set.cgi."""
    page = {"HTTP_REFERER": "http://%s/home.html" % HOST}
    c = Client(box, addr="192.0.2.21")
    c.login()

    def get_set(client, query, extra=page):
        code, out, _ = client.set(query, "", wrap=False, method="GET", origin=None, extra=extra)
        return out

    out = get_set(c, "cmd=home_save&dummy=1700000000000")
    assert out.startswith(b"REAL set.cgi"), out
    assert hashlib.sha256(b"").hexdigest().encode() in out, out
    # Only these two commands; an ordinary change stays a POST.
    for query in ("cmd=port_portEdit", "cmd=sys_acct", "cmd=home_loginAuth", "cmd=file_backup"):
        out = get_set(c, query)
        assert refused(out) and b"method not allowed" in out, (query, out)
    # The same rules as for a POST: this device's page, the session cookie,
    # administrator rights.
    for extra in (None, {"HTTP_REFERER": "http://evil.example/home.html"},
                  {"HTTP_ORIGIN": "http://evil.example"}):
        out = get_set(c, "cmd=home_save", extra=extra)
        assert refused(out) and b"another site" in out, (extra, out)
    stranger = Client(box, addr="192.0.2.21")
    assert get_set(stranger, "cmd=home_save") == NOT_AUTH
    guest = Client(box, addr="192.0.2.22")
    guest.login(privilege=1)
    out = get_set(guest, "cmd=home_save")
    assert refused(out) and b"administrator" in out, out
    for method in ("HEAD", "PUT", "DELETE", "OPTIONS"):
        code, out, _ = c.set("cmd=home_save", "", wrap=False, method=method, origin=None,
                             extra=page)
        assert refused(out) and b"method not allowed" in out, (method, out)

    out = get_set(c, "cmd=home_logout&dummy=1700000000001")
    assert out.startswith(b"REAL set.cgi"), out
    code, out = c.get("cmd=sys_sysinfo")
    assert out == NOT_AUTH, out
    # A guest may log out.
    out = get_set(guest, "cmd=home_logout")
    assert out.startswith(b"REAL set.cgi"), out


def test_request_context(box):
    # HTTPS: its own cookie name, session files and origin scheme.
    s = Client(box, addr="192.0.2.11", https=True)
    code, out, _ = s.set("cmd=home_loginAuth", "_ds=1&username=admin&password=x&_de=1")
    assert out.startswith(b"Set-Cookie: swsids=") and b"; Secure\r\n" in out, out
    with open(s.status_file(), "w") as f:
        f.write("1")
    with open(s.session_file(), "w") as f:
        f.write("15\n1\n1\n0\nadmin\n")
    code, out = s.get("cmd=home_loginStatus")
    assert b'"status":"ok"' in out, out
    code, out = s.get("cmd=sys_sysinfo")
    assert out.startswith(b"REAL get.cgi"), out
    plain = Client(box, addr="192.0.2.11")
    plain.cookies = {"swsid": s.cookies["swsids"], "swsids": s.cookies["swsids"]}
    code, out = plain.get("cmd=sys_sysinfo")
    assert out == NOT_AUTH, out
    code, out, _ = s.set("cmd=port_portEdit", FORM, origin="http://%s" % HOST)
    assert refused(out), out

    # IPv4-mapped address: the stock programs strip the prefix for the
    # session file but not for the login result file.
    m = Client(box, addr="::ffff:192.0.2.12")
    m.login()
    assert os.path.exists(box.path("tmp/login_http_192.0.2.12_1"))
    assert os.path.exists(box.path("var/cg/s_http_192.0.2.12_1"))
    code, out = m.get("cmd=sys_sysinfo")
    assert out.startswith(b"REAL get.cgi"), out

    v6 = Client(box, addr="fe80::1a4b:1")
    v6.login()
    code, out = v6.get("cmd=sys_sysinfo")
    assert out.startswith(b"REAL get.cgi"), out

    # Browser families keep separate sessions, as in the stock firmware.
    ff = Client(box, addr="192.0.2.12", ua=FIREFOX, ua_id=2)
    ff.cookies = dict(m.cookies)
    code, out = ff.get("cmd=sys_sysinfo")
    assert out == NOT_AUTH, out
    nua = Client(box, addr="192.0.2.13", ua=None, ua_id=0)
    nua.login()
    code, out = nua.get("cmd=sys_sysinfo")
    assert out.startswith(b"REAL get.cgi"), out

    for addr in ("", "192.0.2.5/../x", "192.0.2.5 x", "a" * 80, "::ffff:", "192.0.2.5\n"):
        bad = Client(box, addr=addr)
        code, out = bad.get("cmd=home_login")
        assert b"REAL" not in out and out.startswith(b"Status: 400"), (addr, out)

    # Damaged state files are read as empty.
    d = Client(box, addr="192.0.2.14")
    os.makedirs(box.path("var/cg"), exist_ok=True)
    for junk in (b"", b"A x\nP y\nT z\n", b"\x00" * 300, b"A " + b"f" * 200 + b"\n"):
        with open(d.state_file(), "wb") as f:
            f.write(junk)
        d.cookies = {"swsid": "f" * 32}
        code, out = d.get("cmd=sys_sysinfo")
        assert out == NOT_AUTH, (junk, out)

    code, out = box.run("swguard", {})
    assert code == 2 and b"REAL" not in out, out


def test_sweeper(box):
    c = Client(box, addr="192.0.2.15")
    c.login()
    os.symlink("/nonexistent/system-firmware.bin", box.path("webtmp/system-firmware.bin"))
    with open(box.path("webtmp/running-config"), "w") as f:
        f.write("x")
    start = time.time()
    code, out, _ = c.set("cmd=file_backup", "_ds=1&fileType=1&_de=1")
    elapsed = time.time() - start
    assert out.startswith(b"REAL set.cgi"), out
    assert elapsed < 2.0, elapsed
    assert len(os.listdir(box.path("webtmp"))) == 2
    time.sleep(1.5)
    with open(box.path("webtmp/ram.log"), "w") as f:
        f.write("y")
    # A second request while the first sweeper runs must not disturb it.
    code, out, _ = c.set("cmd=file_backup", "_ds=1&fileType=1&_de=1")
    assert out.startswith(b"REAL set.cgi"), out
    time.sleep(3.0)
    assert os.listdir(box.path("webtmp")) == ["ram.log"], os.listdir(box.path("webtmp"))
    time.sleep(3.5)
    assert os.listdir(box.path("webtmp")) == []
    time.sleep(4.0)
    # The sweeper has gone; the next download starts a new one.
    with open(box.path("webtmp/flash.log"), "w") as f:
        f.write("z")
    code, out, _ = c.set("cmd=file_backup", "_ds=1&fileType=1&_de=1")
    time.sleep(6.0)
    assert os.listdir(box.path("webtmp")) == []
    # The diagnostic bundle is linked by the status request of its page; a
    # read-only account can ask for it as well.
    time.sleep(1.0)
    reader = Client(box, addr="192.0.2.16")
    reader.login(privilege=1)
    for client, ask in ((c, lambda: c.get("cmd=diag_techGenStatus&dummy=1")[1]),
                        (reader, lambda: reader.get("cmd=diag_techGenStatus")[1]),
                        (c, lambda: c.set("cmd=diag_techGen", "_ds=1&empty=1&_de=1")[1]),
                        (c, lambda: c.get("cmd=file_bakStatus")[1])):
        os.symlink("/nonexistent/tech-support", box.path("webtmp/tech-support"))
        out = ask()
        assert out.startswith(b"REAL "), out
        time.sleep(6.5)
        assert os.listdir(box.path("webtmp")) == [], os.listdir(box.path("webtmp"))
    # Other requests start no sweeper.
    os.symlink("/nonexistent/tech-support", box.path("webtmp/tech-support"))
    code, out = c.get("cmd=sys_sysinfo")
    time.sleep(5.0)
    assert os.listdir(box.path("webtmp")) == ["tech-support"]


def test_boot(box):
    stock_key = b"-----BEGIN PRIVATE KEY-----\nstock\n-----END PRIVATE KEY-----\n"
    with open(box.path("etc/ssl_key.pem"), "wb") as f:
        f.write(stock_key)
    fake_ssl = box.path("bin/openssl")
    fake_keygen = box.path("bin/ssh-keygen")
    ssh_dir = box.path("mnt/ssh")

    def install(path, script):
        if os.path.lexists(path):
            os.unlink(path)
        with open(path, "w") as f:
            f.write(script)
        os.chmod(path, 0o755)

    def put(name, text, mode=None):
        with open(os.path.join(ssh_dir, name), "w") as f:
            f.write(text)
        if mode is not None:
            os.chmod(os.path.join(ssh_dir, name), mode)

    def boot():
        code, out = box.run("swguard", {}, args=["boot"])
        assert code == 0, out
        return out

    # Stands in for the three ways the filter calls openssl. A pair made by
    # one call carries the same number; "pkey" and "x509" print the number
    # of the file they are given, and fail on a file without one.
    record = box.path("tmp/argv")
    ok_ssl = ("#!/bin/sh\n"
              "if [ \"$1\" = req ]; then\n"
              " printf '%%s\\n' \"$HOME\" \"$@\" > %(record)s\n"
              " n=$(cat %(record)s.serial 2>/dev/null || echo 0); n=$((n + 1)); echo $n > %(record)s.serial\n"
              " while [ $# -gt 0 ]; do case \"$1\" in\n"
              "  -out) echo \"CERT pub=$n\" > \"$2\"; shift;;\n"
              "  -keyout) echo \"KEY pub=$n\" > \"$2\"; shift;;\n esac; shift; done\n"
              " exit 0\nfi\n"
              "echo \"$@\" >> %(record)s.checks\n"
              "pub=$(sed -n 's/.*pub=//p' \"$3\")\n"
              "[ -n \"$pub\" ] || exit 1\n"
              "echo \"PUBLIC $pub\"\n" % {"record": record})
    ok_keygen = ("#!/bin/sh\nprintf '%%s\\n' \"$@\" > %s.ssh\n"
                 "while [ $# -gt 0 ]; do case \"$1\" in\n"
                 " -f) echo HOSTKEY > \"$2\"; echo HOSTPUB > \"$2.pub\"; shift;;\nesac; shift; done\n"
                 % record)
    install(fake_ssl, ok_ssl)
    install(fake_keygen, ok_keygen)

    # 1. The shared factory pair is in place: replaced.
    put("ssl_key.pem", stock_key.decode())
    put("ssl_cert.pem", "stock cert\n")
    put("http_rsa_key", "login page key\n", 0o644)
    assert boot() == b"swguard: TLS key new; SSH ECDSA host key new\n"
    assert open(box.path("mnt/ssh/ssl_key.pem")).read() == "KEY pub=1\n"
    assert open(box.path("mnt/ssh/ssl_cert.pem")).read() == "CERT pub=1\n"
    assert oct(os.stat(box.path("mnt/ssh/ssl_key.pem")).st_mode & 0o777) == "0o600"
    assert open(box.path("mnt/ssh/ssh_host_ecdsa_key")).read() == "HOSTKEY\n"
    assert open(box.path("mnt/ssh/ssh_host_ecdsa_key.pub")).read() == "HOSTPUB\n"
    assert oct(os.stat(box.path("mnt/ssh/ssh_host_ecdsa_key")).st_mode & 0o777) == "0o600"
    assert oct(os.stat(box.path("mnt/ssh/http_rsa_key")).st_mode & 0o777) == "0o600"
    argv = open(record).read().split("\n")
    assert argv[0] == box.path("var/cg"), argv
    assert argv[1:4] == ["req", "-new", "-x509"] and "rsa:2048" in argv and "-nodes" in argv, argv
    assert argv[argv.index("-config") + 1] == box.path("usr/local/ssl/openssl.cnf"), argv
    keygen_argv = open(record + ".ssh").read().split("\n")
    assert keygen_argv[:7] == ["-q", "-t", "ecdsa", "-b", "256", "-N", ""], keygen_argv
    assert keygen_argv[8] == box.path("mnt/ssh/ssh_host_ecdsa_key_new"), keygen_argv
    files = ["http_rsa_key", "ssh_host_ecdsa_key", "ssh_host_ecdsa_key.pub", "ssl_cert.pem",
             "ssl_key.pem"]
    assert sorted(os.listdir(ssh_dir)) == files
    assert not os.path.exists(record + ".checks")

    # 2. A unit pair is in place and its halves belong together: kept. Files
    #    left under the temporary names by a start that lost power go away.
    put("ssl_key.pem_new", "KEY pub=55\n", 0o600)
    put("ssl_cert.pem_new", "CERT pub=55\n")
    assert boot() == b"swguard: TLS key kept; SSH ECDSA host key kept\n"
    assert open(box.path("mnt/ssh/ssl_key.pem")).read() == "KEY pub=1\n"
    assert sorted(os.listdir(ssh_dir)) == files
    checks = open(record + ".checks").read().split("\n")
    assert checks[0] == "pkey -in %s -pubout" % box.path("mnt/ssh/ssl_key.pem"), checks
    assert checks[1] == "x509 -in %s -noout -pubkey" % box.path("mnt/ssh/ssl_cert.pem"), checks
    assert sorted(os.listdir(box.path("var/cg"))) == [], os.listdir(box.path("var/cg"))

    # 3. The power failed between the two renames: new key, old certificate.
    #    The web server cannot serve HTTPS with that; a new pair is made.
    put("ssl_key.pem", "KEY pub=77\n", 0o600)
    put("ssl_cert.pem_new", "CERT pub=77\n")
    put("ssh_host_ecdsa_key_new", "half a key")
    out = boot()
    assert out == (b"swguard: TLS key new, the old key and certificate did not belong together; "
                   b"SSH ECDSA host key kept\n"), out
    assert open(box.path("mnt/ssh/ssl_key.pem")).read() == "KEY pub=2\n"
    assert open(box.path("mnt/ssh/ssl_cert.pem")).read() == "CERT pub=2\n"
    assert sorted(os.listdir(ssh_dir)) == files
    assert boot() == b"swguard: TLS key kept; SSH ECDSA host key kept\n"
    # An empty certificate is a missing one: nothing to compare, a new pair.
    put("ssl_cert.pem", "")
    assert boot() == b"swguard: TLS key new; SSH ECDSA host key kept\n"
    assert boot() == b"swguard: TLS key kept; SSH ECDSA host key kept\n"
    # A certificate or a key that cannot be read is no match either.
    put("ssl_cert.pem", "not a certificate\n")
    assert b"TLS key new, the old key" in boot()
    put("ssl_key.pem", "not a key\n", 0o600)
    assert b"TLS key new, the old key" in boot()
    assert open(box.path("mnt/ssh/ssl_key.pem")).read() == "KEY pub=5\n"
    assert open(box.path("mnt/ssh/ssl_cert.pem")).read() == "CERT pub=5\n"

    # 4. A host key file that was cut short under its temporary name does
    #    not count as a key.
    os.unlink(box.path("mnt/ssh/ssh_host_ecdsa_key"))
    put("ssh_host_ecdsa_key_new", "half a key")
    put("ssh_host_ecdsa_key_new.pub", "half")
    assert boot() == b"swguard: TLS key kept; SSH ECDSA host key new\n"
    assert open(box.path("mnt/ssh/ssh_host_ecdsa_key")).read() == "HOSTKEY\n"
    assert sorted(os.listdir(ssh_dir)) == files

    # 5. Nothing there (first start after a factory reset): created.
    shutil.rmtree(ssh_dir)
    assert boot() == b"swguard: TLS key new; SSH ECDSA host key new\n"
    assert sorted(os.listdir(ssh_dir)) == files[1:]

    # 6. The generator fails: the old files stay, no leftovers.
    install(fake_ssl, "#!/bin/sh\nexit 1\n")
    install(fake_keygen, "#!/bin/sh\nexit 1\n")
    shutil.rmtree(ssh_dir)
    os.makedirs(ssh_dir)
    put("ssl_key.pem", stock_key.decode())
    put("ssl_cert.pem", "stock cert\n")
    out = boot()
    assert b"TLS key FAILED" in out and b"host key FAILED" in out, out
    assert open(box.path("mnt/ssh/ssl_key.pem"), "rb").read() == stock_key
    assert sorted(os.listdir(ssh_dir)) == ["ssl_cert.pem", "ssl_key.pem"]
    # The same with a unit pair that cannot be checked: it stays in use.
    put("ssl_key.pem", "KEY pub=9\n", 0o600)
    put("ssl_cert.pem", "CERT pub=9\n")
    out = boot()
    assert b"TLS key FAILED, the files in place stay in use" in out, out
    assert open(box.path("mnt/ssh/ssl_key.pem")).read() == "KEY pub=9\n"
    assert open(box.path("mnt/ssh/ssl_cert.pem")).read() == "CERT pub=9\n"
    assert sorted(os.listdir(ssh_dir)) == ["ssl_cert.pem", "ssl_key.pem"]

    # 7. The generator writes only one of the two files.
    put("ssl_key.pem", stock_key.decode())
    put("ssl_cert.pem", "stock cert\n")
    install(fake_ssl, "#!/bin/sh\nwhile [ $# -gt 0 ]; do case \"$1\" in -out) echo C > \"$2\";; esac; shift; done\n")
    out = boot()
    assert b"TLS key FAILED" in out, out
    assert sorted(os.listdir(ssh_dir)) == ["ssl_cert.pem", "ssl_key.pem"]
    assert open(box.path("mnt/ssh/ssl_cert.pem"), "rb").read() == b"stock cert\n"
    # The host key program writes the key without its public half.
    install(fake_keygen, "#!/bin/sh\nwhile [ $# -gt 0 ]; do case \"$1\" in -f) echo K > \"$2\";; esac; shift; done\n")
    out = boot()
    assert b"host key FAILED, could not put the key in place" in out, out
    assert sorted(os.listdir(ssh_dir)) == ["ssl_cert.pem", "ssl_key.pem"]


PHY_FORM = "_ds=1&swgPorts=%s&swgEn=%d&swgRole=%d&swgOffer=%d&_de=1"
PHY_OK = b'\n\n{"status":"ok","msgType":"sys_org","msg":"PHY options saved."}'
ROLE_AUTO, ROLE_SLAVE, ROLE_MASTER = 0, 1, 2
OFFER_2G5, OFFER_5G, OFFER_10G = 1, 2, 4


def phy_status(out):
    assert out.startswith(b"\n\n"), out
    ports = json.loads(out[2:].decode())["data"]["ports"]
    assert len(ports) == 8, ports
    return ports


def soc_status(out):
    assert out.startswith(b"\n\n"), out
    return json.loads(out[2:].decode())["data"]["soc"]


def test_phy_get(box):
    # te5 linked at 10G as slave, te7 at 1G as master with a partner that
    # offers everything, te6 at 1G with a partner that offers 1G at most,
    # te1 forced slave at 5G, te2 without link, te3 to te8 partly silent.
    box.phy_port(5)
    box.phy_set(5, 30, 0x1a8, 0x2727)
    box.phy_set(5, 30, 0x1a9, 0x0002)
    box.phy_port(7, control=0x6001, status=0x382c, partner=0x4c62, giga=0x7800)
    box.phy_port(6, status=0x302c, partner=0x0000, partner_base=0xc5e1, giga=0x3800)
    box.phy_port(1, control=0xa101, status=0x322c, partner=0x0c40)
    box.phy_port(2, status=0x3600, partner=0, partner_base=0, giga=0)
    c = Client(box)
    code, out = c.get("cmd=swg_phy&dummy=1")
    assert out == NOT_AUTH, out
    c.login(privilege=1)
    code, out = c.get("cmd=swg_phy&dummy=1")
    assert b"REAL" not in out, out
    ports = phy_status(out)
    assert soc_status(out) == -1 and box.soc_writes() == [], out
    assert ports[4] == {"en": 0, "role": 0, "offer": 7, "ok": 1, "link": 1, "speed": 10000,
                        "master": 0, "force": 0, "adv": 7, "lp": 4, "lp1g": 1, "lp100": 1,
                        "temp": 783}, ports[4]
    assert ports[6] == {"en": 0, "role": 0, "offer": 7, "ok": 1, "link": 1, "speed": 1000,
                        "master": 1, "force": 0, "adv": 0, "lp": 7, "lp1g": 1, "lp100": 1,
                        "temp": -1}, ports[6]
    assert ports[5]["lp"] == 0 and ports[5]["lp1g"] == 1 and ports[5]["speed"] == 1000, ports[5]
    assert ports[0]["force"] == ROLE_SLAVE and ports[0]["adv"] == OFFER_5G, ports[0]
    assert ports[0]["speed"] == 5000 and ports[0]["lp"] == OFFER_10G | OFFER_5G, ports[0]
    assert ports[1]["ok"] == 1 and ports[1]["link"] == 0 and ports[1]["lp1g"] == 0, ports[1]
    assert ports[2]["ok"] == 0 and ports[7]["ok"] == 0, ports
    assert box.phy_writes() == []
    code, out = c.get("cmd=swg_phy", method="POST")
    assert refused(out), out
    code, out = box.run("swguard", {}, args=["phy-status"])
    assert code == 0 and json.loads(out.decode())["data"] == {"ports": ports, "soc": -1}, out
    # Before each answer the stock program was asked whether the session
    # lives, as a GET from the same address and without a body.
    with open(box.path("tmp/probe.log")) as f:
        assert f.read() == "GET 192.0.2.5 none\n", "probe log"


def test_phy_session_ended(box):
    """The filter's own command ends with the stock session."""
    for te in range(1, 9):
        box.phy_port(te)
    c = Client(box)
    c.login()
    form = PHY_FORM % ("6", 1, ROLE_SLAVE, 7)
    code, out, _ = c.set("cmd=swg_phy", form, extra={"CONTENT_LENGTH": "44"})
    assert out == PHY_OK, out
    with open(box.path("tmp/probe.log")) as f:
        assert f.read() == "GET 192.0.2.5 none\n", "probe log"
    writes = len(box.phy_writes())
    conf = box.phy_conf()
    # The stock program says that the session has run out.
    with open(box.path("tmp/session-dead"), "w") as f:
        f.write("x")
    code, out = c.get("cmd=swg_phy&dummy=1")
    assert out == NOT_AUTH, out
    code, out, _ = c.set("cmd=swg_phy", PHY_FORM % ("0,1,2", 1, ROLE_MASTER, 1))
    assert out == NOT_AUTH, out
    assert len(box.phy_writes()) == writes and box.phy_conf() == conf
    # The stock program cannot be run, or says nothing: no answer either.
    os.unlink(box.path("tmp/session-dead"))
    real = box.path("sqfs/home/cgi.real/get.cgi")
    os.rename(real, real + ".away")
    code, out = c.get("cmd=swg_phy&dummy=1")
    assert out == NOT_AUTH, out
    with open(real, "w") as f:
        f.write("#!/bin/sh\nexit 0\n")
    os.chmod(real, 0o755)
    code, out, _ = c.set("cmd=swg_phy", form)
    assert out == NOT_AUTH, out
    os.unlink(real)
    os.rename(real + ".away", real)
    code, out = c.get("cmd=swg_phy&dummy=1")
    assert phy_status(out)[6]["en"] == 1, out


def test_phy_temp(box):
    # Tenths of a degree from sign, eight bits of degrees and ten bits of
    # fraction, three of them in the second register; -1 for no reading.
    box.phy_port(5)
    box.phy_port(2, status=0x3600, partner=0, partner_base=0, giga=0)
    c = Client(box)
    c.login(privilege=1)

    def temp(reg, fraction, te=5):
        box.phy_set(te, 30, 0x1a8, reg)
        box.phy_set(te, 30, 0x1a9, fraction)
        port = phy_status(c.get("cmd=swg_phy&dummy=1")[1])[te - 1]
        assert port["ok"] == 1, port
        return port["temp"]

    assert temp(0x245b, 0x0007) == 727
    assert temp(0x2727, 0x0002) == 783
    assert temp(0x2727, 0x0002, te=2) == 783       # a port without link
    assert temp(0x3d00, 0x0000) == 1220
    # The low three bits of the second register count, the others do not.
    assert temp(0x0006, 0x0004) == 1
    assert temp(0x0006, 0x0003) == -1
    assert temp(0x0006, 0xfff4) == 1
    assert temp(0x0006, 0xfff3) == -1
    # Nothing, a sign bit, and readings no working chip gives.
    assert temp(0x0000, 0x0000) == -1
    assert temp(0x8000, 0x0000) == -1
    assert temp(0xffff, 0xffff) == -1
    assert temp(0x4af9, 0x0004) == 1499
    assert temp(0x4af9, 0x0005) == -1
    assert temp(0x7fff, 0x0007) == -1
    # One register that does not answer: no reading, the rest stays.
    assert temp(0x2727, None) == -1
    assert temp(None, 0x0002) == -1
    # A PHY that is silent otherwise is not asked.
    box.phy_set(3, 30, 0x1a8, 0x2727)
    box.phy_set(3, 30, 0x1a9, 0x0002)
    port = phy_status(c.get("cmd=swg_phy&dummy=1")[1])[2]
    assert port["ok"] == 0 and port["temp"] == -1, port
    assert box.phy_writes() == []


SOC_CONTROL, SOC_RESULT = 0x68, 0x6c
SOC_OFF, SOC_ON = 0x00024cd7, 0x00034cd7


def test_soc_temp(box):
    # The thermal meter of the switch chip: degrees in bits 22:16 of the
    # result once the valid bit (24) is up; a meter that is off is turned
    # on and gives nothing yet.
    box.phy_port(5)
    c = Client(box)
    c.login(privilege=1)

    def soc(results, control=SOC_ON):
        box.soc_set(SOC_CONTROL, [control])
        box.soc_set(SOC_RESULT, results)
        out = c.get("cmd=swg_phy&dummy=1")[1]
        assert len(phy_status(out)) == 8
        return soc_status(out)

    assert soc([0x01390014]) == 57
    assert soc([0x03390014]) == 57                 # another flag next to valid
    assert soc([0x01b90014]) == 57                 # bit 23 is not part of it
    assert soc([0x017f0000]) == 127
    assert soc([0x01010000]) == 1
    assert soc([0x01000014]) == -1                 # zero degrees is no reading
    assert soc([0x00390014]) == -1                 # never valid
    assert soc([0x02390014]) == -1                 # the other flag alone
    # The valid bit comes and goes; the first read that has it counts.
    assert soc([0x00390014] * 5 + [0x013a0014, 0x003b0014]) == 58
    assert soc([0x00390014] * 20 + [0x01390014]) == 57
    assert box.soc_writes() == []
    # No result register: nothing to read.
    box.soc_set(SOC_RESULT, None)
    assert soc_status(c.get("cmd=swg_phy&dummy=1")[1]) == -1
    assert box.soc_writes() == []

    # Off: one write that sets the enable bit and keeps the rest, no reading
    # from that call; the next one reads.
    assert soc([0x01390014], control=SOC_OFF) == -1
    assert box.soc_writes() == [(SOC_CONTROL, SOC_ON)], box.soc_writes()
    assert box.soc_get(SOC_CONTROL) == SOC_ON
    assert soc_status(c.get("cmd=swg_phy&dummy=1")[1]) == 57
    assert box.soc_writes() == [(SOC_CONTROL, SOC_ON)], box.soc_writes()
    assert box.phy_writes() == []

    # The start-up step turns the meter on.
    box.soc_set(SOC_CONTROL, [0x00000000])
    code, out = box.run("swguard", {}, args=["phy"])
    assert code == 0 and out == b"", (code, out)
    assert box.soc_writes()[1:] == [(SOC_CONTROL, 0x00010000)], box.soc_writes()
    code, out = box.run("swguard", {}, args=["phy"])
    assert code == 0 and len(box.soc_writes()) == 2, box.soc_writes()
    # Without the registers nothing is written and the step still ends well.
    box.soc_set(SOC_CONTROL, None)
    code, out = box.run("swguard", {}, args=["phy"])
    assert code == 0 and len(box.soc_writes()) == 2, box.soc_writes()


def test_phy_set(box):
    for te in range(1, 8):
        box.phy_port(te)
    box.phy_port(7, control=0x7081, status=0x382c, partner=0x4c62, giga=0x7800)
    form = PHY_FORM % ("6", 1, ROLE_SLAVE, 7)

    stranger = Client(box, addr="192.0.2.8")
    code, out, _ = stranger.set("cmd=swg_phy", form)
    assert out == NOT_AUTH, out
    reader = Client(box, addr="192.0.2.7")
    reader.login(privilege=1)
    code, out, _ = reader.set("cmd=swg_phy", form)
    assert refused(out) and b"administrator" in out, out

    c = Client(box)
    c.login()
    code, out, _ = c.set("cmd=swg_phy", form, method="GET")
    assert refused(out) and b"method not allowed" in out, out
    code, out, _ = c.set("cmd=swg_phy", form, origin="https://evil.example")
    assert refused(out) and b"another site" in out, out
    for bad in ("_ds=1&swgPorts=6&swgEn=1&swgRole=1&_de=1",
                "_ds=1&swgEn=1&swgRole=1&swgOffer=7&_de=1",
                PHY_FORM % ("8", 1, 1, 7), PHY_FORM % ("6,", 1, 1, 7), PHY_FORM % ("", 1, 1, 7),
                PHY_FORM % ("67", 1, 1, 7), PHY_FORM % ("6-7", 1, 1, 7),
                PHY_FORM % ("0,1,2,3,4,5,6,7,0", 1, 1, 7), PHY_FORM % ("6", 2, 1, 7),
                PHY_FORM % ("6", 1, 3, 7), PHY_FORM % ("6", 1, 1, 8),
                "_ds=1&swgPorts=6&swgEn=1&swgRole=10&swgOffer=7&_de=1",
                "_ds=1&swgPorts=6&swgEn=&swgRole=1&swgOffer=7&_de=1"):
        code, out, _ = c.set("cmd=swg_phy", bad)
        assert refused(out) and b"malformed" in out, (bad, out)
    assert box.phy_writes() == [] and box.phy_conf() is None

    # Slave with every speed on te7: the register and a new negotiation.
    code, out, _ = c.set("cmd=swg_phy", form)
    assert out == PHY_OK, out
    assert box.phy_writes() == [(7, "7.20", 0xb181), (7, "7.0", 0x3200)], box.phy_writes()
    assert box.phy_conf() == "7 1 1 7\n", box.phy_conf()
    assert box.phy_get(7, 7, 0) == 0x3000
    # The same choice again changes nothing in the PHY. Form text without
    # the wrapper that the pages put around it is accepted too.
    code, out, _ = c.set("cmd=swg_phy", form, wrap=False)
    assert out == PHY_OK and len(box.phy_writes()) == 2, (out, box.phy_writes())

    # Two ports at once: master, 5G only. te1 had 0x7181.
    code, out, _ = c.set("cmd=swg_phy", PHY_FORM % ("0,6", 1, ROLE_MASTER, OFFER_5G))
    assert out == PHY_OK, out
    assert box.phy_writes()[2:] == [(1, "7.20", 0xe101), (1, "7.0", 0x3200),
                                    (7, "7.20", 0xe101), (7, "7.0", 0x3200)], box.phy_writes()
    assert box.phy_conf() == "1 1 2 2\n7 1 2 2\n", box.phy_conf()

    # Automatic role with a chosen set of speeds clears the manual bit only.
    code, out, _ = c.set("cmd=swg_phy", PHY_FORM % ("6", 1, ROLE_AUTO, OFFER_10G | OFFER_2G5))
    assert out == PHY_OK and box.phy_get(7, 7, 0x20) == 0x7081, (out, box.phy_get(7, 7, 0x20))
    assert box.phy_conf() == "1 1 2 2\n7 1 0 5\n", box.phy_conf()
    # No speed above 1G at all.
    code, out, _ = c.set("cmd=swg_phy", PHY_FORM % ("6", 1, ROLE_AUTO, 0))
    assert out == PHY_OK and box.phy_get(7, 7, 0x20) == 0x6001, out

    # No stored choice any more: te1 negotiates its role again and offers
    # all three speeds, whatever the form says about role and speeds. te2
    # is in that state already and is not written. te4 has a role forced by
    # other means and no stored choice: it is put back as well.
    box.phy_set(4, 7, 0x20, 0xf181)
    before = len(box.phy_writes())
    code, out, _ = c.set("cmd=swg_phy", PHY_FORM % ("0,1,3", 0, ROLE_MASTER, OFFER_5G))
    assert out == PHY_OK, out
    assert box.phy_writes()[before:] == [(1, "7.20", 0x7181), (1, "7.0", 0x3200),
                                         (4, "7.20", 0x7181), (4, "7.0", 0x3200)], box.phy_writes()
    assert box.phy_conf() == "7 1 0 0\n", box.phy_conf()
    code, out, _ = c.set("cmd=swg_phy", PHY_FORM % ("6", 0, ROLE_AUTO, 7))
    assert out == PHY_OK and box.phy_conf() is None, (out, box.phy_conf())
    assert box.phy_get(7, 7, 0x20) == 0x7181, hex(box.phy_get(7, 7, 0x20))

    # Negotiation switched off: the register is written, nothing restarts.
    box.phy_set(3, 7, 0, 0x2000)
    before = len(box.phy_writes())
    code, out, _ = c.set("cmd=swg_phy", PHY_FORM % ("2", 1, ROLE_SLAVE, 7))
    assert out == PHY_OK and box.phy_writes()[before:] == [(3, "7.20", 0xb181)], box.phy_writes()

    # A PHY that does not answer: the choice is kept, the reply says so.
    code, out, _ = c.set("cmd=swg_phy", PHY_FORM % ("7", 1, ROLE_SLAVE, 7))
    assert refused(out) and b"PHY of port 8 did not take them" in out, out
    assert box.phy_conf() == "3 1 1 7\n8 1 1 7\n", box.phy_conf()

    # A damaged file counts as no stored choice and is replaced by the next save.
    with open(box.path("mnt/swguard_phy.conf"), "w") as f:
        f.write("7 1 1 9\njunk\n\x00\x01")
    code, out = c.get("cmd=swg_phy")
    assert all(port["en"] == 0 for port in phy_status(out)), out
    code, out, _ = c.set("cmd=swg_phy", PHY_FORM % ("4", 1, ROLE_AUTO, 7))
    assert out == PHY_OK and box.phy_conf() == "5 1 0 7\n", (out, box.phy_conf())


def test_phy_after_port_edit(box):
    box.phy_port(7, control=0x7081)
    c = Client(box)
    c.login()
    form = "_ds=1&portList=TE7&descp=router&adminSpeed=auto&_de=1"
    # No stored choice: the stock program is run as before.
    with open(box.path("phyfake/vendor-sets"), "w") as f:
        f.write("7081\n")
    code, out, body = c.set("cmd=port_portEdit", form)
    assert out.startswith(b"REAL set.cgi argc=0"), out
    assert hashlib.sha256(body).hexdigest().encode() in out, out
    assert box.phy_writes() == []

    code, out, _ = c.set("cmd=swg_phy", PHY_FORM % ("6", 1, ROLE_SLAVE, OFFER_5G))
    assert out == PHY_OK and box.phy_get(7, 7, 0x20) == 0xa101, out
    before = len(box.phy_writes())
    # The stock handler puts 10G and 2.5G back; the filter restores the
    # stored choice once the stock program is done, with the same reply.
    with open(box.path("phyfake/vendor-sets"), "w") as f:
        f.write("b081\n")
    for stdin_pipe in (False, True):
        code, out, body = c.set("cmd=port_portEdit", form, stdin_pipe=stdin_pipe)
        assert code == 0 and out.startswith(b"REAL set.cgi argc=0"), out
        assert hashlib.sha256(body).hexdigest().encode() in out, out
        assert box.phy_get(7, 7, 0x20) == 0xa101, hex(box.phy_get(7, 7, 0x20))
    assert box.phy_writes()[before:] == [(7, "7.20", 0xa101), (7, "7.0", 0x3200)] * 2
    # Other commands do not get this treatment.
    code, out, _ = c.set("cmd=port_eeeEdit", form)
    assert out.startswith(b"REAL set.cgi") and box.phy_get(7, 7, 0x20) == 0xb081, out

    # Only the ports of the form are looked at. te6 has a stored choice as
    # well and its register has moved away from it (the PHY drops speeds on
    # its own): saving another port must not write it, for the write would
    # restart its link. The stand-in changes the register of te7 only.
    box.phy_port(6, control=0x7181)
    code, out, _ = c.set("cmd=swg_phy", PHY_FORM % ("5", 1, ROLE_SLAVE, OFFER_10G))
    assert out == PHY_OK and box.phy_get(6, 7, 0x20) == 0xb001, hex(box.phy_get(6, 7, 0x20))
    box.phy_set(6, 7, 0x20, 0xa001)
    box.phy_set(7, 7, 0x20, 0xa101)

    def edit(port_list):
        """Writes to te6 and te7 after a port form for port_list."""
        box.phy_set(6, 7, 0x20, 0xa001)
        with open(box.path("phyfake/vendor-sets"), "w") as f:
            f.write("b081\n")
        mark = len(box.phy_writes())
        text = "_ds=1&portList=%s&descp=x&adminSpeed=auto&_de=1" % port_list
        code, out, _ = c.set("cmd=port_portEdit", text)
        assert out.startswith(b"REAL set.cgi"), out
        return sorted(set(w[0] for w in box.phy_writes()[mark:]))

    assert edit("TE1") == []
    assert edit("TE1-TE5") == []
    assert edit("TE1%2CTE8") == []
    assert edit("TE7") == [7]
    assert edit("TE6") == [6]
    assert edit("TE1-TE6") == [6]
    assert edit("TE5-TE7") == [6, 7]
    assert edit("TE1,TE6-TE8") == [6, 7]
    assert edit("te7") == [7]
    # A list that is not understood, or holds a LAG, whose member ports
    # the stock handler sets: every stored port is put back.
    for text in ("LAG1", "TE1,LAG1", "TE9", "TE0", "TE1-", "TE1,", "TE3-TE1", "TE10", "GE1",
                 "TE1&portList=TE2", "", "TE1-TE2-TE3", "1"):
        assert edit(text) == [6, 7], text
    box.phy_set(6, 7, 0x20, 0xa001)
    mark = len(box.phy_writes())
    code, out, _ = c.set("cmd=port_portEdit", "_ds=1&descp=x&_de=1")
    assert sorted(set(w[0] for w in box.phy_writes()[mark:])) == [6, 7]


def test_phy_conf_file(box):
    """Lines of the stored choices are read one by one."""
    for te in range(1, 9):
        box.phy_port(te, control=0x7181)
    c = Client(box)
    c.login()

    def stored(text):
        with open(box.path("mnt/swguard_phy.conf"), "w") as f:
            f.write(text)
        code, out = c.get("cmd=swg_phy&dummy=1")
        return [(i + 1, p["role"], p["offer"]) for i, p in enumerate(phy_status(out)) if p["en"]]

    assert stored("6 1 1 7\n7 1 1 4\n") == [(6, 1, 7), (7, 1, 4)]
    # A line that is not a choice does not take the following lines with it.
    assert stored("\n6 1 1 7\n7 1 1 4\n") == [(6, 1, 7), (7, 1, 4)]
    assert stored("# ports\n6 1 1 7\n\n7 1 1 4\n") == [(6, 1, 7), (7, 1, 4)]
    assert stored("6 1 1 7\r\n7 1 1 4\r\n") == [(6, 1, 7), (7, 1, 4)]
    assert stored("6 1 1 7\n7 1 1 4") == [(6, 1, 7), (7, 1, 4)]
    assert stored("6 1 1 7 \n9 1 1 7\n7 1 3 4\n7 1 1 8\n0 1 1 7\n8 1 2 1\n") == [(8, 2, 1)]
    assert stored("x" * 300) == []
    assert stored("") == []


def test_phy_boot(box):
    # Nothing stored: returns at once.
    started = time.time()
    code, out = box.run("swguard", {}, args=["phy"])
    assert code == 0 and out == b"" and time.time() - started < 2, out

    box.phy_port(7, control=0x7081)
    box.phy_port(3, control=0xb181)
    with open(box.path("mnt/swguard_phy.conf"), "w") as f:
        f.write("7 1 1 7\n3 1 1 7\n8 1 2 2\n")
    # te7 differs and is written once, te3 is as stored, te8 does not answer
    # at first and appears later.
    timer = threading.Timer(2.0, lambda: box.phy_port(8))
    timer.start()
    started = time.time()
    code, out = box.run("swguard", {}, args=["phy"])
    timer.join()
    assert code == 0 and 4 < time.time() - started < 12, time.time() - started
    assert out == b"swguard: PHY options of te7 set\nswguard: PHY options of te8 set\n", out
    assert box.phy_writes() == [(7, "7.20", 0xb181), (7, "7.0", 0x3200),
                                (8, "7.20", 0xe101), (8, "7.0", 0x3200)], box.phy_writes()

    # A PHY that keeps dropping its speed bits is written three times, no more.
    box.reset()
    box.phy_port(7, control=0x6001)
    with open(box.path("mnt/swguard_phy.conf"), "w") as f:
        f.write("7 1 1 7\n")
    stop = threading.Event()

    def drop_speeds():
        while not stop.is_set():
            try:
                if box.phy_get(7, 7, 0x20) != 0xa001:
                    box.phy_set(7, 7, 0x20, 0xa001)
            except (OSError, ValueError):
                pass
            time.sleep(0.05)

    worker = threading.Thread(target=drop_speeds)
    worker.start()
    try:
        code, out = box.run("swguard", {}, args=["phy"])
    finally:
        stop.set()
        worker.join()
    assert out == b"swguard: PHY options of te7 set\n" * 3, out
    assert box.phy_writes().count((7, "7.20", 0xb181)) == 3, box.phy_writes()


TESTS = [test_get_basics, test_login_ok, test_login_refused_then_retry, test_login_overlap,
         test_login_never_started, test_body_filter, test_origin, test_privilege, test_upload,
         test_login_cgi, test_logout, test_changes_sent_with_get, test_request_context,
         test_sweeper, test_boot, test_phy_get, test_phy_temp, test_soc_temp, test_phy_set,
         test_phy_after_port_edit, test_phy_boot, test_command_table, test_login_table_full,
         test_phy_session_ended, test_phy_conf_file]


def main():
    base = tempfile.mkdtemp(prefix="swguard-test-")
    boxes = [Sandbox("native", base, os.environ.get("CC", "cc"),
                     ["-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all"], [])]
    mips_cc = os.environ.get("SWGUARD_MIPS_CC")
    qemu = os.environ.get("SWGUARD_QEMU")
    if mips_cc and qemu:
        boxes.append(Sandbox("mips", base, mips_cc,
                             ["-Os", "-fstack-protector-strong", "-static"], [qemu]))
    else:
        print("note: SWGUARD_MIPS_CC / SWGUARD_QEMU not set, MIPS build not tested")
    failed = 0
    for box in boxes:
        for test in TESTS:
            box.reset()
            try:
                test(box)
                print("PASS %-6s %s" % (box.label, test.__name__))
            except AssertionError as exc:
                failed += 1
                print("FAIL %-6s %s: %r" % (box.label, test.__name__, exc))
            except Exception as exc:  # a crash of the harness is a failure too
                failed += 1
                print("ERROR %-6s %s: %r" % (box.label, test.__name__, exc))
    shutil.rmtree(base, ignore_errors=True)
    print("%d failed" % failed)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
