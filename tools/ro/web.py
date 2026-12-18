#!/usr/bin/env python3
"""Read-only requests to the web interface of the running switch.

    web.py HOST OUTDIR ITEM...

    ITEM   CMD[&name=value...]    page data: GET /cgi/get.cgi?cmd=CMD..., with the session
           anon:CMD[&name=value...]   the same without the session cookie
           /path                  a file of the web tree, without the session

The script logs in when the first item with a session comes up, sends the
items in the given order, one at a time, and logs out at the end whatever
happens. It sends nothing but GET requests, apart from the login and the
logout themselves, and it refuses paths that name a program which changes
something. Every answer goes to OUTDIR/NNN-NAME.txt; one line per item is
printed (status, bytes, start of the body).

    SW_USER, SW_PASS    web account (environment only)
    SW_SCHEME           https (default) or http

The user agent is a browser family of its own: the stock session table is
keyed by client address and browser family, so a browser of the owner on
the same address keeps its session. Run one copy at a time.
"""
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
COMMAND_ITEM = re.compile(r"[A-Za-z][A-Za-z0-9_]*(&[A-Za-z0-9_]+=[A-Za-z0-9_.:,-]*)*")
PATH_ITEM = re.compile(r"/[A-Za-z0-9_.~/-]*")
CHANGING_PROGRAM = re.compile(r"set\.cgi|login\.cgi|httpupload|httprestore", re.I)
# Values hidden in the printed start of an answer; the saved file keeps them.
SECRET_FIELD = re.compile(r'(?i)("[a-z_]*(?:pass|pwd|secret|community|key)[a-z_]*"\s*:\s*)"[^"]*"')
PAUSE_SECONDS = 0.5


class WebError(Exception):
    pass


def refused(item):
    """Reason why ITEM must not be sent, or None."""
    if item.startswith("/"):
        if not PATH_ITEM.fullmatch(item):
            return "path with characters outside A-Z a-z 0-9 _ . ~ / -"
        if CHANGING_PROGRAM.search(item):
            return "this program changes state"
        return None
    command = item[5:] if item.startswith("anon:") else item
    if not COMMAND_ITEM.fullmatch(command):
        return "not a get.cgi command with plain arguments"
    return None


class Client:
    def __init__(self, host):
        scheme = os.environ.get("SW_SCHEME", "https")
        if scheme not in ("http", "https"):
            raise WebError("SW_SCHEME must be http or https")
        self.base = "%s://%s" % (scheme, host)
        context = ssl.create_default_context()
        # The unit has a certificate of its own making.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        self.opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context),
                                                  urllib.request.ProxyHandler({}))
        self.cookie = ""

    def request(self, path, body=None, with_cookie=True):
        """Returns (status, headers, body bytes) of one request."""
        headers = {"User-Agent": USER_AGENT}
        if body is not None:
            headers["Origin"] = self.base
            headers["Content-Type"] = "application/json"
        if with_cookie and self.cookie:
            headers["Cookie"] = self.cookie
        request = urllib.request.Request(self.base + path, data=body, headers=headers,
                                         method="POST" if body is not None else "GET")
        try:
            with self.opener.open(request, timeout=30) as answer:
                return answer.status, answer.headers, answer.read()
        except urllib.error.HTTPError as error:
            return error.code, error.headers, error.read()
        except (urllib.error.URLError, OSError) as error:
            raise WebError("no answer from %s: %s" % (self.base, error))

    def login(self):
        user = os.environ.get("SW_USER")
        password = os.environ.get("SW_PASS")
        if not user or password is None:
            raise WebError("set SW_USER and SW_PASS")
        fields = "_ds=1&username=%s&password=%s&_de=1" % (urllib.parse.quote(user, safe=""),
                                                         urllib.parse.quote(password, safe=""))
        body = json.dumps({fields: {}}, separators=(",", ":")).encode()
        _, headers, _ = self.request("/cgi/set.cgi?cmd=home_loginAuth&dummy=1", body, with_cookie=False)
        pairs = [value.split(";", 1)[0].strip() for value in headers.get_all("Set-Cookie") or []]
        self.cookie = "; ".join(pair for pair in pairs if "=" in pair)
        state = b""
        for attempt in range(15):
            _, _, state = self.request("/cgi/get.cgi?cmd=home_loginStatus&dummy=%d" % attempt)
            if b'"status":"ok"' in state:
                return
            if b'"status":"fail"' in state:
                break
            time.sleep(1)
        self.cookie = ""
        raise WebError("login not accepted: %s" % state[:120].decode("ascii", "replace"))

    def logout(self):
        if self.cookie:
            self.request("/cgi/set.cgi?cmd=home_logout", b'{"_ds=1&empty=1&_de=1":{}}')
            self.cookie = ""


def main(argv):
    if len(argv) < 4:
        sys.stderr.write(__doc__)
        return 2
    host, out_dir, items = argv[1], argv[2], argv[3:]
    if not re.fullmatch(r"[A-Za-z0-9.:\[\]-]+", host):
        raise WebError("HOST must be a name or an address")
    for item in items:
        reason = refused(item)
        if reason:
            raise WebError("item refused (%s): %r" % (reason, item))
    os.makedirs(out_dir, exist_ok=True)
    client = Client(host)
    try:
        for number, item in enumerate(items, 1):
            if item.startswith("/"):
                path, with_cookie = item, False
            elif item.startswith("anon:"):
                path, with_cookie = "/cgi/get.cgi?cmd=" + item[5:], False
            else:
                path, with_cookie = "/cgi/get.cgi?cmd=" + item, True
                if not client.cookie:
                    client.login()
            status, _, body = client.request(path, with_cookie=with_cookie)
            name = "%03d-%s.txt" % (number, re.sub(r"[^A-Za-z0-9_.-]+", "_", item).strip("_")[:80] or "root")
            with open(os.path.join(out_dir, name), "wb") as handle:
                handle.write(body)
            start = SECRET_FIELD.sub(r'\1"<masked>"', re.sub(rb"\s+", b" ", body[:400]).decode("ascii", "replace"))[:90]
            print("%-32s HTTP %d %6d bytes  %s" % (item[:32], status, len(body), start))
            time.sleep(PAUSE_SECONDS)
    finally:
        client.logout()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except WebError as error:
        sys.stderr.write("STOP: %s\n" % error)
        sys.exit(1)
