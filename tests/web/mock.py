#!/usr/bin/env python3
"""Stand-in for the switch behind the pages, for the browser tests.

    mock.py WEBROOT PORT

Serves the web tree of an image (WEBROOT is its /home/web) and answers the
few commands that the two pages send. The PHY command follows what
src/swguard.c does, without a PHY: a saved choice shows up as the state,
and the link takes the best speed that both ends offer. The stock port
handler keeps the speed it was given, as text, and knows no 5G.

    /shim.html            a top frame with what home.html gives its pages
    /__log                requests seen so far, as JSON
    /__ctl?fail=0|1       make saving the PHY options fail
    /__ctl?reset=1        forget the log and the saved choices
    /__ctl?soc=N          temperature of the switch chip, -1 for none
    /__data?cmd=NAME      (POST, JSON body) the answer to "get" command NAME
    /__file/PATH          a file of the web tree as it is (the CGI programs too)
                          from now on; test_eval.js gives the pages hostile data
"""
import json
import os
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
PORTS = 8
LAGS = 8
TYPES = {".html": "text/html", ".js": "text/javascript", ".css": "text/css",
         ".png": "image/png", ".gif": "image/gif", ".jpg": "image/jpeg"}


def fresh_phy():
    ports = []
    for i in range(PORTS):
        ports.append({"en": 0, "role": 0, "offer": 7, "ok": 1, "link": 1, "speed": 10000,
                      "master": 0, "force": 0, "adv": 7, "lp": 7, "lp1g": 1, "lp100": 1,
                      "temp": 727 + 13 * i})
    # te6: a partner that offers 1G at most; te7: role forced by hand, not
    # stored; te8: no link, and a PHY without a temperature reading.
    ports[5].update(speed=1000, lp=0)
    ports[6].update(force=1)
    ports[7].update(link=0, lp=0, lp1g=0, lp100=0, temp=-1)
    return ports


STATE = {"phy": fresh_phy(), "speed": ["auto"] * PORTS, "log": [], "fail": False, "soc": 57,
         "data": {}}
SPEED_TEXT = {"auto": "Auto", "100": "100M", "1000": "1000M", "2500": "2500M", "10000": "10G"}
LINK_TEXT = {10000: "10G", 2500: "2500M", 1000: "1000M"}


def relink(port):
    """Link speed of a port from what both ends offer above 1G."""
    if not port["link"]:
        return
    common = port["adv"] & port["lp"]
    port["speed"] = 10000 if common & 4 else 5000 if common & 2 else 2500 if common & 1 else 1000


def port_rows():
    rows = []
    for i in range(PORTS + LAGS):
        lag = i >= PORTS
        phy = None if lag else STATE["phy"][i]
        rows.append({"type": "" if lag else "10G Copper", "descp": "" if lag else "port %d" % (i + 1),
                     "adminStatus": True, "operStatus": not lag,
                     "adminSpeed": "Auto" if lag else SPEED_TEXT[STATE["speed"][i]],
                     "operSpeed": None if lag or not phy["link"] else LINK_TEXT.get(phy["speed"]),
                     "adminDuplex": "Auto",
                     "operDuplex": None if lag else "Full", "adminFlowCtrl": "Disabled",
                     "operFlowCtrl": None if lag else False})
    return rows


def ports_of(text):
    """Indexes of the physical ports in the stock form's list, "TE1-TE2,TE7"."""
    found = []
    for first, last in re.findall(r"TE(\d+)(?:-(?:TE)?(\d+))?", text):
        found.extend(range(int(first) - 1, int(last or first)))
    return [i for i in found if 0 <= i < PORTS]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def send(self, body, ctype="application/json", status=200):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/__log":
            return self.send(json.dumps(STATE["log"]))
        if url.path == "/__ctl":
            if "fail" in query:
                STATE["fail"] = query["fail"][0] == "1"
            if "reset" in query:
                STATE["phy"] = fresh_phy()
                STATE["speed"] = ["auto"] * PORTS
                STATE["log"] = []
                STATE["fail"] = False
                STATE["soc"] = 57
                STATE["data"] = {}
            if "soc" in query:
                STATE["soc"] = int(query["soc"][0])
            return self.send("{}")
        if url.path.startswith("/__file/"):
            path = os.path.normpath(os.path.join(WEBROOT, url.path[len("/__file/"):]))
            if not path.startswith(WEBROOT + os.sep) or not os.path.isfile(path):
                return self.send("not found", "text/plain", 404)
            with open(path, "rb") as f:
                return self.send(f.read(), "application/octet-stream")
        if url.path == "/cgi/get.cgi":
            cmd = query.get("cmd", [""])[0]
            STATE["log"].append({"method": "GET", "cmd": cmd, "query": url.query})
            if cmd in STATE["data"]:
                return self.send(json.dumps(STATE["data"][cmd]))
            if cmd == "port_port":
                return self.send(json.dumps({"data": {"ports": port_rows()}}))
            if cmd == "port_portEdit":
                src = query.get("_src", ["0"])[0]
                lag = not src.isdigit() or int(src) >= PORTS
                return self.send(json.dumps({"data": {
                    "descp": "port", "maxlen_descp": 32, "adminStatus": True,
                    "adminSpeed": "auto" if lag else STATE["speed"][int(src)],
                    "type": 10000, "adminDuplex": "auto", "adminFlowCtrl": "disable"}}))
            if cmd == "swg_phy":
                return self.send(json.dumps({"data": {"ports": STATE["phy"],
                                                      "soc": STATE["soc"]}}))
            return self.send(json.dumps({"data": {}}))
        root = HERE if url.path == "/shim.html" else WEBROOT
        path = os.path.normpath(os.path.join(root, url.path.lstrip("/")))
        if not path.startswith(root + os.sep) or not os.path.isfile(path):
            return self.send("not found", "text/plain", 404)
        with open(path, "rb") as f:
            self.send(f.read(), TYPES.get(os.path.splitext(path)[1], "application/octet-stream"))

    def do_POST(self):
        url = urlsplit(self.path)
        cmd = parse_qs(url.query).get("cmd", [""])[0]
        body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("latin-1")
        if url.path == "/__data":
            STATE["data"][cmd] = json.loads(body)
            return self.send("{}")
        STATE["log"].append({"method": "POST", "cmd": cmd, "body": body,
                             "ctype": self.headers.get("Content-Type", "")})
        if url.path != "/cgi/set.cgi":
            return self.send("not found", "text/plain", 404)
        if cmd == "swg_phy":
            if STATE["fail"]:
                return self.send(json.dumps({"status": "error", "msgType": "sys_org",
                                             "msg": "Firmware guard: test failure"}))
            form = parse_qs(body)
            for text in form["swgPorts"][0].split(","):
                port = STATE["phy"][int(text)]
                port["en"] = int(form["swgEn"][0])
                port["role"] = int(form["swgRole"][0]) if port["en"] else 0
                port["offer"] = int(form["swgOffer"][0]) if port["en"] else 7
                port["force"] = port["role"]
                port["adv"] = port["offer"]
                relink(port)
            return self.send(json.dumps({"status": "ok", "msgType": "sys_org",
                                         "msg": "PHY options saved."}))
        if cmd == "port_portEdit":
            # The stock handler: its own speed, the 10G and 2.5G offers that
            # go with it; then the filter puts a stored choice back.
            form = parse_qs(body[2:body.rfind('"')] if body.startswith('{"') else body)
            speed = form.get("adminSpeed", ["auto"])[0]
            if speed not in SPEED_TEXT:
                return self.send(json.dumps({"status": "error", "msgType": "sys_org",
                                             "msg": "stock handler: unknown speed " + speed}))
            for index in ports_of(form.get("portList", [""])[0]):
                port = STATE["phy"][index]
                STATE["speed"][index] = speed
                stock = {"auto": 5, "10000": 4, "2500": 1}.get(speed, 0)
                port["adv"] = port["offer"] if port["en"] else (port["adv"] & 2) | stock
                relink(port)
        return self.send(json.dumps({"status": "ok", "msgType": "save_success"}))


if __name__ == "__main__":
    WEBROOT = os.path.abspath(sys.argv[1])
    server = ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), Handler)
    print("mock switch on http://127.0.0.1:%d" % server.server_address[1], flush=True)
    server.serve_forever()
