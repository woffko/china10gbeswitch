#!/bin/bash
# Checks of a running hardened image (h6 or later) over the network. Logs in
# to the web UI once, reads a few pages and logs out; it changes no setting:
# every request that could change one is of a kind the filter refuses.
#
# The vendor code keeps one session for each address and kind of browser.
# The script calls itself Firefox; run it from the machine where a Firefox
# is logged in to the switch and that session is replaced.
#
#   SW_PASS=... tests/live_check.sh HOST [USER]
#
# Needs curl and openssl. The password is read from the environment only.
HOST=${1:?usage: SW_PASS=... live_check.sh HOST [USER]}
USER_NAME=${2:-admin}
: "${SW_PASS:?set SW_PASS}"
B=https://$HOST
UA="Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
JAR=$(mktemp)
trap 'rm -f "$JAR"' EXIT
PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); echo "PASS $1"; }
bad() { FAIL=$((FAIL + 1)); echo "FAIL $1"; echo "     got: $(printf '%s' "$2" | tr -d '\r' | head -c 300)"; }
want() { case "$3" in *"$2"*) ok "$1" ;; *) bad "$1" "$3" ;; esac; }
wantnot() { case "$3" in *"$2"*) bad "$1" "$3" ;; *) ok "$1" ;; esac; }
req() { curl -k -s -m 20 -A "$UA" "$@"; }

echo "== transport"
out=$(echo | timeout 15 openssl s_client -connect "$HOST:443" 2>/dev/null | openssl x509 -noout -subject -enddate 2>/dev/null)
want "HTTPS answers with the unit's own certificate" "CN = switch" "$out"
code=$(curl -s -m 6 -o /dev/null -w '%{http_code}' "http://$HOST/")
want "HTTP port closed" "000" "$code"

echo "== without a session"
out=$(req -o /dev/null -w '%{http_code}' "$B/")
want "front page" "200" "$out"
out=$(req "$B/cgi/get.cgi?cmd=sys_sysinfo")
want "page data refused" '"reason":"notAuth"' "$out"
out=$(req -o /dev/null -w '%{http_code}' -H "Host: localhost" "$B/~root/guiAuth_test")
want "/tmp not served as /~root/" "404" "$out"
out=$(req -o /dev/null -w '%{http_code}' "$B/cgi/login.cgi")
want "login program by URL" "404" "$out"
out=$(req -o /dev/null -w '%{http_code}' "$B/cgi.real/get.cgi?cmd=sys_sysinfo")
want "stock CGI directory by URL" "404" "$out"
out=$(req -H "Origin: $B" -H "Content-Type: application/json" --data-binary '{"_ds=1&descr=x&_de=1":{}}' "$B/cgi/set.cgi?cmd=port_portEdit")
want "change without a session refused" '"reason":"notAuth"' "$out"
out=$(req "$B/cgi/get.cgi?cmd=home_login")
want "login page data comes from the stock program" '"data"' "$out"
wantnot "login page data is not a filter error" "Firmware guard" "$out"
out=$(req -H "Origin: $B" -H "Content-Type: application/json" --data-binary '{"_ds=1&lang=0&_de=1":{}}' "$B/cgi/set.cgi?cmd=sys_lang")
want "language switch without a session refused" '"reason":"notAuth"' "$out"
out=$(req "$B/cgi/get.cgi?cmd=swg_phy")
want "PHY options without a session refused" '"reason":"notAuth"' "$out"

echo "== page files"
out=$(req "$B/js/utility.js")
want "utility.js has the text functions without eval()" "function swgValue" "$out"
wantnot "utility.js: no eval() of a text" "return eval(" "$out"
wantnot "login.js: no eval() of a text" "return eval(" "$(req "$B/js/login.js")"
wantnot "styling.js: the Enter key text is not evaluated" "str2var(enterKeyEventStr)" "$(req "$B/js/styling.js")"
want "home.html names a file version of its own" "var fileVer = '3.1.0-h" "$(req "$B/home.html")"
wantnot "login page offers no password box" "save_name_cookie('save_pass'" "$(req "$B/login.html")"
out=$(req "$B/html/discovery_lldp_neighborInfo.html")
want "LLDP neighbour page prints the neighbour's texts as text" "<%- entry.sysName %>" "$out"
want "log page prints the log lines as text" "<%- log.desc %>" "$(req "$B/html/status_syslog.html")"

echo "== login"
body=$(U="$USER_NAME" python3 -c 'import os, urllib.parse as u
print("{\"_ds=1&username=%s&password=%s&_de=1\":{}}" % (u.quote(os.environ["U"], safe=""), u.quote(os.environ["SW_PASS"], safe="")))')
out=$(req -i -c "$JAR" -H "Origin: $B" -H "Content-Type: application/json" --data-binary "$body" "$B/cgi/set.cgi?cmd=home_loginAuth&dummy=1")
want "login request sets the session cookie" "Set-Cookie: swsids=" "$out"
want "cookie flags" "HttpOnly; SameSite=Strict; Secure" "$out"
state=""
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    state=$(req -b "$JAR" "$B/cgi/get.cgi?cmd=home_loginStatus&dummy=$i")
    case "$state" in *'"status":"ok"'* | *'"status":"fail"'*) break ;; esac
    sleep 1
done
want "login accepted by the stock program" '"status":"ok"' "$state"

echo "== with the session"
out=$(req -b "$JAR" "$B/cgi/get.cgi?cmd=sys_sysinfo")
wantnot "page data with the cookie" "notAuth" "$out"
echo "     sys_sysinfo: $(printf '%s' "$out" | tr -d '\r\n\t' | head -c 400)"
for cmd in home_main panel_info port_port vlan_conf sys_acct file_cfg log_global sys_cpumem; do
    out=$(req -b "$JAR" "$B/cgi/get.cgi?cmd=$cmd")
    printf '     %-12s %5d bytes  %s\n' "$cmd" "${#out}" "$(printf '%s' "$out" | tr -d '\r\n\t ' | head -c 90)"
done
out=$(req "$B/cgi/get.cgi?cmd=sys_sysinfo")
want "same address without the cookie refused" '"reason":"notAuth"' "$out"
out=$(req -b "$JAR" -H "Origin: http://evil.example" -H "Content-Type: application/json" --data-binary '{"_ds=1&descr=x&_de=1":{}}' "$B/cgi/set.cgi?cmd=port_portEdit")
want "change from another site refused" "another site" "$out"
out=$(req -b "$JAR" -H "Origin: $B" -H "Content-Type: application/json" --data-binary '{"_ds=1&srvHost=127.0.0.1;reboot&_de=1":{}}' "$B/cgi/set.cgi?cmd=diag_traceroute")
want "command injection refused by the filter" "character not allowed" "$out"
out=$(req -b "$JAR" "$B/cgi/get.cgi?cmd=swg_phy")
want "PHY options with the session (the stock program confirms the session)" '"ports":[' "$out"
out=$(req -b "$JAR" "$B/cgi/get.cgi?cmd=sys_info" | tr -d '\r\n')
want "a command the stock program does not have: empty answer" "[]" "[$out]"
out=$(req -b "$JAR" "$B/cgi/get.cgi?cmd=sn_community" | tr -d '\r\n')
want "a shortened category name is not passed on" "[]" "[$out]"
out=$(req -b "$JAR" "$B/cgi/get.cgi?cmd=sys%5fsysinfo")
want "an encoded command name refused" "malformed request" "$out"
out=$(req -b "$JAR" -H "Origin: $B" -H "Content-Type: application/json" --data-binary '{"descr=x":{}}' "$B/cgi/set.cgi?cmd=port_portEdit")
want "a form without the wrapper of the pages refused" "malformed request" "$out"
out=$(req -b "$JAR" -H "Origin: $B" -H "Content-Type: text/plain" --data-binary 'no part header' "$B/cgi/httprestorecfg.cgi")
want "a configuration upload without a part header refused" "Not a file upload" "$out"

echo "== logout"
out=$(req -b "$JAR" -H "Origin: $B" -H "Content-Type: application/json" --data-binary '{"_ds=1&empty=1&_de=1":{}}' "$B/cgi/set.cgi?cmd=home_logout")
wantnot "logout reaches the stock program" "Firmware guard" "$out"
out=$(req -b "$JAR" "$B/cgi/get.cgi?cmd=sys_sysinfo")
want "page data after logout refused" '"reason":"notAuth"' "$out"
echo "RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
