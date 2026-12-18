#!/bin/bash
# Checks on a running hardened image (h6 or later) that the PHY command of
# the filter stops answering when the session of the stock programs has run
# out. Logs in, reads the PHY data, sends nothing for WAIT minutes, reads
# again and logs out. Changes no setting.
#
#   SW_PASS=... tests/live_session_timeout.sh HOST [WAIT_MINUTES] [USER]
#
# WAIT_MINUTES must be longer than the session time limit of the switch
# ("show ip https", 10 minutes by default); the default here is 11. Every
# request from the same address with the same kind of browser renews the
# session, so nothing else may talk to the switch as Firefox from this
# machine while the script waits.
HOST=${1:?usage: SW_PASS=... live_session_timeout.sh HOST [WAIT_MINUTES] [USER]}
WAIT_MINUTES=${2:-11}
USER_NAME=${3:-admin}
: "${SW_PASS:?set SW_PASS}"
B=https://$HOST
UA="Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
JAR=$(mktemp)
trap 'rm -f "$JAR"' EXIT
FAIL=0
req() { curl -k -s -m 20 -A "$UA" "$@"; }
flat() { tr -d '\r\n\t' | head -c 160; }
say() { echo "[$(date +%T)] $*"; }
result() { if [ "$2" = yes ]; then echo "PASS $1"; else FAIL=$((FAIL + 1)); echo "FAIL $1"; fi; }

body=$(U="$USER_NAME" python3 -c 'import os, urllib.parse as u
print("{\"_ds=1&username=%s&password=%s&_de=1\":{}}" % (u.quote(os.environ["U"], safe=""), u.quote(os.environ["SW_PASS"], safe="")))')
req -o /dev/null -c "$JAR" -H "Origin: $B" -H "Content-Type: application/json" --data-binary "$body" "$B/cgi/set.cgi?cmd=home_loginAuth&dummy=1"
state=""
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    state=$(req -b "$JAR" "$B/cgi/get.cgi?cmd=home_loginStatus&dummy=$i")
    case "$state" in *'"status":"ok"'* | *'"status":"fail"'*) break ;; esac
    sleep 1
done
case "$state" in *'"status":"ok"'*) say "logged in" ;; *) say "login failed: $(printf '%s' "$state" | flat)"; exit 1 ;; esac

out=$(req -b "$JAR" "$B/cgi/get.cgi?cmd=swg_phy")
say "PHY data at once: $(printf '%s' "$out" | flat)"
case "$out" in *'"ports":['*) result "PHY data with a fresh session" yes ;; *) result "PHY data with a fresh session" no ;; esac

say "nothing is sent for $WAIT_MINUTES minutes"
sleep $((WAIT_MINUTES * 60))

out=$(req -b "$JAR" "$B/cgi/get.cgi?cmd=swg_phy")
say "PHY data after the wait: $(printf '%s' "$out" | flat)"
case "$out" in *'"ports":['*) result "no PHY data after the session time limit" no ;; *) result "no PHY data after the session time limit" yes ;; esac
case "$out" in *'"logout":true'*) result "the answer sends the page to the login screen" yes ;; *) result "the answer sends the page to the login screen" no ;; esac
out=$(req -b "$JAR" "$B/cgi/get.cgi?cmd=sys_sysinfo")
say "stock page data after the wait: $(printf '%s' "$out" | flat)"
case "$out" in *'"hostname"'*) result "the stock program refuses as well" no ;; *) result "the stock program refuses as well" yes ;; esac

req -o /dev/null -b "$JAR" "$B/cgi/set.cgi?cmd=home_logout"
echo "RESULT: $FAIL failed"
[ "$FAIL" -eq 0 ]
