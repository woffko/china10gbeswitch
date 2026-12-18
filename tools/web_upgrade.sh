#!/bin/bash
# Writes a firmware image to the switch through its web upgrade page, the way
# the page itself does it: one multipart POST to /cgi-bin/httpupload.cgi, then
# status requests until the write has finished. The switch does not restart
# by itself afterwards.
#
#   SW_PASS=... tools/web_upgrade.sh HOST IMAGE [http|https]
#
# The web server takes the image out of the request itself; the upload
# program then checks the header and both CRC-32 values and has the image
# written to the firmware partition. A request that the session check
# refuses leaves the firmware lock taken, so the session is tried with a
# harmless request first.
set -u
HOST=${1:?usage: SW_PASS=... web_upgrade.sh HOST IMAGE [http|https]}
IMAGE=${2:?image file}
SCHEME=${3:-https}
: "${SW_PASS:?set SW_PASS}"
B=$SCHEME://$HOST
# A browser family of its own, so that a browser session from the same
# address is left alone.
UA="Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
JAR=$(mktemp)
trap 'rm -f "$JAR"' EXIT
req() { curl -k -s -m 30 -A "$UA" "$@"; }
flat() { tr -d '\r\n\t' | cut -c1-200; }
die() { echo "STOP: $1"; exit 1; }

[ -f "$IMAGE" ] || die "no such file: $IMAGE"
size=$(stat -c %s "$IMAGE")
echo "image: $size bytes, sha256 $(sha256sum "$IMAGE" | cut -c1-16)..."
[ "$size" -ge 1048576 ] || die "the web server takes only uploads of 1 MiB and more"

body=$(python3 -c 'import os, urllib.parse as u
print("{\"_ds=1&username=admin&password=%s&_de=1\":{}}" % u.quote(os.environ["SW_PASS"], safe=""))')
req -o /dev/null -c "$JAR" -H "Origin: $B" -H "Content-Type: application/json" --data-binary "$body" "$B/cgi/set.cgi?cmd=home_loginAuth"
state=""
for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
    state=$(req -b "$JAR" "$B/cgi/get.cgi?cmd=home_loginStatus" | flat)
    case "$state" in *'"ok"'* | *'"fail"'*) break ;; esac
    sleep 1
done
case "$state" in *'"ok"'*) echo "login: ok" ;; *) die "login failed: $state" ;; esac

info=$(req -b "$JAR" "$B/cgi/get.cgi?cmd=sys_sysinfo" | tr -d '\r\n\t')
field() { printf '%s' "$info" | grep -o "\"$1\":\"[^\"]*\"" | cut -d'"' -f4; }
host_name=$(field hostname)
location=$(field location)
contact=$(field contact)
[ -n "$host_name" ] || die "cannot read the system information"
same=$(python3 -c 'import sys, urllib.parse as u
print("_ds=1&hostname=%s&location=%s&contact=%s&_de=1" % tuple(u.quote(a, safe="") for a in sys.argv[1:4]))' "$host_name" "$location" "$contact")
out=$(req -b "$JAR" -H "Origin: $B" -H "Content-Type: application/json" --data-binary "{\"$same\":{}}" "$B/cgi/set.cgi?cmd=sys_sysinfo" | flat)
case "$out" in *'"status":"ok"'*) echo "session check (a change request with the present values): ok" ;; *) die "session check failed: $out" ;; esac
echo "image in flash before: $(req -b "$JAR" "$B/cgi/get.cgi?cmd=file_img" | flat)"

echo "upload started $(date +%T)"
out=$(curl -k -s -m 900 -A "$UA" -b "$JAR" -H "Origin: $B" -H "Expect:" \
    -F fileType=img -F img_action=upgrade -F method=http -F image=0 \
    -F "fileName=@$IMAGE;type=application/octet-stream" \
    -w '\n[HTTP %{http_code}, %{size_upload} bytes sent in %{time_total} s]' "$B/cgi-bin/httpupload.cgi")
echo "upload reply: $(printf '%s' "$out" | flat)"
case "$out" in *httpuploadimg=1*) ;; *) die "the upload program did not accept the request" ;; esac

status=""
for i in $(seq 1 150); do
    status=$(req -b "$JAR" "$B/cgi/get.cgi?cmd=file_upStatus&fileType=img&type=http" | flat)
    case "$status" in
        *'"uploading"'*) [ $((i % 5)) -eq 1 ] && echo "$(date +%T) writing..." ;;
        *) break ;;
    esac
    sleep 4
done
echo "$(date +%T) status: $status"
echo "image in flash after: $(req -b "$JAR" "$B/cgi/get.cgi?cmd=file_img" | flat)"
req -o /dev/null -b "$JAR" -H "Origin: $B" -H "Content-Type: application/json" --data-binary '{"_ds=1&empty=1&_de=1":{}}' "$B/cgi/set.cgi?cmd=home_logout"
case "$status" in *'"success"'*) echo "RESULT: written; restart the switch to run it" ;; *) echo "RESULT: NOT confirmed"; exit 1 ;; esac
