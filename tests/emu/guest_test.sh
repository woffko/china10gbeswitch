#!/bin/sh
# Smoke test of the image's request filter on a real Linux 3.18 MIPS kernel
# (OpenWrt 15.05 guest). Stand-ins replace the stock CGI programs and the
# key tools; the filter binary is the one from the image, with its real paths.
P=0
F=0
ok() { P=$((P + 1)); echo "PASS $1"; }
bad() { F=$((F + 1)); echo "FAIL $1"; echo "     got: $(echo "$2" | head -c 300)"; }
want() { case "$3" in *"$2"*) ok "$1" ;; *) bad "$1" "$3" ;; esac; }
wantnot() { case "$3" in *"$2"*) bad "$1" "$3" ;; *) ok "$1" ;; esac; }

echo "kernel: $(uname -s) $(uname -r) $(uname -m)"
W=/sqfs/home/web
mkdir -p /sqfs/home/cgi.real $W/cgi $W/cgi-bin /sqfs/bin /webtmp /mnt/ssh /usr/local/ssl
for n in get set login httprestorecfg httpuploadbakcfg httpuploadruncfg; do
    cp /sw/swguard $W/cgi/$n.cgi
    cp /sw/fake.cgi /sqfs/home/cgi.real/$n.cgi
done
cp /sw/swguard $W/cgi-bin/httpupload.cgi
cp /sw/fake.cgi /sqfs/home/cgi.real/httpupload.cgi
cp /sw/swguard /sqfs/bin/swguard

# --- start-up hook with stand-in key tools
cat > /bin/openssl <<'EOT'
#!/bin/sh
while [ $# -gt 0 ]; do
    case "$1" in -out) o=$2; shift ;; -keyout) k=$2; shift ;; esac
    shift
done
echo "new certificate" > "$o"
echo "new key" > "$k"
EOT
cat > /bin/ssh-keygen <<'EOT'
#!/bin/sh
while [ $# -gt 0 ]; do
    case "$1" in -f) f=$2; shift ;; esac
    shift
done
echo "host key" > "$f"
echo "host key public" > "$f.pub"
EOT
chmod 755 /bin/openssl /bin/ssh-keygen
: > /usr/local/ssl/openssl.cnf
echo "factory key" > /etc/ssl_key.pem
echo "factory key" > /mnt/ssh/ssl_key.pem
echo "factory certificate" > /mnt/ssh/ssl_cert.pem
out=$(/sqfs/bin/swguard boot 2>&1); want "boot: first start makes new keys" "TLS key new; SSH ECDSA host key new" "$out"
want "boot: key replaced" "new key" "$(cat /mnt/ssh/ssl_key.pem)"
want "boot: key mode 0600" "-rw-------" "$(ls -l /mnt/ssh/ssl_key.pem)"
want "boot: state directory mode 0700" "drwx------" "$(ls -ld /var/cg/)"
out=$(/sqfs/bin/swguard boot 2>&1); want "boot: second start keeps keys" "TLS key kept; SSH ECDSA host key kept" "$out"
out=$(/sqfs/bin/swguard 2>&1); want "usage message" "usage" "$out"

# --- requests, with the environment the web server gives a CGI program
UA="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130.0 Safari/537.36"
ADDR="::ffff:192.0.2.5"
SITE="http://192.0.2.10"
call() { # program method query cookie origin body [pipe]
    (
        cd "$(dirname "$1")" || exit 9
        export GATEWAY_INTERFACE=CGI/1.1 REQUEST_METHOD="$2" QUERY_STRING="$3" REMOTE_ADDR="$ADDR"
        export HTTP_HOST=192.0.2.10 HTTP_USER_AGENT="$UA"
        [ -n "$4" ] && export HTTP_COOKIE="$4"
        [ -n "$5" ] && export HTTP_ORIGIN="$5"
        if [ "$2" = POST ]; then
            printf '%s' "$6" > /tmp/body.bin
            export CONTENT_TYPE=application/json CONTENT_LENGTH="$(wc -c < /tmp/body.bin | tr -d ' ')"
            if [ -n "$7" ]; then cat /tmp/body.bin | "$1"; else "$1" < /tmp/body.bin; fi
        else
            "$1" < /dev/null
        fi
    ) 2>&1
}
GET=$W/cgi/get.cgi
SET=$W/cgi/set.cgi

out=$(call $GET GET "cmd=home_login" "" ""); want "login page data without a session" "REAL /sqfs/home/cgi.real/get.cgi" "$out"
out=$(call $GET GET "cmd=sys_info" "" ""); want "page data without a session refused" '"reason":"notAuth"' "$out"
out=$(call $SET POST "cmd=home_loginAuth" "" "$SITE" '{"_ds=1&username=admin&password=0123abcd&_de=1":{}}')
want "login request reaches the stock program" "REAL /sqfs/home/cgi.real/set.cgi" "$out"
want "login request body unchanged" 'body=[{"_ds=1&username=admin&password=0123abcd&_de=1":{}}]' "$out"
CK=$(echo "$out" | sed -n 's/^Set-Cookie: \(swsid=[0-9a-f]*\);.*/\1/p')
want "login request sets a 32-digit cookie" "32" "$(echo "${CK#swsid=}" | tr -d '\n' | wc -c)"
out=$(call $GET GET "cmd=home_loginStatus" "$CK" ""); want "status while the stock login runs" '"status":"authing"' "$out"
printf 1 > "/tmp/guiAuth_http_${ADDR}_1"
printf '15\n100\n100\n0\nadmin\n' > /tmp/login_http_192.0.2.5_1
out=$(call $GET GET "cmd=home_loginStatus" "$CK" ""); want "status after the stock login accepted" '"status":"ok"' "$out"
out=$(call $GET GET "cmd=sys_info" "$CK" ""); want "page data with the cookie" "REAL /sqfs/home/cgi.real/get.cgi" "$out"
out=$(call $GET GET "cmd=sys_info" "swsid=00000000000000000000000000000000" ""); want "page data with a wrong cookie refused" '"reason":"notAuth"' "$out"
out=$(call $SET POST "cmd=port_portEdit" "$CK" "$SITE" '{"_ds=1&descr=uplink+port&_de=1":{}}')
want "change with cookie and origin (body from a file)" 'body=[{"_ds=1&descr=uplink+port&_de=1":{}}]' "$out"
out=$(call $SET POST "cmd=port_portEdit" "$CK" "$SITE" '{"_ds=1&descr=uplink+port&_de=1":{}}' pipe)
want "change with cookie and origin (body from a pipe)" 'body=[{"_ds=1&descr=uplink+port&_de=1":{}}]' "$out"
out=$(call $SET POST "cmd=port_portEdit" "$CK" "http://evil.example" '{"_ds=1&descr=x&_de=1":{}}'); want "change from another site refused" "another site" "$out"
out=$(call $SET POST "cmd=port_portEdit" "$CK" "" '{"_ds=1&descr=x&_de=1":{}}'); want "change without origin refused" "another site" "$out"
out=$(call $SET POST "cmd=diag_traceroute" "$CK" "$SITE" '{"_ds=1&srvHost=1.1.1.1;reboot&ttl=30&_de=1":{}}'); want "command injection refused" "character not allowed" "$out"
wantnot "command injection does not reach the stock program" "REAL" "$out"
out=$(call $W/cgi-bin/httpupload.cgi POST "" "" "$SITE" 'image-bytes'); want "upload without a session refused" "Not authorized" "$out"
out=$(call $W/cgi-bin/httpupload.cgi POST "" "$CK" "$SITE" 'image-bytes'); want "upload with the session" "REAL /sqfs/home/cgi.real/httpupload.cgi" "$out"
out=$(call $W/cgi/login.cgi GET "" "" ""); want "login program by URL refused" "404" "$out"
out=$(cd $W/cgi && ./login.cgi 1234 2>&1 < /dev/null); want "login program started by the daemon" "REAL /sqfs/home/cgi.real/login.cgi args=[1234]" "$out"

# --- clean-up of download links (60 s after the link is first seen)
echo "saved configuration" > /webtmp/backup.cfg
out=$(call $SET POST "cmd=file_backup" "$CK" "$SITE" '{"_ds=1&empty=1&_de=1":{}}'); want "backup request" "REAL /sqfs/home/cgi.real/set.cgi" "$out"
sleep 2
want "sweeper process started" "set.cgi" "$(ps w | grep '[s]et.cgi')"
i=0
while [ -e /webtmp/backup.cfg ] && [ $i -lt 30 ]; do sleep 5; i=$((i + 1)); done
if [ -e /webtmp/backup.cfg ]; then bad "download link removed" "still there after $((i * 5)) s"; else ok "download link removed after about $((i * 5 + 2)) s"; fi

out=$(call $SET POST "cmd=home_logout" "$CK" "$SITE" '{"_ds=1&empty=1&_de=1":{}}'); want "logout" "REAL /sqfs/home/cgi.real/set.cgi" "$out"
out=$(call $GET GET "cmd=sys_info" "$CK" ""); want "page data after logout refused" '"reason":"notAuth"' "$out"
want "filter log written" "bad-body" "$(cat /var/cg/guard.log)"
wantnot "no kernel complaints about the filter" "swguard" "$(dmesg | grep -i -E 'segfault|illegal|bus error|unaligned|do_page_fault|\.cgi|swguard')"
echo "RESULT: $P passed, $F failed"
