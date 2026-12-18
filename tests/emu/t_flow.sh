#!/bin/sh
# Whole request flow through the vendor web server and the filter, with
# stand-ins for the stock CGI programs (they need the switch drivers).
REAL=$ROOT/sqfs/home/cgi.real
[ -d $REAL.orig ] || cp -a $REAL $REAL.orig
for n in get set login httpupload httprestorecfg httpuploadbakcfg httpuploadruncfg; do cp $EMU_DIR/fake.cgi $REAL/$n.cgi; chmod 755 $REAL/$n.cgi; done
mkdir -p $ROOT/var/run $ROOT/var/tmp
# The vendor shell starts the CLI instead of a script while /bin/cli exists;
# hide it so that the stand-in scripts run.
mv $ROOT/sqfs/bin/cli $ROOT/sqfs/bin/cli.hidden
for f in $ROOT/var/cg/* $ROOT/tmp/* $ROOT/var/run/boa*.pid; do [ -f "$f" ] && unlink "$f"; done
SCHEME=${SCHEME:-http}
if [ "$SCHEME" = https ]; then
    chroot $ROOT /bin/busybox sh -c "/bin/boa -c /home/ -s" > $ROOT/tmp/boa.out 2>&1
else
    chroot $ROOT /bin/busybox sh -c "/bin/boa -c /home/" > $ROOT/tmp/boa.out 2>&1
fi
sleep 2
B=$SCHEME://127.0.0.1
UA="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130.0 Safari/537.36"
JAR=$ROOT/tmp/jar
C="curl -k -s -m 20 -A"
show() { tr -d '\r' | grep -v -E '^(Date|Server|Accept-Ranges|Connection|Keep-Alive):' | sed 's/^/    /' | cut -c1-230; }

echo "== 1 login page data (no session needed)"
$C "$UA" "$B/cgi/get.cgi?cmd=home_login&dummy=1" | show
echo "== 2 login request"
$C "$UA" -i -c $JAR -H "Origin: $B" -H "Content-Type: application/json" --data-binary '{"_ds=1&username=admin&password=0123abcd&_de=1":{}}' "$B/cgi/set.cgi?cmd=home_loginAuth&dummy=2" | show
echo "    cookie jar: $(grep -v '^# ' $JAR | grep -v '^$' | awk '{print $1, $2, $3, $4, $6, "<value hidden>"}')"
echo "== 3 status while the stock login program has not answered"
$C "$UA" -b $JAR "$B/cgi/get.cgi?cmd=home_loginStatus&dummy=3" | show
echo "    files in /tmp: $(ls $ROOT/tmp | grep -v -E 'boa.out|jar' | tr '\n' ' ')"
echo "== 4 the stock login program accepts (simulated), status again"
for f in "$ROOT/tmp/guiAuth_${SCHEME}_::ffff:127.0.0.1_1"; do printf 1 > "$f"; done
printf '15\n100\n100\n0\nadmin\n' > $ROOT/tmp/login_${SCHEME}_127.0.0.1_1
$C "$UA" -b $JAR "$B/cgi/get.cgi?cmd=home_loginStatus&dummy=4" | show
echo "== 5 page data with the cookie / without it / with a wrong one"
$C "$UA" -b $JAR "$B/cgi/get.cgi?cmd=sys_sysinfo&dummy=5" | show
$C "$UA" "$B/cgi/get.cgi?cmd=sys_sysinfo&dummy=5" | show
$C "$UA" -b "swsid=00000000000000000000000000000000; swsids=00000000000000000000000000000000" "$B/cgi/get.cgi?cmd=sys_sysinfo&dummy=5" | show
echo "== 6 a change with the cookie and the right origin"
$C "$UA" -b $JAR -H "Origin: $B" -H "Content-Type: application/json" --data-binary '{"_ds=1&descr=uplink+port&_de=1":{}}' "$B/cgi/set.cgi?cmd=port_portEdit&dummy=6" | show
echo "== 7 the same from another site, without origin, by GET"
$C "$UA" -b $JAR -H "Origin: http://evil.example" --data-binary '{"_ds=1&descr=x&_de=1":{}}' "$B/cgi/set.cgi?cmd=port_portEdit" | show
$C "$UA" -b $JAR --data-binary '{"_ds=1&descr=x&_de=1":{}}' "$B/cgi/set.cgi?cmd=port_portEdit" | show
$C "$UA" -b $JAR -H "Origin: $B" "$B/cgi/set.cgi?cmd=port_portEdit&descr=x" | show
echo "== 7b Save in the top bar: a GET with the page as referrer; then without the referrer, from another site, without the cookie"
$C "$UA" -b $JAR -H "Referer: $B/home.html" "$B/cgi/set.cgi?cmd=home_save&dummy=7" | show
$C "$UA" -b $JAR "$B/cgi/set.cgi?cmd=home_save&dummy=7" | show
$C "$UA" -b $JAR -H "Referer: http://evil.example/home.html" "$B/cgi/set.cgi?cmd=home_save&dummy=7" | show
$C "$UA" -H "Referer: $B/home.html" "$B/cgi/set.cgi?cmd=home_save&dummy=7" | show
echo "== 8 command injection and line break attempts"
$C "$UA" -b $JAR -H "Origin: $B" --data-binary '{"_ds=1&srvHost=1.1.1.1;reboot&ttl=30&_de=1":{}}' "$B/cgi/set.cgi?cmd=diag_traceroute" | show
$C "$UA" -H "Origin: $B" --data-binary '{"_ds=1&username=admin%0aadmin%0a/etc/passwd&password=x&_de=1":{}}' "$B/cgi/set.cgi?cmd=home_loginAuth" | show
echo "== 9 firmware upload without and with the session"
printf 'not-a-real-image' > $ROOT/tmp/up.bin
$C "$UA" -H "Origin: $B" -F "file=@$ROOT/tmp/up.bin" "$B/cgi-bin/httpupload.cgi" | show
$C "$UA" -b $JAR -H "Origin: $B" -F "file=@$ROOT/tmp/up.bin" "$B/cgi-bin/httpupload.cgi" | show | cut -c1-200
echo "== 10 login program by URL, real CGI directory by URL"
$C "$UA" -o /dev/null -w "    /cgi/login.cgi -> HTTP %{http_code}\n" "$B/cgi/login.cgi"
$C "$UA" -o /dev/null -w "    /cgi.real/get.cgi -> HTTP %{http_code}\n" "$B/cgi.real/get.cgi?cmd=sys_sysinfo"
$C "$UA" -o /dev/null -w "    /../cgi.real/get.cgi -> HTTP %{http_code}\n" --path-as-is "$B/../cgi.real/get.cgi?cmd=sys_sysinfo"
$C "$UA" -o /dev/null -w "    /cgi/../../cgi.real/get.cgi -> HTTP %{http_code}\n" --path-as-is "$B/cgi/../../cgi.real/get.cgi?cmd=sys_sysinfo"
echo "== 10b PHY options: page files, then the filter's own command without and with the session"
$C "$UA" -o /dev/null -w "    /js/swg_phy.js -> HTTP %{http_code}, %{size_download} bytes\n" "$B/js/swg_phy.js?v=h6"
for page in port_port.html port_portEdit.html; do
    echo "    $page: $($C "$UA" "$B/html/$page" | grep -c -E 'swg_phy.js|swgPhy\.|id="swg|class="swgRow"') lines with the additions"
done
$C "$UA" "$B/cgi/get.cgi?cmd=swg_phy&dummy=10" | show
$C "$UA" -b $JAR "$B/cgi/get.cgi?cmd=swg_phy&dummy=10" | show
echo "== 10c saving a choice (no PHY answers here), the stored file, the stock port handler afterwards"
$C "$UA" --data-binary '_ds=1&swgPorts=6&swgEn=1&swgRole=1&swgOffer=7&_de=1' "$B/cgi/set.cgi?cmd=swg_phy&dummy=10" | show
$C "$UA" -b $JAR -H "Origin: http://evil.example" --data-binary '_ds=1&swgPorts=6&swgEn=1&swgRole=1&swgOffer=7&_de=1' "$B/cgi/set.cgi?cmd=swg_phy&dummy=10" | show
$C "$UA" -b $JAR -H "Origin: $B" --data-binary '_ds=1&swgPorts=6&swgEn=1&swgRole=1&swgOffer=7&_de=1' "$B/cgi/set.cgi?cmd=swg_phy&dummy=10" | show
echo "    /mnt/swguard_phy.conf: $(cat $ROOT/mnt/swguard_phy.conf 2>&1 | tr '\n' '|')"
$C "$UA" -b $JAR "$B/cgi/get.cgi?cmd=swg_phy&dummy=10" | show | cut -c1-150
$C "$UA" -b $JAR -H "Origin: $B" -H "Content-Type: application/json" --data-binary '{"_ds=1&descr=uplink+port&_de=1":{}}' "$B/cgi/set.cgi?cmd=port_portEdit&dummy=10" | show
$C "$UA" -b $JAR -H "Origin: $B" --data-binary '_ds=1&swgPorts=6&swgEn=0&swgRole=0&swgOffer=7&_de=1' "$B/cgi/set.cgi?cmd=swg_phy&dummy=10" | show
echo "    /mnt/swguard_phy.conf after the choice is taken back: $(ls $ROOT/mnt/swguard_phy.conf 2>&1 | sed "s|$ROOT||")"
echo "== 10d the PHY command needs a live vendor session: session file of the vendor code gone, then back"
mv $ROOT/tmp/login_${SCHEME}_127.0.0.1_1 $ROOT/tmp/kept-session
$C "$UA" -b $JAR "$B/cgi/get.cgi?cmd=swg_phy&dummy=10" | show | cut -c1-150
$C "$UA" -b $JAR -H "Origin: $B" --data-binary '_ds=1&swgPorts=6&swgEn=1&swgRole=1&swgOffer=7&_de=1' "$B/cgi/set.cgi?cmd=swg_phy&dummy=10" | show
echo "    /mnt/swguard_phy.conf: $(ls $ROOT/mnt/swguard_phy.conf 2>&1 | sed "s|$ROOT||")"
mv $ROOT/tmp/kept-session $ROOT/tmp/login_${SCHEME}_127.0.0.1_1
$C "$UA" -b $JAR "$B/cgi/get.cgi?cmd=swg_phy&dummy=10" | show | cut -c1-60
echo "== 10e only commands the stock programs have, spelled in full and as plain text (an empty answer means: not passed on)"
for q in "cmd=sys_info" "cmd=sn_XXcommunity" "cmd=rmon_ev" "cmd=sys%5fsysinfo" "cmd=home%5flogin" "cmd=sys_sysinfo"; do
    echo "    get $q: $($C "$UA" -b $JAR "$B/cgi/get.cgi?$q&dummy=10" | tr -d '\r\n' | cut -c1-110)"
done
for q in "cmd=sys_nosuch" "cmd=sn_XXcommunityAdd" "cmd=port%5fportEdit"; do
    echo "    set $q: $($C "$UA" -b $JAR -H "Origin: $B" --data-binary '{"_ds=1&x=1&_de=1":{}}' "$B/cgi/set.cgi?$q&dummy=10" | tr -d '\r\n' | cut -c1-110)"
done
echo "== 10f the form wrapper must be the one the pages send"
for body in '{"portList=TE1&descr=x":{}}' '{"_ds=1&descr=x&_de=1":{"y":1}}' '{"_ds=1&descr=x&_de=1"}' '{"_ds=1&_de=1":{}}'; do
    echo "    $body: $($C "$UA" -b $JAR -H "Origin: $B" -H "Content-Type: application/json" --data-binary "$body" "$B/cgi/set.cgi?cmd=port_portEdit&dummy=10" | tr -d '\r' | tr '\n' ' ' | cut -c1-150)"
done
echo "== 10g the language switch needs the session and administrator rights like any change"
$C "$UA" -H "Origin: $B" --data-binary '{"_ds=1&lang=1&_de=1":{}}' "$B/cgi/set.cgi?cmd=sys_lang&dummy=10" | show
$C "$UA" -b $JAR -H "Origin: $B" --data-binary '{"_ds=1&lang=1&_de=1":{}}' "$B/cgi/set.cgi?cmd=sys_lang&dummy=10" | show | head -2
echo "== 10h configuration upload: a body in which the stock program would look for its part header for ever;"
echo "       then real forms: a short one (the web server hands it over through a pipe) and one of 6 kB (a file)"
printf 'no part header in here\n' > $ROOT/tmp/plain.txt
$C "$UA" -b $JAR -H "Origin: $B" -H "Content-Type: text/plain" --data-binary @$ROOT/tmp/plain.txt "$B/cgi/httprestorecfg.cgi" | show
i=0; while [ $i -lt 100 ]; do echo "interface te$i description line number $i of the test configuration"; i=$((i + 1)); done > $ROOT/tmp/big.cfg
for f in up.bin big.cfg; do
    for prog in httprestorecfg httpuploadbakcfg httpuploadruncfg; do
        : > $ROOT/tmp/last-body
        got=$($C "$UA" -b $JAR -H "Origin: $B" -F "file=@$ROOT/tmp/$f" "$B/cgi/$prog.cgi" | tr -d '\r')
        # The stand-in keeps the body it was given: all of it must have
        # arrived, with the file in it from end to end.
        echo "    $prog.cgi, $f ($(wc -c < $ROOT/tmp/$f) bytes): $(echo "$got" | grep -c '^REAL ') passed on, $(python3 -c '
import sys
body = open(sys.argv[1], "rb").read()
sent = open(sys.argv[2], "rb").read()
print("body of %d bytes, the file is in it %s" % (len(body), "intact" if sent in body and body.startswith(b"--") and body.rstrip().endswith(b"--") else "DAMAGED"))
' $ROOT/tmp/last-body $ROOT/tmp/$f), $(echo "$got" | grep -o 'clen=\[[0-9]*\]')"
    done
done
echo "== 10i page scripts: no eval() in the text functions, new file version, no password box"
W=$ROOT/sqfs/home/web
echo "    utility.js: $(grep -c 'return eval' $W/js/utility.js) eval, $(grep -c 'function swgValue' $W/js/utility.js) swgValue; login.js: $(grep -c 'return eval' $W/js/login.js) eval; styling.js: $(grep -c 'str2var(enterKeyEventStr)' $W/js/styling.js) eval of the Enter key text"
echo "    served utility.js: $($C "$UA" "$B/js/utility.js?ver=3.1.0-h6" | grep -c 'function swgValue') swgValue; home.html: $($C "$UA" "$B/home.html" | grep -c "fileVer = '3.1.0-h6'") new version; login.html: $($C "$UA" "$B/login.html" | grep -c "save_name_cookie('save_pass'") password boxes"
echo "== 11 logout the way the top bar sends it (GET), then page data"
$C "$UA" -b $JAR -H "Referer: $B/home.html" "$B/cgi/set.cgi?cmd=home_logout&dummy=11" | show
$C "$UA" -b $JAR "$B/cgi/get.cgi?cmd=sys_sysinfo" | show
echo "== filter log"
sed 's/^/    /' $ROOT/var/cg/guard.log
echo "== web server messages"
grep -v -E ' args=|Hydra: ' $ROOT/tmp/boa.out | sed 's/^/    /' | cut -c1-200 | head -10
for p in $ROOT/var/run/boa*.pid; do kill $(cat $p) 2>/dev/null; done
rm -r $REAL
mv $REAL.orig $REAL
mv $ROOT/sqfs/bin/cli.hidden $ROOT/sqfs/bin/cli
