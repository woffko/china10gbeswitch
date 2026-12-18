#!/bin/sh
# What the HTTPS side of the vendor web server negotiates with a current client.
for f in $ROOT/var/run/boa*.pid; do [ -f "$f" ] && unlink "$f"; done
chroot $ROOT /bin/busybox sh -c "/bin/boa -c /home/ -s" > $ROOT/tmp/boa.out 2>&1
sleep 2
probe() {
    label=$1; shift
    out=$(echo | timeout 15 openssl s_client -connect 127.0.0.1:443 "$@" 2>&1)
    line=$(echo "$out" | grep -E '^New, |Cipher is' | head -1)
    kex=$(echo "$out" | grep -E 'Server Temp Key|Peer signature type' | tr '\n' ';')
    err=$(echo "$out" | grep -E 'alert|error:' | head -1 | cut -c1-90)
    echo "$label: ${line:-no handshake} ${kex} ${err}"
}
probe "default client          "
probe "TLS 1.3 only            " -tls1_3
probe "TLS 1.2, ECDHE only     " -tls1_2 -cipher 'ECDHE'
probe "TLS 1.2, DHE only       " -tls1_2 -cipher 'DHE'
probe "TLS 1.2, RSA key exch.  " -tls1_2 -cipher 'AES128-GCM-SHA256'
probe "TLS 1.1                 " -tls1_1 -cipher 'ALL:@SECLEVEL=0'
probe "TLS 1.0                 " -tls1 -cipher 'ALL:@SECLEVEL=0'
probe "3DES                    " -tls1_2 -cipher 'DES-CBC3-SHA:@SECLEVEL=0'
probe "RC4                     " -tls1_2 -cipher 'RC4-SHA:@SECLEVEL=0'
echo "port 80 while only the HTTPS instance runs: $(curl -s -m 5 -o /dev/null -w '%{http_code}' http://127.0.0.1/ ; echo " (000 = closed)")"
for p in $ROOT/var/run/boa*.pid; do kill $(cat $p) 2>/dev/null; done
