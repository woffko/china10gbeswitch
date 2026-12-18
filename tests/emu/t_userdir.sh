#!/bin/sh
# Per-user directory of the web server: is /tmp readable as /~root/ ?
mkdir -p $ROOT/var/run $ROOT/var/tmp
echo "secret-in-tmp" > $ROOT/tmp/session-file
rm -f $ROOT/var/run/boa.pid
chroot $ROOT /bin/busybox sh -c "/bin/boa -c /home/" > $ROOT/tmp/boa.out 2>&1
sleep 2
C="curl -s -m 15 -o /dev/stdout -w [HTTP%{http_code}]\n"
for host in "" "localhost" "LOCALHOST" "localhost:80" "192.0.2.10"; do
    for user in root sshd nobody; do
        if [ -n "$host" ]; then out=$($C -H "Host: $host" "http://127.0.0.1/~$user/session-file" | tr '\n' ' ' | cut -c1-90)
        else out=$($C "http://127.0.0.1/~$user/session-file" | tr '\n' ' ' | cut -c1-90); fi
        echo "Host '${host:-127.0.0.1 (default)}' /~$user/session-file -> $out"
    done
done
out=$($C --http1.0 -H "Host:" "http://127.0.0.1/~root/session-file" | tr '\n' ' ' | cut -c1-90); echo "no Host header, HTTP/1.0 -> $out"
grep -E 'request|session-file' $ROOT/tmp/boa.out | sed -E 's/^.*request/request/' | sort | uniq -c | head -8 | cut -c1-170
kill $(cat $ROOT/var/run/boa.pid 2>/dev/null) 2>/dev/null
