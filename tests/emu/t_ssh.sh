#!/bin/sh
# Vendor sshd with the image's /etc/sshd_config against the host's OpenSSH client.
# Privilege separation is switched off for the run: the user namespace has one uid.
mkdir -p $ROOT/var/empty $ROOT/var/run $ROOT/mnt/ssh
K=$ROOT/mnt/ssh
[ -f $K/ssh_host_rsa_v2_key ] || chroot $ROOT /bin/ssh-keygen -q -t rsa -b 2048 -N "" -f /mnt/ssh/ssh_host_rsa_v2_key
[ -f $K/ssh_host_dsa_v2_key ] || chroot $ROOT /bin/ssh-keygen -q -t dsa -N "" -f /mnt/ssh/ssh_host_dsa_v2_key
[ -f $K/ssh_host_rsa_v1_key ] || chroot $ROOT /bin/ssh-keygen -q -t rsa1 -b 2048 -N "" -f /mnt/ssh/ssh_host_rsa_v1_key
echo "== sshd -t (configuration check): $(chroot $ROOT /bin/sshd -t -f /etc/sshd_config 2>&1 | head -5; echo rc=$?)"
chroot $ROOT /bin/sshd -D -e -p 2222 -o UsePrivilegeSeparation=no -f /etc/sshd_config > $ROOT/tmp/sshd.log 2>&1 &
SSHD=$!
sleep 2
SSH="ssh -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=10 -F /dev/null"
echo "== handshake with $(ssh -V 2>&1), default client settings"
timeout 20 $SSH -v -o PreferredAuthentications=none root@127.0.0.1 exit < /dev/null 2>&1 | grep -E 'kex: (algorithm|host key algorithm|server->client)|Server host key|Remote protocol version|no matching|Authenticated to|Unable to negotiate|Permission denied|Connection (closed|reset)' | cut -c1-150
echo "== old algorithms offered explicitly"
for opt in "-o KexAlgorithms=diffie-hellman-group1-sha1" "-o KexAlgorithms=diffie-hellman-group14-sha1" "-o Ciphers=aes128-cbc" "-o Ciphers=3des-cbc" "-o MACs=hmac-sha1" "-o HostKeyAlgorithms=ssh-rsa" "-o HostKeyAlgorithms=ssh-dss"; do
    out=$(timeout 20 $SSH $opt -o PreferredAuthentications=none root@127.0.0.1 exit < /dev/null 2>&1 | grep -E 'Unable to negotiate|no matching|Bad SSH2|Unsupported|Authenticated|Permission denied|closed' | head -1 | cut -c1-140)
    echo "   $opt: ${out:-connected}"
done
echo "== TCP forwarding (-L 9999 -> 127.0.0.1:2222)"
timeout 25 $SSH -N -o PreferredAuthentications=none -o ExitOnForwardFailure=yes -L 127.0.0.1:9999:127.0.0.1:2222 root@127.0.0.1 > $ROOT/tmp/fwd.log 2>&1 &
FWD=$!
sleep 6
banner=$(python3 -c '
import socket
try:
    c = socket.create_connection(("127.0.0.1", 9999), timeout=5)
    c.settimeout(5)
    data = c.recv(40)
    print("got %r" % data if data else "connected, then closed without data")
except Exception as exc:
    print("no connection: %s" % exc)
')
echo "   through the tunnel: ${banner}"
kill $FWD 2>/dev/null
wait $FWD 2>/dev/null
grep -E 'administratively prohibited|open failed|forward' $ROOT/tmp/fwd.log | head -3 | cut -c1-150
kill $SSHD 2>/dev/null
wait $SSHD 2>/dev/null
echo "== sshd log (first lines)"
grep -v -E '^debug' $ROOT/tmp/sshd.log | head -8 | cut -c1-150
