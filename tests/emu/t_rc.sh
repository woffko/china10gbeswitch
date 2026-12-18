#!/bin/sh
# Run the image's /etc/rc up to the point where the vendor daemons start.
# At boot the vendor shell behaves as a normal shell because /bin/cli (in
# the not yet mounted squashfs) does not exist; the test hides it likewise.
python3 - <<'PY'
import os
root = os.environ["ROOT"]
rc = open(root + "/etc/rc", "rb").read()
cut = rc.index(b"\ninitd\n")
open(root + "/etc/rc.prefix", "wb").write(rc[:cut] + b"\necho RC-REACHED-INITD\n")
os.chmod(root + "/etc/rc.prefix", 0o755)
PY
mv $ROOT/sqfs/bin/cli $ROOT/sqfs/bin/cli.hidden
mkdir -p $ROOT/mnt/ssh
for f in $ROOT/mnt/ssh/*; do [ -e "$f" ] && mv "$f" "$ROOT/tmp/old-$(basename $f)"; done
cp $ROOT/etc/ssl_cert.pem $ROOT/etc/ssl_key.pem $ROOT/mnt/ssh/
timeout 120 chroot $ROOT /etc/rc.prefix 2>&1 | grep -v -E '^\.+\+*$' | cut -c1-140
echo "exit status of the script: $?"
# The script leaves its log daemon running; stop the one that lives in this tree.
for pid in $(pgrep -f '/sbin/bootklogd'); do
    [ "$(readlink /proc/$pid/root)" = "$ROOT" ] && kill "$pid"
done
mv $ROOT/sqfs/bin/cli.hidden $ROOT/sqfs/bin/cli
echo "lines of /etc/rc around initd:"
grep -n -B4 -A3 '^initd$' $ROOT/etc/rc | sed 's/^/    /'
echo "swguard phy without stored options: $(chroot $ROOT /sqfs/bin/swguard phy; echo "exit $?")"
echo "swguard phy-status: $(chroot $ROOT /sqfs/bin/swguard phy-status | sed -E 's/^(.{100}).*(.{40})$/\1 ... \2/')"
ls $ROOT/mnt/ssh | tr '\n' ' '; echo
cmp -s $ROOT/mnt/ssh/ssl_key.pem $ROOT/etc/ssl_key.pem && echo "TLS key is still the factory one" || echo "TLS key differs from the factory one"
echo "the console name: $(chroot $ROOT /bin/busybox sh -c 'swguard phy-status' 2>&1 | cut -c1-40) ... ($(readlink $ROOT/bin/swguard))"
# The boot step again, as on every later start: the pair it made stays. Then
# a certificate that belongs to another key (a save cut off between the two
# files): a new pair. The image's own openssl does the comparison.
again() { timeout 120 chroot $ROOT /sqfs/bin/swguard boot 2>&1 | grep -v -E '^\.+\+*$' | grep -i -E 'tls|key' | cut -c1-140; }
before=$(cksum < $ROOT/mnt/ssh/ssl_key.pem)
echo "second start: $(again)"
[ "$before" = "$(cksum < $ROOT/mnt/ssh/ssl_key.pem)" ] && echo "    the key is the same" || echo "    THE KEY CHANGED"
cp $ROOT/etc/ssl_cert.pem $ROOT/mnt/ssh/ssl_cert.pem
echo "start with the factory certificate next to the unit's key: $(again)"
[ "$before" = "$(cksum < $ROOT/mnt/ssh/ssl_key.pem)" ] && echo "    THE KEY IS THE SAME" || echo "    a new key"
cmp -s $ROOT/mnt/ssh/ssl_cert.pem $ROOT/etc/ssl_cert.pem && echo "    THE FACTORY CERTIFICATE IS STILL THERE" || echo "    a new certificate"
echo "third start: $(again)"
echo "left in /mnt/ssh and the state directory: $(ls $ROOT/mnt/ssh | tr '\n' ' ')| $(ls $ROOT/var/cg 2>/dev/null | tr '\n' ' ')"
ls -l $ROOT/mnt/ssh/ssl_key.pem $ROOT/mnt/ssh/ssh_host_ecdsa_key 2>/dev/null | awk '{print "    " $1, $NF}' | sed "s|$ROOT||"
