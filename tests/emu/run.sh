#!/bin/sh
# Run the vendor programs of an image under qemu-user and check the changes.
# usage: QEMU_MIPS=/path/qemu-mips-static run.sh IMAGE NEW_ROOT_DIR
# Needs unprivileged user namespaces with binfmt_misc (Linux 6.7 or newer),
# unsquashfs, curl, the OpenSSH client and openssl.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
IMAGE=$1
ROOT=$2
python3 "$HERE/extract.py" "$IMAGE" "$ROOT"
python3 "$HERE/patch_boa_for_emu.py" "$ROOT"
for t in t_rc.sh t_ssh.sh t_userdir.sh t_flow.sh t_tls.sh; do
    echo "######## $t"
    unshare -r -m -n "$HERE/ns.sh" "$ROOT" "$HERE/$t"
done
echo "######## t_flow.sh over HTTPS"
SCHEME=https unshare -r -m -n "$HERE/ns.sh" "$ROOT" "$HERE/t_flow.sh"
