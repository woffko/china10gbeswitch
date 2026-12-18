#!/bin/sh
# usage: QEMU_MIPS=/path/qemu-mips-static unshare -r -m -n ns.sh ROOT COMMAND [ARGS]
# Prepare an unpacked image tree for running its MIPS programs with
# qemu-user in a chroot, then run COMMAND (a host program) with ROOT exported.
# The mask ignores the ABI version byte: static musl programs carry 1 there.
set -e
: "${QEMU_MIPS:?set QEMU_MIPS to the full path of a static qemu-mips}"
ROOT=$1
shift
EMU_DIR=$(cd "$(dirname "$0")" && pwd)
export ROOT EMU_DIR
mount -t binfmt_misc binfmt_misc /proc/sys/fs/binfmt_misc
printf ':qemu-mips:M::\\x7fELF\\x01\\x02\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x02\\x00\\x08:\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\x00\\x00\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xfe\\xff\\xff:%s:F\n' "$QEMU_MIPS" > /proc/sys/fs/binfmt_misc/register
for d in null zero urandom random; do
    [ -e "$ROOT/dev/$d" ] || : > "$ROOT/dev/$d"
    mount --bind /dev/$d "$ROOT/dev/$d"
done
mount --rbind /proc "$ROOT/proc"
ip link set lo up
exec "$@"
