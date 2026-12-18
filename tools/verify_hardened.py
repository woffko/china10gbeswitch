#!/usr/bin/env python3
"""Compare a rebuilt image with the vendor image, part by part.

Unpacks both images on its own (header, LZMA kernel, initramfs, both
squashfs images) and reports every difference, so that a rebuilt image can
be checked against the list of intended changes.

usage: verify_hardened.py VENDOR.bin REBUILT.bin
Needs xz and unsquashfs.
"""
import gzip
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import repack  # noqa: E402


def sha(data):
    return hashlib.sha256(data).hexdigest()[:16]


def load_image(path):
    data = open(path, "rb").read()
    fields = struct.unpack(">7I4B32s", data[:64])
    magic, hcrc, stamp, size, load, entry, dcrc = fields[:7]
    header = bytearray(data[:64])
    header[4:8] = b"\0\0\0\0"
    checks = {
        "magic": magic == 0x93000000,
        "header CRC": zlib.crc32(bytes(header)) == hcrc,
        "payload size": size == len(data) - 64,
        "payload CRC": zlib.crc32(data[64:]) == dcrc,
        "fits the 0xd00000 partition": len(data) <= repack.RUNTIME_PART,
    }
    kernel = subprocess.run(["xz", "--format=lzma", "-d", "-c"], input=data[64:],
                            stdout=subprocess.PIPE, check=True).stdout
    gz_len = struct.unpack(">Q", kernel[repack.SIZE_OFF:repack.SIZE_OFF + 8])[0]
    checks["archive fits its slot"] = gz_len <= repack.INITRD_LEN
    slot = kernel[repack.INITRD_OFF:repack.INITRD_OFF + repack.INITRD_LEN]
    checks["slot padded with zeros"] = slot[gz_len:].count(0) == len(slot) - gz_len
    cpio = gzip.decompress(slot[:gz_len])
    entries = {}
    for name, f, body, _ in repack.cpio_entries(cpio):
        if name != "TRAILER!!!":
            entries[name] = (f[1], f[2], f[3], f[9], f[10], body)
    return {"len": len(data), "header": fields, "checks": checks, "kernel": kernel,
            "entries": entries, "stamp": stamp, "load": load, "entry": entry}


def tree(path):
    out = {}
    for base, dirs, files in os.walk(path):
        for name in dirs + files:
            full = os.path.join(base, name)
            rel = os.path.relpath(full, path)
            st = os.lstat(full)
            if os.path.islink(full):
                out[rel] = ("link", os.readlink(full))
            elif os.path.isdir(full):
                out[rel] = ("dir", "%o" % (st.st_mode & 0o7777))
            elif not os.path.isfile(full):
                out[rel] = ("special", "%o" % st.st_mode)
            else:
                with open(full, "rb") as f:
                    out[rel] = ("file", "%o %d %s" % (st.st_mode & 0o7777, st.st_size,
                                                    sha(f.read())))
    return out


def unsquash(blob, work, label):
    img = os.path.join(work, label + ".img")
    with open(img, "wb") as f:
        f.write(blob)
    info = subprocess.run(["unsquashfs", "-s", img], stdout=subprocess.PIPE,
                          check=True).stdout.decode()
    keep = [line for line in info.splitlines()
            if not line.startswith(("Found", "Creation", "Filesystem size", "Number of inodes"))]
    target = os.path.join(work, label)
    # unsquashfs leaves the modes to the umask; with the usual 022 both
    # trees lost the group write bit and a changed mode went unseen.
    subprocess.run(["unsquashfs", "-no-progress", "-d", target, img], check=True,
                   stdout=subprocess.DEVNULL, umask=0)
    return tree(target), keep


def diff_maps(old, new, label):
    lines = []
    for name in sorted(set(old) | set(new)):
        if name not in new:
            lines.append("  removed  %s" % name)
        elif name not in old:
            lines.append("  added    %s  (%s)" % (name, " ".join(map(str, new[name]))[:60]))
        elif old[name] != new[name]:
            was, now = (" ".join(map(str, entry)) for entry in (old[name], new[name]))
            lines.append("  changed  %s  (%s -> %s)" % (name, was[:40], now[:40]))
    print("%s: %d differences" % (label, len(lines)))
    for line in lines:
        print(line)


def main():
    stock = load_image(sys.argv[1])
    new = load_image(sys.argv[2])
    ok = True
    for label, img in (("vendor", stock), ("rebuilt", new)):
        bad = [k for k, v in img["checks"].items() if not v]
        print("%s image: %d bytes, time stamp %d, checks %s" %
              (label, img["len"], img["stamp"], "all pass" if not bad else "FAILED: " + ", ".join(bad)))
        ok = ok and not bad
    same_header = stock["header"][4:6] == new["header"][4:6] and stock["header"][7:] == new["header"][7:]
    print("header fields other than CRC, time and size: %s" % ("same" if same_header else "DIFFERENT"))
    a, b = stock["kernel"], new["kernel"]
    lo, hi = repack.INITRD_OFF, repack.SIZE_OFF + 8
    outside = len(a) == len(b) and a[:lo] == b[:lo] and a[hi:] == b[hi:]
    print("kernel outside the initramfs slot: %s (%d bytes)" %
          ("identical" if outside else "DIFFERENT", len(b)))
    ok = ok and same_header and outside

    strip = lambda e: {k: v[:5] + (sha(v[5]),) for k, v in e.items()
                       if k not in ("sqfs.img", "modsqfs.img")}
    diff_maps(strip(stock["entries"]), strip(new["entries"]), "initramfs entries (mode, owner, device, content)")

    work = tempfile.mkdtemp(prefix="verify-hardened-")
    try:
        for name in ("sqfs.img", "modsqfs.img"):
            old_tree, old_info = unsquash(stock["entries"][name][5], work, "old-" + name[:-4])
            new_tree, new_info = unsquash(new["entries"][name][5], work, "new-" + name[:-4])
            print("%s: %d -> %d bytes; file system parameters %s" %
                  (name, len(stock["entries"][name][5]), len(new["entries"][name][5]),
                   "same" if old_info == new_info else "DIFFERENT: %s" % new_info))
            ok = ok and old_info == new_info
            diff_maps(old_tree, new_tree, name + " contents (type, mode, size, content)")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print("RESULT: %s" % ("structure checks pass" if ok else "STRUCTURE CHECKS FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
