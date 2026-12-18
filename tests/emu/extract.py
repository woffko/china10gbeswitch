#!/usr/bin/env python3
"""Unpack a GS9303-8 image into a directory tree for emulation.

usage: extract.py IMAGE ROOT
Writes the initramfs to ROOT (modes kept, device nodes skipped and listed)
and the contents of sqfs.img to ROOT/sqfs.
"""
import gzip
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tools"))
import repack  # noqa: E402


def main():
    image, root = sys.argv[1], sys.argv[2]
    data = open(image, "rb").read()
    kernel = subprocess.run(["xz", "--format=lzma", "-d", "-c"], input=data[64:],
                            stdout=subprocess.PIPE, check=True).stdout
    off = repack.INITRD_OFF
    cpio = gzip.decompress(gzip_slot(kernel, off))
    os.makedirs(root)
    skipped = []
    for name, fields, body, _ in repack.cpio_entries(cpio):
        if name in (".", "TRAILER!!!"):
            continue
        if name.startswith("/") or ".." in name.split("/"):
            raise SystemExit("unsafe name " + name)
        path = os.path.join(root, name)
        kind = fields[1] & 0o170000
        if kind == 0o040000:
            os.makedirs(path, exist_ok=True)
            os.chmod(path, fields[1] & 0o7777)
        elif kind == 0o120000:
            os.symlink(body.rstrip(b"\0").decode(), path)
        elif kind == 0o100000:
            with open(path, "wb") as f:
                f.write(body)
            os.chmod(path, fields[1] & 0o7777)
        else:
            skipped.append(name)
    os.rmdir(os.path.join(root, "sqfs"))
    subprocess.run(["unsquashfs", "-no-progress", "-d", os.path.join(root, "sqfs"),
                    os.path.join(root, "sqfs.img")], check=True, stdout=subprocess.DEVNULL)
    os.unlink(os.path.join(root, "sqfs.img"))
    os.unlink(os.path.join(root, "modsqfs.img"))
    print("skipped device nodes:", len(skipped))


def gzip_slot(kernel, off):
    """The gzip stream is followed by zero padding up to the size field."""
    import struct
    size = struct.unpack(">Q", kernel[repack.SIZE_OFF:repack.SIZE_OFF + 8])[0]
    return kernel[off:off + size]


if __name__ == "__main__":
    main()
