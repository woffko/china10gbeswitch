#!/usr/bin/env python3
"""Rebuild the switch image (Realtek turnkey 3.5.0.10 for GS9303-8) with
changed files in its initramfs.

The image is a 64-byte header followed by an LZMA stream of the kernel. The
kernel holds a gzip-compressed cpio (newc) archive in a fixed slot, followed by
a 64-bit big-endian size field. This script rewrites members of that archive
without touching the other entries, compresses it again, puts it back into the
slot (it must not grow), fixes the size field, compresses the kernel and writes
a header with new size, time stamp and both CRC-32 values.

usage:
  repack.py KERNEL.bin ORIGINAL.bin OUT.bin [--replace NAME=FILE]...
            [--add NAME=FILE:OCTMODE]... [--link NAME=TARGET]... [--remove NAME]...
            [--time EPOCH]

KERNEL.bin is the unpacked kernel (tools/hdr.py writes it), ORIGINAL.bin the
vendor image, used only for its header. Offsets are those of 3.5.0.10 and are
checked before use.
"""
import argparse
import lzma
import struct
import subprocess
import sys
import time
import zlib

INITRD_OFF = 0x39AF48       # gzip stream inside the unpacked kernel
INITRD_LEN = 9937281        # its length in the vendor image
SIZE_OFF = 0xD150CC         # 64-bit big-endian __initramfs_size
KERNEL_LEN = 13719248
RUNTIME_PART = 0xD00000     # firmware partition on a 16 MiB flash


def cpio_entries(buf: bytes):
    """Yield (name, header_fields, data, raw_bytes) for each newc entry."""
    pos = 0
    while True:
        if buf[pos:pos + 6] != b"070701":
            raise ValueError(f"bad cpio magic at {pos:#x}")
        fields = [int(buf[pos + 6 + i * 8:pos + 14 + i * 8], 16) for i in range(13)]
        namesize, filesize = fields[11], fields[6]
        name_start = pos + 110
        name = buf[name_start:name_start + namesize - 1].decode()
        data_start = (name_start + namesize + 3) & ~3
        end = (data_start + filesize + 3) & ~3
        yield name, fields, buf[data_start:data_start + filesize], buf[pos:end]
        pos = end
        if name == "TRAILER!!!":
            return


def cpio_entry(name: str, fields: list, data: bytes) -> bytes:
    fields = list(fields)
    fields[6] = len(data)
    raw_name = name.encode() + b"\0"
    fields[11] = len(raw_name)
    out = b"070701" + b"".join(b"%08X" % f for f in fields) + raw_name
    out += b"\0" * (-len(out) % 4)
    out += data
    out += b"\0" * (-len(out) % 4)
    return out


def rewrite_cpio(cpio: bytes, replace: dict, add: list, remove: set, links: list = ()):
    """links holds (name, target): symbolic links to add, with the owner and
    the time of the first link of the archive."""
    out = []
    seen = set()
    names = set()
    max_ino = 0
    template = None
    link_template = None
    tail = b""
    for name, fields, data, raw in cpio_entries(cpio):
        if name == "TRAILER!!!":
            tail = raw
            break
        max_ino = max(max_ino, fields[0])
        mode = fields[1]
        names.add(name)
        if (mode & 0o170000) == 0o100000 and fields[4] == 1 and template is None:
            template = fields
        if (mode & 0o170000) == 0o120000 and link_template is None:
            link_template = fields
        if name in remove:
            seen.add(name)
            continue
        if name in replace:
            if (mode & 0o170000) != 0o100000 or fields[4] != 1:
                raise ValueError(f"{name}: not a plain single-link file")
            out.append(cpio_entry(name, fields, replace[name]))
            seen.add(name)
        else:
            out.append(raw)
    missing = (set(replace) | remove) - seen
    if missing:
        raise ValueError(f"not in the archive: {sorted(missing)}")
    for name, data, mode in add:
        fields = list(template)
        max_ino += 1
        fields[0] = max_ino
        fields[1] = 0o100000 | mode
        fields[4] = 1
        out.append(cpio_entry(name, fields, data))
    for name, target in links:
        if name in names or link_template is None:
            raise ValueError(f"{name}: already in the archive, or no link to copy the fields from")
        fields = list(link_template)
        max_ino += 1
        fields[0] = max_ino
        fields[4] = 1
        # The links of the vendor archive carry a final zero byte in their text.
        out.append(cpio_entry(name, fields, target.encode() + b"\0"))
    body = b"".join(out) + tail
    # keep the vendor archive's total length rule: padded to 512 bytes
    body += b"\0" * (-len(body) % 512)
    return body


def gzip_best(data: bytes) -> bytes:
    """gzip -9 -n: gives the vendor's stream byte for byte when nothing changed."""
    return subprocess.run(["gzip", "-9", "-n", "-c"], input=data, check=True,
                          capture_output=True).stdout


def lzma_alone(data: bytes) -> bytes:
    """xz --format=lzma -9: gives the vendor's payload byte for byte as well."""
    return subprocess.run(["xz", "--format=lzma", "-9", "-T1", "-c"], input=data,
                          check=True, capture_output=True).stdout


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("kernel")
    ap.add_argument("original")
    ap.add_argument("out")
    ap.add_argument("--replace", action="append", default=[])
    ap.add_argument("--add", action="append", default=[])
    ap.add_argument("--remove", action="append", default=[])
    ap.add_argument("--link", action="append", default=[])
    ap.add_argument("--time", type=int, default=None)
    args = ap.parse_args()

    kernel = bytearray(open(args.kernel, "rb").read())
    if len(kernel) != KERNEL_LEN or kernel[INITRD_OFF:INITRD_OFF + 2] != b"\x1f\x8b":
        raise SystemExit("kernel does not look like 3.5.0.10")
    if struct.unpack(">Q", kernel[SIZE_OFF:SIZE_OFF + 8])[0] != INITRD_LEN:
        raise SystemExit("size field is not where 3.5.0.10 has it")
    old_gz = bytes(kernel[INITRD_OFF:INITRD_OFF + INITRD_LEN])
    cpio = zlib.decompress(old_gz, 31)

    replace = {}
    for item in args.replace:
        name, path = item.split("=", 1)
        replace[name] = open(path, "rb").read()
    add = []
    for item in args.add:
        name, rest = item.split("=", 1)
        path, mode = rest.rsplit(":", 1)
        add.append((name, open(path, "rb").read(), int(mode, 8)))
    links = [tuple(item.split("=", 1)) for item in args.link]
    new_cpio = rewrite_cpio(cpio, replace, add, set(args.remove), links)
    new_gz = gzip_best(new_cpio)
    print(f"cpio    {len(cpio)} -> {len(new_cpio)} bytes"
          f"{' (identical)' if new_cpio == cpio else ''}")
    print(f"gzip    {INITRD_LEN} -> {len(new_gz)} bytes, slot spare {INITRD_LEN - len(new_gz)}")
    if len(new_gz) > INITRD_LEN:
        raise SystemExit("the new archive does not fit into the kernel slot")
    kernel[INITRD_OFF:INITRD_OFF + INITRD_LEN] = new_gz + b"\0" * (INITRD_LEN - len(new_gz))
    kernel[SIZE_OFF:SIZE_OFF + 8] = struct.pack(">Q", len(new_gz))

    payload = lzma_alone(bytes(kernel))
    hdr = bytearray(open(args.original, "rb").read(64))
    old_payload_head = open(args.original, "rb").read(64 + 13)[64:]
    if payload[:13] != old_payload_head:
        raise SystemExit(f"LZMA header differs: {payload[:13].hex()} vs {old_payload_head.hex()}")
    tstamp = args.time if args.time is not None else int(time.time())
    struct.pack_into(">I", hdr, 8, tstamp)
    struct.pack_into(">I", hdr, 12, len(payload))
    struct.pack_into(">I", hdr, 24, zlib.crc32(payload) & 0xFFFFFFFF)
    struct.pack_into(">I", hdr, 4, 0)
    struct.pack_into(">I", hdr, 4, zlib.crc32(bytes(hdr)) & 0xFFFFFFFF)
    image = bytes(hdr) + payload
    print(f"image   {len(image)} bytes, partition spare {RUNTIME_PART - len(image)}")
    if len(image) > RUNTIME_PART:
        raise SystemExit("image is larger than the firmware partition")

    # read back what was written
    back = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE).decompress(image[64:])
    if back != bytes(kernel):
        raise SystemExit("read-back of the kernel failed")
    n = struct.unpack(">Q", back[SIZE_OFF:SIZE_OFF + 8])[0]
    if zlib.decompress(back[INITRD_OFF:INITRD_OFF + n], 31) != new_cpio:
        raise SystemExit("read-back of the archive failed")
    open(args.out, "wb").write(image)
    print(f"wrote   {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
