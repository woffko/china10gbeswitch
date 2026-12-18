#!/usr/bin/env python3
"""Parse the 64-byte legacy U-Boot style header of the switch image,
check both CRC-32 values and unpack the LZMA payload."""
import lzma
import struct
import sys
import time
import zlib


def main() -> int:
    path, out = sys.argv[1], sys.argv[2]
    data = open(path, "rb").read()
    hdr = data[:64]
    (magic, hcrc, tstamp, size, load, ep, dcrc,
     os_, arch, typ, comp) = struct.unpack(">IIIIIIIBBBB", hdr[:32])
    name = hdr[32:64].rstrip(b"\0")
    calc_h = zlib.crc32(hdr[:4] + b"\0\0\0\0" + hdr[8:]) & 0xFFFFFFFF
    payload = data[64:64 + size]
    calc_d = zlib.crc32(payload) & 0xFFFFFFFF
    print(f"magic   0x{magic:08x}")
    print(f"hcrc    0x{hcrc:08x} computed 0x{calc_h:08x} {'OK' if calc_h == hcrc else 'BAD'}")
    print(f"time    {tstamp} = {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(tstamp))}")
    print(f"size    {size} (file {len(data)}, header+size {64 + size})")
    print(f"load    0x{load:08x}  entry 0x{ep:08x}")
    print(f"dcrc    0x{dcrc:08x} computed 0x{calc_d:08x} {'OK' if calc_d == dcrc else 'BAD'}")
    print(f"os {os_} arch {arch} type {typ} comp {comp} name {name!r}")
    if len(data) > 64 + size:
        print(f"trailer {len(data) - 64 - size} bytes: {data[64 + size:][:64].hex()}")
    dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
    raw = dec.decompress(payload)
    print(f"lzma    unpacked {len(raw)} bytes, unused tail {len(dec.unused_data)}")
    open(out, "wb").write(raw)
    return 0


if __name__ == "__main__":
    sys.exit(main())
