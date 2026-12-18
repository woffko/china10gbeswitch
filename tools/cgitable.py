#!/usr/bin/env python3
"""Dump the command tables of get.cgi / set.cgi.

usage: cgitable.py ELF GOT_SLOT_HEX
GOT_SLOT_HEX is the slot Ghidra names PTR_catGetTbl_<addr> / PTR_catSetTbl_<addr>:
0x477428 in get.cgi and 0x448b40 in set.cgi of 3.5.0.10.
The table is {char *category; struct {char *name; handler} *cmds;}[]."""
import struct
import sys


def commands(d: bytes, slot: int):
    """(command name, handler address) of every entry, in table order."""
    phoff = struct.unpack(">I", d[28:32])[0]
    phentsize, phnum = struct.unpack(">HH", d[42:46])
    segs = []
    for i in range(phnum):
        p = struct.unpack(">IIIIIIII", d[phoff + i * phentsize:phoff + i * phentsize + 32])
        if p[0] == 1:
            segs.append((p[2], p[1], p[4]))

    def off(va):
        for v, o, s in segs:
            if v <= va < v + s:
                return o + va - v
        raise ValueError(hex(va))

    def u32(va):
        o = off(va)
        return struct.unpack(">I", d[o:o + 4])[0]

    def cstr(va):
        o = off(va)
        return d[o:d.index(b"\0", o)].decode("ascii", "replace")

    found = []
    tbl = u32(slot)
    while True:
        cat, sub = u32(tbl), u32(tbl + 4)
        if cat == 0:
            break
        cname = cstr(cat)
        while True:
            name, fn = u32(sub), u32(sub + 4)
            if name == 0:
                break
            found.append(("%s_%s" % (cname, cstr(name)), fn))
            sub += 8
        tbl += 8
    return found


def main() -> int:
    with open(sys.argv[1], "rb") as f:
        found = commands(f.read(), int(sys.argv[2], 16))
    for name, fn in found:
        print(f"{name} 0x{fn:08x}")
    print(f"# {len(found)} commands", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
