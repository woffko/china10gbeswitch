#!/usr/bin/env python3
"""Rewrite GOT-relative references in a Ghidra pseudocode dump of a MIPS
uClibc binary.

Ghidra shows a string or local function as
    PTR___DT_MIPS_BASE_ADDRESS_004114d4 + 0x1198
(the GOT slot holds the load base and the code adds an offset), or as
    PTR_s_text_0041xxxx / PTR_DAT_0041xxxx + 0x10
This script reads the slot from the ELF, adds the offset, and replaces the
expression with the C string found there ("..." form) or with FUN_<addr>
when the target is inside an executable section.

usage: resolve_got.py ELF DUMP.c [GHIDRA_BASE] > OUT.c
GHIDRA_BASE: image base Ghidra used for a shared object (default 0 for
ET_EXEC; pass the hex base, usually 10000, for ET_DYN)."""
import re
import struct
import sys


class Elf:
    def __init__(self, path: str, base: int):
        self.d = open(path, "rb").read()
        d = self.d
        assert d[:4] == b"\x7fELF" and d[4] == 1 and d[5] == 2, "want ELF32 BE"
        (self.etype,) = struct.unpack(">H", d[16:18])
        phoff, shoff = struct.unpack(">II", d[28:36])
        phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack(">HHHHH", d[42:52])
        self.base = base
        self.segs = []
        for i in range(phnum):
            p = struct.unpack(">IIIIIIII", d[phoff + i * phentsize:phoff + i * phentsize + 32])
            if p[0] == 1:  # PT_LOAD
                self.segs.append((p[2], p[1], p[4], p[6]))  # vaddr, off, filesz, flags
        self.exec_ranges = []
        for i in range(shnum):
            s = struct.unpack(">IIIIIIIIII", d[shoff + i * shentsize:shoff + i * shentsize + 40])
            if s[2] & 4 and s[4]:  # SHF_EXECINSTR
                self.exec_ranges.append((s[3], s[3] + s[5]))

    def off(self, va: int):
        va -= self.base
        for vaddr, off, filesz, _ in self.segs:
            if vaddr <= va < vaddr + filesz:
                return off + va - vaddr
        return None

    def u32(self, va: int):
        o = self.off(va)
        if o is None:
            return None
        return struct.unpack(">I", self.d[o:o + 4])[0]

    def is_code(self, va: int) -> bool:
        va -= self.base
        return any(a <= va < b for a, b in self.exec_ranges)

    def cstr(self, va: int):
        o = self.off(va)
        if o is None:
            return None
        end = self.d.find(b"\0", o, o + 600)
        if end < 0 or end == o:
            return None
        raw = self.d[o:end]
        if any(c < 9 or (13 < c < 32) or c > 126 for c in raw):
            return None
        return raw.decode("ascii")


def main() -> int:
    elf_path, dump = sys.argv[1], sys.argv[2]
    base = int(sys.argv[3], 16) if len(sys.argv) > 3 else 0
    elf = Elf(elf_path, base)
    text = open(dump).read()

    pat = re.compile(r"PTR_(?:[A-Za-z0-9_]*_)?([0-9a-f]{8})\b(?: \+ (-?)(0x[0-9a-f]+|\d+))?")

    def repl(m: "re.Match[str]") -> str:
        slot = int(m.group(1), 16)
        val = elf.u32(slot)
        if val is None:
            return m.group(0)
        delta = int(m.group(3), 0) if m.group(3) else 0
        if m.group(2):
            delta = -delta
        tgt = (val + base + delta) & 0xFFFFFFFF if elf.etype == 3 else (val + delta) & 0xFFFFFFFF
        if not m.group(3) and not m.group(0).startswith("PTR___DT_MIPS_BASE") and not re.match(r"PTR_[0-9a-f]{8}$", m.group(0)):
            # plain slot: keep imports and data pointers readable as they are
            s = elf.cstr(tgt) if m.group(0).startswith("PTR_s_") else None
            return '"' + s.replace("\n", "\\n") + '"' if s else m.group(0)
        if elf.is_code(tgt):
            return f"FUN_{tgt:08x}"
        s = elf.cstr(tgt)
        if s is not None:
            return '"' + s.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"') + '"'
        return f"DAT_{tgt:08x}"

    sys.stdout.write(pat.sub(repl, text))
    return 0


if __name__ == "__main__":
    sys.exit(main())
