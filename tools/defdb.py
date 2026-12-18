#!/usr/bin/env python3
"""List the defaults database built by defdb_data_init() in defdb.ko.

The function is a long run of
    li a0, INDEX ; (lui/addiu a1, STRING | li a1, VALUE) ; ... ; jal defdb_data_add
Arguments are followed with a tiny register tracker; string arguments are
resolved through the .rel.text relocations (R_MIPS_HI16/LO16 against
.rodata.str1.4).  Needs the Capstone Python module.

usage: defdb.py defdb.ko"""
import struct
import subprocess
import sys

from capstone import CS_ARCH_MIPS, CS_MODE_BIG_ENDIAN, CS_MODE_MIPS32, Cs


def sections(d):
    shoff = struct.unpack(">I", d[32:36])[0]
    shentsize, shnum, shstrndx = struct.unpack(">HHH", d[46:52])
    secs = []
    for i in range(shnum):
        s = struct.unpack(">IIIIIIIIII", d[shoff + i * shentsize:shoff + i * shentsize + 40])
        secs.append(s)
    stro = secs[shstrndx][4]
    names = [d[stro + s[0]:d.index(b"\0", stro + s[0])].decode() for s in secs]
    return secs, names


def main() -> int:
    path = sys.argv[1]
    d = open(path, "rb").read()
    secs, names = sections(d)
    idx = {n: i for i, n in enumerate(names)}
    text = secs[idx[".text"]]
    rod_i = idx[".rodata.str1.4"]
    rod = secs[rod_i]
    symtab = secs[idx[".symtab"]]
    strtab = secs[idx[".strtab"]]

    syms = []
    for o in range(symtab[4], symtab[4] + symtab[5], 16):
        name, value, size, info, other, shndx = struct.unpack(">IIIBBH", d[o:o + 16])
        nm = d[strtab[4] + name:d.index(b"\0", strtab[4] + name)].decode()
        syms.append((nm, value, size, info, shndx))
    fn = {s[0]: s for s in syms if s[3] & 0xF == 2}
    init = fn["defdb_data_init"]
    add = fn["defdb_data_add"]

    # relocations of .text: offset -> (type, symbol index)
    rel = secs[idx[".rel.text"]]
    relocs = {}
    for o in range(rel[4], rel[4] + rel[5], 8):
        off, info = struct.unpack(">II", d[o:o + 8])
        relocs[off] = (info & 0xFF, info >> 8)

    def rodata_str(addr):
        o = rod[4] + addr
        return d[o:d.index(b"\0", o)].decode("latin-1")

    md = Cs(CS_ARCH_MIPS, CS_MODE_MIPS32 | CS_MODE_BIG_ENDIAN)
    code = d[text[4] + init[1]:text[4] + init[1] + init[2]]
    reg = {}
    pend_hi = {}
    out = []
    insns = list(md.disasm(code, init[1]))
    i = 0
    while i < len(insns):
        ins = insns[i]
        word = struct.unpack(">I", d[text[4] + ins.address:text[4] + ins.address + 4])[0]
        r = relocs.get(ins.address)
        m, ops = ins.mnemonic, ins.op_str.replace("$", "").split(", ")
        if m == "lui":
            if r and r[0] == 5:  # R_MIPS_HI16
                pend_hi[ops[0]] = (word & 0xFFFF, r[1])
                reg[ops[0]] = None
            else:
                reg[ops[0]] = (int(ops[1], 0) << 16) & 0xFFFFFFFF
        elif m in ("addiu", "ori") and r and r[0] == 6:  # R_MIPS_LO16
            src = ops[1]
            hi = pend_hi.get(src)
            if hi is not None:
                lo = word & 0xFFFF
                lo = lo - 0x10000 if (m == "addiu" and lo & 0x8000) else lo
                addend = (hi[0] << 16) + lo
                sym = syms[hi[1]]
                if sym[4] == rod_i:
                    reg[ops[0]] = ("str", rodata_str(sym[1] + addend))
                else:
                    reg[ops[0]] = ("sym", sym[0], addend)
        elif m == "addiu" and len(ops) == 3:
            base = 0 if ops[1] == "zero" else reg.get(ops[1])
            reg[ops[0]] = (base + int(ops[2], 0)) & 0xFFFFFFFF if isinstance(base, int) else None
        elif m == "ori" and len(ops) == 3:
            base = 0 if ops[1] == "zero" else reg.get(ops[1])
            reg[ops[0]] = (base | int(ops[2], 0)) if isinstance(base, int) else None
        elif m == "move":
            reg[ops[0]] = 0 if ops[1] == "zero" else reg.get(ops[1])
        elif m in ("jal", "jalr"):
            # delay slot executes first
            if i + 1 < len(insns):
                insns[i], insns[i + 1] = insns[i + 1], insns[i]
                continue_delay = True
            else:
                continue_delay = False
            if continue_delay and insns[i].mnemonic not in ("jal", "jalr"):
                continue  # run the delay-slot instruction, then come back to the call
        if m in ("jal", "jalr") :
            tgt = relocs.get(ins.address)
            callee = syms[tgt[1]][0] if tgt else "?"
            if callee in (".text", "defdb_data_add") or (tgt and syms[tgt[1]][1] == add[1] and syms[tgt[1]][4] == idx[".text"]):
                out.append((reg.get("a0"), reg.get("a1"), reg.get("a2"), reg.get("a3")))
            for c in ("v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t9"):
                reg.pop(c, None)
        i += 1

    for a0, a1, a2, a3 in out:
        def f(v):
            if isinstance(v, tuple):
                return repr(v[1])
            return "?" if v is None else (hex(v) if v > 9 else str(v))
        print(f"{f(a0):>6}  a1={f(a1)}  a2={f(a2)}  a3={f(a3)}")
    print(f"# {len(out)} entries", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
