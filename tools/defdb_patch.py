#!/usr/bin/env python3
"""Change factory defaults in defdb.ko of the GS9303-8 firmware 3.5.0.10.

defdb.ko builds the table of factory defaults in code: one pass adds up the
sizes, a second pass calls defdb_data_add() for every entry. This tool
edits the entries below and refuses to touch a module whose code does not
look exactly like the one it was written for.

    index 0x24  password of the console "password recovery" procedure
    index 0x25  password of the hidden CLI debug mode
    index 0x26  1 = the debug mode may be entered over Telnet/SSH
    index 0xc7  password of the default account (shares the string "admin"
                with the account name, index 0xc6)
    index 0xcb  HTTP service on by default
    index 0xcc  HTTPS service on by default
    version     string shown as the firmware version

The two service passwords and the version are replaced inside their
string slots. The service passwords must keep their length: entry 0x3b,
which follows them in the table, is the only one the module writes with a
plain word store, and it stays word-aligned only if nothing before it
changes size. (Loads of the other numbers are unaligned in the vendor
module already.) The account password needs a string of its own: the string
section is moved to the end of the file and extended, the second pass is
changed to pass "admin" + offset for index 0xc7, and the constant of the
first pass grows by the difference in length (the first pass measures
"admin" twice).

usage: defdb_patch.py IN.ko OUT.ko [--recovery-password S] [--debug-password S]
                      [--admin-password S] [--version S] [--remote-debug 0|1]
                      [--http 0|1] [--https 0|1]
"""
import argparse
import struct
import sys

STR_SECTION = ".rodata.str1.4"
OLD_RECOVERY = b"switch@realtek.com"
OLD_DEBUG = b"rtk2379"
OLD_VERSION = b"3.5.0.10"
OLD_ACCOUNT = b"admin"
SIZE_CONSTANT_INSN = 0x24840357   # addiu a0,a0,855 in the sizing pass

LI_A0_VALUE = 0x24040001   # li a0,1: the entry is a number
LI_A0_STRING = 0x24040002  # li a0,2: the entry is a string
MOVE_A2_ZERO = 0x00003021
MOVE_A3_ZERO = 0x00003821
LI_A3 = 0x24070000         # li a3,N
JALR_S0 = 0x0200F809
SW_ZERO_16_SP = 0xAFA00010
SW_S2_16_SP = 0xAFB20010
SW_T8_16_SP = 0xAFB80010
ADDIU_T8_S2 = 0x26580000   # addiu t8,s2,N


class PatchError(Exception):
    pass


def read_sections(data):
    if data[:7] != b"\x7fELF\x01\x02\x01":
        raise PatchError("not a 32-bit big-endian ELF file")
    shoff = struct.unpack(">I", data[32:36])[0]
    shentsize, shnum, shstrndx = struct.unpack(">HHH", data[46:52])
    if shentsize != 40:
        raise PatchError("unexpected section header size")
    headers = [list(struct.unpack(">10I", data[shoff + i * 40:shoff + i * 40 + 40]))
               for i in range(shnum)]
    names_off = headers[shstrndx][4]
    names = [data[names_off + h[0]:data.index(b"\0", names_off + h[0])].decode() for h in headers]
    return shoff, headers, names


def find_unique(text, word):
    needle = struct.pack(">I", word)
    hits = [i for i in range(0, len(text), 4) if text[i:i + 4] == needle]
    if len(hits) != 1:
        raise PatchError("instruction %08x found %d times, expected once" % (word, len(hits)))
    return hits[0]


def words_at(text, off, count):
    return list(struct.unpack(">%dI" % count, text[off:off + 4 * count]))


def put_word(buf, off, word):
    buf[off:off + 4] = struct.pack(">I", word)


def string_slot(section, value):
    """Offset and room (bytes up to the next string) of a string in the section."""
    off = section.find(b"\0" + value + b"\0")
    if off < 0 or section.find(b"\0" + value + b"\0", off + 1) >= 0:
        raise PatchError("string %r not found exactly once" % value)
    off += 1
    if off % 4:
        raise PatchError("string %r is not aligned" % value)
    end = off + len(value)
    while end < len(section) and section[end] == 0:
        end += 1
    return off, end - off


def replace_in_slot(section, old, new, what, same_length=False):
    off, room = string_slot(bytes(section), old)
    if len(new) + 1 > room:
        raise PatchError("%s: at most %d characters fit" % (what, room - 1))
    if same_length and len(new) != len(old):
        raise PatchError("%s: must be exactly %d characters long" % (what, len(old)))
    section[off:off + room] = new + b"\0" * (room - len(new))


def check_text(value, what, allow=None):
    raw = value.encode("ascii")
    for ch in raw:
        if ch <= 0x20 or ch >= 0x7F or (allow is not None and chr(ch) not in allow):
            raise PatchError("%s: character %r not allowed" % (what, chr(ch)))
    if not raw:
        raise PatchError("%s: empty" % what)
    return raw


def set_number(text, index, old_insn, new_value, what):
    """Change the value of a numeric entry. Returns the previous value."""
    pos = find_unique(text, 0x24050000 | index)   # li a1,INDEX
    seq = words_at(text, pos - 4, 6)
    if (seq[0] != LI_A0_VALUE or seq[2] != MOVE_A2_ZERO or seq[3] != old_insn or
            seq[4] != JALR_S0 or seq[5] != SW_ZERO_16_SP):
        raise PatchError("%s: unexpected code around index %#x" % (what, index))
    put_word(text, pos + 8, LI_A3 | new_value if new_value else MOVE_A3_ZERO)
    return 0 if old_insn == MOVE_A3_ZERO else old_insn & 0xFFFF


def patch(data, opts):
    shoff, headers, names = read_sections(data)
    out = bytearray(data)
    text_i = names.index(".text")
    str_i = names.index(STR_SECTION)
    text_off, text_size = headers[text_i][4], headers[text_i][5]
    str_off, str_size = headers[str_i][4], headers[str_i][5]
    text = bytearray(data[text_off:text_off + text_size])
    section = bytearray(data[str_off:str_off + str_size])
    notes = []

    if opts.recovery_password is not None:
        new = check_text(opts.recovery_password, "recovery password")
        replace_in_slot(section, OLD_RECOVERY, new, "recovery password", same_length=True)
        notes.append("index 0x24: recovery password replaced")
    if opts.debug_password is not None:
        new = check_text(opts.debug_password, "debug password")
        replace_in_slot(section, OLD_DEBUG, new, "debug password", same_length=True)
        notes.append("index 0x25: debug password replaced")
    if opts.version is not None:
        new = check_text(opts.version, "version",
                         "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_")
        replace_in_slot(section, OLD_VERSION, new, "version")
        notes.append("version: %s" % opts.version)
    if opts.remote_debug is not None:
        set_number(text, 0x26, LI_A3 | 1, opts.remote_debug, "remote debug")
        notes.append("index 0x26: remote debug %d" % opts.remote_debug)
    if opts.http is not None:
        set_number(text, 0xCB, LI_A3 | 1, opts.http, "HTTP default")
        notes.append("index 0xcb: HTTP %d" % opts.http)
    if opts.https is not None:
        set_number(text, 0xCC, MOVE_A3_ZERO, opts.https, "HTTPS default")
        notes.append("index 0xcc: HTTPS %d" % opts.https)

    if opts.admin_password is not None:
        new = check_text(opts.admin_password, "account password")
        account_off, _ = string_slot(bytes(section), OLD_ACCOUNT)
        new_off = (len(section) + 3) & ~3
        delta = new_off - account_off
        if not 0 < delta < 0x8000:
            raise PatchError("account password: string too far from the account name")
        pos = find_unique(text, 0x240500C7)   # li a1,0xc7
        seq = words_at(text, pos - 8, 6)
        if seq != [SW_S2_16_SP, LI_A0_STRING, 0x240500C7, MOVE_A2_ZERO, JALR_S0, MOVE_A3_ZERO]:
            raise PatchError("account password: unexpected code around index 0xc7")
        prev = words_at(text, find_unique(text, 0x240500C6) - 8, 6)
        if prev != [SW_S2_16_SP, LI_A0_STRING, 0x240500C6, MOVE_A2_ZERO, JALR_S0, MOVE_A3_ZERO]:
            raise PatchError("account password: unexpected code around index 0xc6")
        # a2 is not read for a string entry; its instruction slot stores the
        # pointer instead, and the first slot computes it.
        put_word(text, pos - 8, ADDIU_T8_S2 | delta)
        put_word(text, pos + 4, SW_T8_16_SP)
        size_pos = find_unique(text, SIZE_CONSTANT_INSN)
        grown = (SIZE_CONSTANT_INSN & 0xFFFF) + len(new) - len(OLD_ACCOUNT)
        if not 0 < grown < 0x8000:
            raise PatchError("account password: size constant out of range")
        put_word(text, size_pos, (SIZE_CONSTANT_INSN & 0xFFFF0000) | grown)
        section += b"\0" * (new_off - len(section)) + new + b"\0"
        section += b"\0" * (-len(section) % 4)
        notes.append("index 0xc7: own string at section offset %#x" % new_off)

    out[text_off:text_off + text_size] = text
    if len(section) == str_size:
        out[str_off:str_off + str_size] = section
    else:
        # The section grew: put it at the end of the file and blank the old copy.
        out[str_off:str_off + str_size] = b"\0" * str_size
        out += b"\0" * (-len(out) % 4)
        new_str_off = len(out)
        out += section
        entry = shoff + str_i * 40
        out[entry + 16:entry + 24] = struct.pack(">II", new_str_off, len(section))
    return bytes(out), notes


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("input")
    ap.add_argument("output")
    ap.add_argument("--recovery-password")
    ap.add_argument("--debug-password")
    ap.add_argument("--admin-password")
    ap.add_argument("--secrets", metavar="FILE",
                    help="take the three passwords from the lines recovery_password=, "
                         "debug_password= and admin_password= of FILE; a command line "
                         "is readable by every user of the machine while it runs")
    ap.add_argument("--version")
    ap.add_argument("--remote-debug", type=int, choices=(0, 1))
    ap.add_argument("--http", type=int, choices=(0, 1))
    ap.add_argument("--https", type=int, choices=(0, 1))
    opts = ap.parse_args()
    if opts.secrets is not None:
        wanted = {"recovery_password", "debug_password", "admin_password"}
        with open(opts.secrets) as f:
            for line in f:
                key, sep, value = line.rstrip("\n").partition("=")
                if sep and key.strip() in wanted:
                    setattr(opts, key.strip(), value.strip())
    with open(opts.input, "rb") as f:
        data = f.read()
    try:
        out, notes = patch(data, opts)
    except (PatchError, ValueError, UnicodeEncodeError) as exc:
        print("defdb_patch: %s" % exc, file=sys.stderr)
        return 1
    with open(opts.output, "wb") as f:
        f.write(out)
    for note in notes:
        print(note)
    return 0


if __name__ == "__main__":
    sys.exit(main())
