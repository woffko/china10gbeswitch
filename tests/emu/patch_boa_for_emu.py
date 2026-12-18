#!/usr/bin/env python3
"""Test aid: make the copy of boa in an emulation tree skip initgroups().

A user namespace with a single uid cannot call setgroups(), so the vendor
web server stops at start. This replaces the call instruction with
"move v0,zero" in the copy inside the emulation tree. The image itself is
never touched.
usage: patch_boa_for_emu.py ROOT
"""
import struct
import sys

path = sys.argv[1] + "/sqfs/bin/boa"
data = bytearray(open(path, "rb").read())
OFF = 0x43A4
if data[OFF:OFF + 4] == struct.pack(">I", 0x00001021):
    print("already patched")
elif data[OFF - 12:OFF + 4] == bytes.fromhex("8f9984e88c4400008c45000c0320f809"):
    data[OFF:OFF + 4] = struct.pack(">I", 0x00001021)
    open(path, "wb").write(data)
    print("patched", path)
else:
    sys.exit("unexpected code")
