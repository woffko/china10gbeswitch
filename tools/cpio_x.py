#!/usr/bin/env python3
"""Extract a newc cpio archive found at an offset of a blob.

Safe for untrusted input: rejects absolute paths and '..', never writes
through a symlink (each parent component is checked), keeps symlinks as
symlinks, ignores device nodes (records them in a list instead)."""
import os
import stat
import sys


def safe_parent(root: str, rel: str) -> str:
    parts = rel.split("/")
    cur = root
    for p in parts[:-1]:
        cur = os.path.join(cur, p)
        if os.path.islink(cur):
            raise ValueError(f"parent is a symlink: {rel}")
        if not os.path.isdir(cur):
            os.mkdir(cur, 0o755)
    return os.path.join(cur, parts[-1])


def main() -> int:
    blob, off, root = sys.argv[1], int(sys.argv[2], 0), sys.argv[3]
    d = open(blob, "rb").read()
    os.makedirs(root, exist_ok=True)
    pos = off
    listing = []
    while True:
        h = d[pos:pos + 110]
        if h[:6] not in (b"070701", b"070702"):
            print(f"stop: bad magic at 0x{pos:x}")
            break
        f = [int(h[6 + 8 * i:14 + 8 * i], 16) for i in range(13)]
        mode, uid, gid, nlink, mtime, fsize, namesize = f[1], f[2], f[3], f[4], f[5], f[6], f[11]
        name = d[pos + 110:pos + 110 + namesize - 1].decode("utf-8", "replace")
        p = (pos + 110 + namesize + 3) & ~3
        body = d[p:p + fsize]
        pos = (p + fsize + 3) & ~3
        if name == "TRAILER!!!":
            print(f"end at 0x{pos:x} (archive length {pos - off})")
            break
        rel = name.lstrip("./").lstrip("/")
        if not rel or ".." in rel.split("/"):
            continue
        listing.append(f"{stat.filemode(mode)} {uid}:{gid} {fsize:9d} {rel}")
        dst = safe_parent(root, rel)
        if os.path.lexists(dst) and not os.path.isdir(dst):
            os.unlink(dst)
        if stat.S_ISDIR(mode):
            if not os.path.isdir(dst):
                os.mkdir(dst, 0o755)
        elif stat.S_ISLNK(mode):
            target = body.split(b"\0")[0].decode("utf-8", "replace")
            os.symlink(target, dst)
            listing[-1] += " -> " + target
        elif stat.S_ISREG(mode):
            fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
            os.write(fd, body)
            os.close(fd)
        # device nodes, fifos, sockets: listed only
    open(root.rstrip("/") + ".list", "w").write("\n".join(listing) + "\n")
    print(f"{len(listing)} entries")
    return 0


if __name__ == "__main__":
    sys.exit(main())
