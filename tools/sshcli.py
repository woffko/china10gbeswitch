#!/usr/bin/env python3
"""Run a list of read-only commands on the switch over SSH and log the session.

A minimal expect: ssh runs on a pty, the script answers the password and
"Username:" / "Password:" prompts, pages through "--More--", and waits for
the prompt after each command.  Passwords come from the environment
(SW_USER, SW_PASS), never from argv.

usage: sshcli.py HOST COMMANDS_FILE LOG_FILE [KNOWN_HOSTS]
COMMANDS_FILE: one command per line; lines starting with '#' are skipped.
Only lines that start with an allowed read-only word are sent."""
import os
import pty
import re
import select
import sys
import time

ALLOWED = ("show ", "cat ", "ls", "ps", "netstat", "ifconfig", "uname", "id", "mount",
           "df", "free", "uptime", "lsmod", "dmesg", "ip ", "terminal length 0", "echo ",
           "head ", "md5sum ", "find ", "grep ", "which ", "env", "busybox", "date", "route",
           "arp", "?", "enable", "exit", "end", "whoami", "pwd", "top -b -n 1", "wc ")
PROMPT = re.compile(rb"(?:^|[\r\n])[^\r\n]{0,60}[#>$] ?$")


def main() -> int:
    host, cmd_file, log_file = sys.argv[1:4]
    known = sys.argv[4] if len(sys.argv) > 4 else "/dev/null"
    user = os.environ["SW_USER"]
    password = os.environ["SW_PASS"]
    cmds = [l.rstrip("\n") for l in open(cmd_file) if l.strip() and not l.startswith("#")]
    for c in cmds:
        if not c.startswith(ALLOWED):
            print(f"refusing non-read-only command: {c!r}", file=sys.stderr)
            return 2

    argv = ["ssh", "-tt",
            "-o", "HostKeyAlgorithms=+ssh-rsa", "-o", "PubkeyAcceptedAlgorithms=+ssh-rsa",
            "-o", "KexAlgorithms=+diffie-hellman-group14-sha1,diffie-hellman-group1-sha1",
            "-o", f"UserKnownHostsFile={known}", "-o", "StrictHostKeyChecking=accept-new",
            "-o", "PreferredAuthentications=password,keyboard-interactive,none",
            "-o", "PubkeyAuthentication=no", "-o", "ConnectTimeout=10",
            "-o", "NumberOfPasswordPrompts=1", f"{user}@{host}"]
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(argv[0], argv)
    log = open(log_file, "wb")
    buf = b""

    def pump(timeout: float) -> bytes:
        nonlocal buf
        r, _, _ = select.select([fd], [], [], timeout)
        if not r:
            return b""
        try:
            data = os.read(fd, 65536)
        except OSError:
            return b"\x04EOF"
        if not data:
            return b"\x04EOF"
        log.write(data)
        log.flush()
        buf += data
        return data

    def wait_prompt(limit: float) -> str:
        """Returns 'prompt', 'eof' or 'timeout'; answers login prompts and pagers."""
        nonlocal buf
        end = time.time() + limit
        quiet = 0.0
        sent_user = sent_pass = 0
        while time.time() < end:
            data = pump(0.3)
            if data == b"\x04EOF":
                return "eof"
            if data:
                quiet = 0.0
                tail = buf[-200:]
                low = tail.lower()
                if re.search(rb"--\s*more\s*--|press any key|<space>", low):
                    os.write(fd, b" ")
                    buf = b""
                    continue
                if re.search(rb"(user ?name|login): ?$", low) and sent_user < 2:
                    os.write(fd, user.encode() + b"\n")
                    sent_user += 1
                    buf = b""
                    continue
                if re.search(rb"password: ?$", low) and sent_pass < 3:
                    os.write(fd, password.encode() + b"\n")
                    sent_pass += 1
                    buf = b""
                    continue
            else:
                quiet += 0.3
                if quiet >= 0.9 and PROMPT.search(buf[-120:]):
                    return "prompt"
        return "timeout"

    state = wait_prompt(40)
    print(f"login: {state}", file=sys.stderr)
    if state != "prompt":
        log.close()
        return 1
    for c in cmds:
        buf = b""
        os.write(fd, c.encode() + b"\n")
        state = wait_prompt(60)
        print(f"{c!r}: {state}", file=sys.stderr)
        if state == "eof":
            break
    log.close()
    try:
        os.close(fd)
    except OSError:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
