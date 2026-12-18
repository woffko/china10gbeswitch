#!/usr/bin/env python3
"""Read-only use of the serial console of the running switch.

    console.py state                 which prompt the console shows
    console.py cli FILE              CLI "show" commands, one per line
    console.py sh FILE               root shell read commands, one per line
    console.py flash-hash SIZE       SHA-256 of the first SIZE bytes of the
                                     firmware partition (read back to RAM)
    console.py logout                bring the console to the login screen
    console.py check cli|sh FILE     only say which lines would be sent

Every line of FILE is checked against a short list of commands that read
and do not change anything; one refused line stops the run before the
console is touched. "cli", "sh" and "flash-hash" log in, do their work and
log out again, so the console is never left open.

The console is reached through tools/swcon.ps1 on the Windows host (COM1
by default, SW_CON_PORT names another port). Only one program can hold the
port: when it is busy this script stops and tells so; it never closes
another program.

    SW_CON_USER, SW_CON_PASS   CLI account (environment only)
    SW_CON_SECONDS             time limit for one command, default 20

The root shell is behind the service menu of the CLI. Its password is read
from build/secrets.txt by this script and is never printed. Output lines
that carry a password, a secret, a community or a key are masked before
they are printed; the session log in logs/ keeps everything that was
received and must not be copied anywhere.
"""
import datetime
import os
import re
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MARKERS = re.compile(r"^(----- received:|expect: (NOT )?matched)$")
ROOT_PROMPT = r"(?m)^~ # ?$"
CLI_PROMPT = r"(?m)^\S{1,63}# ?$"
FIRMWARE_DEVICE = "/dev/mtdchar10"
FIRMWARE_PARTITION_BYTES = 0xD00000
READ_BACK_FILE = "/tmp/fw.audit"

WORD = r"[A-Za-z0-9_./:@%+,=-]+"
GLOB_WORD = r"[A-Za-z0-9_./:@%+,=*?-]+"
SHELL_RULES = (
    ("cat", r"cat( %s)+" % WORD),
    ("ls", r"ls( -[A-Za-z]+)*( %s)*" % GLOB_WORD),
    ("ps", r"ps( -?[A-Za-z]+)?"),
    ("netstat", r"netstat( -[A-Za-z]+)*"),
    ("ifconfig", r"ifconfig( -a| [a-z][a-z0-9.]*)?"),
    ("route", r"route( -n)?"),
    ("arp", r"arp( -[an]+)?"),
    ("ip", r"ip( -[46])? (addr|link|route|neigh|rule)( show)?( dev [a-z][a-z0-9.]*)?"),
    ("mount", r"mount"),
    ("df", r"df( -[hk])?"),
    ("uname", r"uname( -a)?"),
    ("date", r"date"),
    ("lsmod", r"lsmod"),
    ("pwd", r"pwd"),
    # The image has no /bin/swguard link, so only the full path works on the unit.
    ("/sqfs/bin/swguard", r"/sqfs/bin/swguard phy-status"),
)
# Files a read command must not print: private keys, the kernel's memory
# and message devices, everything under /dev.
SECRET_NAME = re.compile(r"(^|[._-])(key|secret|secrets|shadow|private|id_rsa|id_dsa|id_ecdsa)([._-]|$)", re.I)
# Everything after one of these words is hidden in printed output.
MASK = re.compile(r"(?i)^(.*?\b(?:password|secret|community|key)\b)\s+\S.*$")


class ConsoleError(Exception):
    pass


def refused_shell(line):
    """Reason why LINE must not go to the root shell, or None."""
    name = line.split(" ", 1)[0]
    for rule_name, pattern in SHELL_RULES:
        if rule_name == name:
            if not re.fullmatch(pattern, line):
                return "arguments not on the list for '%s'" % name
            break
    else:
        return "command '%s' is not on the list" % name
    if name == "cat":
        for path in line.split(" ")[1:]:
            base = path.rstrip("/").rsplit("/", 1)[-1]
            if path.startswith("/dev/") or path == "/dev":
                return "device files are not read"
            if base in ("kcore", "kmsg"):
                return "'%s' is not read" % base
            if SECRET_NAME.search(base) and not base.endswith(".pub"):
                return "'%s' may hold a private key or a secret" % base
            if ".." in path.split("/"):
                return "no '..' in paths"
    return None


def refused_cli(line):
    """Reason why LINE must not go to the CLI, or None."""
    if not re.fullmatch(r"show [A-Za-z0-9][A-Za-z0-9 ./:_-]*", line):
        return "only 'show ...' with plain words"
    return None


def read_commands(path, refused):
    """Lines of PATH as a list; raises ConsoleError when one is refused."""
    commands = []
    with open(path, encoding="ascii") as handle:
        for number, raw in enumerate(handle, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            reason = refused(line)
            if reason:
                raise ConsoleError("line %d refused (%s): %r" % (number, reason, line))
            commands.append(line)
    if not commands:
        raise ConsoleError("no commands in %s" % path)
    return commands


def mask(text):
    return "\n".join(MASK.sub(r"\1 <masked>", line) for line in text.split("\n"))


def windows_path(path):
    done = subprocess.run(["wslpath", "-w", path], capture_output=True, text=True, check=True)
    return done.stdout.strip()


class Console:
    def __init__(self):
        self.script = windows_path(os.path.join(REPO, "tools", "swcon.ps1"))
        log_dir = os.path.join(REPO, "logs")
        os.makedirs(log_dir, exist_ok=True)
        day = datetime.date.today().strftime("%Y%m%d")
        self.log = windows_path(log_dir) + "\\console-audit-%s.log" % day
        self.port = os.environ.get("SW_CON_PORT", "COM1")
        self.seconds = float(os.environ.get("SW_CON_SECONDS", "20"))

    def send(self, text="", expect="", seconds=3.0, hex_bytes="", newline=True):
        """Sends TEXT (and a carriage return) and returns (text received, expectation met)."""
        argv = ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                "-File", self.script, "-Mode", "send", "-Log", self.log, "-Port", self.port,
                "-Seconds", str(seconds)]
        if hex_bytes:
            argv += ["-Hex", hex_bytes]
        else:
            argv += ["-Text", text]
        if expect:
            argv += ["-Expect", expect]
        if not newline:
            argv.append("-NoNewline")
        done = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              errors="replace", timeout=seconds + 60)
        out = done.stdout.replace("\r", "")
        if done.returncode != 0:
            detail = (done.stderr.strip() or out.strip()).split("\n")[0][:160]
            raise ConsoleError("the console port is not available (in use by another program?): " + detail)
        lines = out.split("\n")
        matched = "expect: matched" in lines
        return "\n".join(line for line in lines if not MARKERS.match(line)), matched

    def state(self):
        """Last non-empty line the console shows after an empty line was sent."""
        text, _ = self.send(seconds=2)
        lines = [line for line in text.split("\n") if line.strip()]
        return lines[-1] if lines else ""

    def login(self):
        user = os.environ.get("SW_CON_USER")
        password = os.environ.get("SW_CON_PASS")
        if not user or password is None:
            raise ConsoleError("set SW_CON_USER and SW_CON_PASS")
        self.send(user, "assword", 5)
        self.send(password, r"[#>] ?$|Failed|Username", 8)

    def to_cli(self):
        state = ""
        for _ in range(8):
            state = self.state()
            flat = state.strip()
            if "(config" in flat:
                self.send("end", CLI_PROMPT, 4)
            elif re.fullmatch(r"\S+#", flat):
                return
            elif re.fullmatch(r"\S+>", flat):
                self.send("enable", r"[#:] ?$", 4)
            elif "Username" in state:
                self.login()
            elif "Selection" in state:
                self.send("Q", "", 2, newline=False)
            elif flat.endswith("#"):
                self.send("exit", "Username|continue", 6)
            else:
                self.send(seconds=2)
        raise ConsoleError("could not reach the CLI prompt, the console shows: %r" % state[-80:])

    def to_root_shell(self):
        password = None
        with open(os.path.join(REPO, "build", "secrets.txt"), encoding="ascii") as handle:
            for line in handle:
                if line.startswith("debug_password="):
                    password = line.rstrip("\n").split("=", 1)[1]
        if not password:
            raise ConsoleError("no debug_password in build/secrets.txt")
        state = ""
        for _ in range(8):
            state = self.state()
            flat = state.strip()
            if "(config" in flat:
                self.send("end", CLI_PROMPT, 4)
            elif re.fullmatch(r"\S+#", flat):
                # Ctrl+T opens the service menu of the CLI.
                self.send(hex_bytes="14", expect=r"Diagnostics|\n\s*$", seconds=3, newline=False)
                self.send(password, "continue|Fail", 3)
                self.send("", "Selection", 4)
                self.send("S", r"# ?$", 4, newline=False)
            elif flat.endswith(" #"):
                return
            elif re.fullmatch(r"\S+>", flat):
                self.send("enable", r"[#:] ?$", 4)
            elif "Username" in state:
                self.login()
            elif "Selection" in state:
                self.send("S", r"# ?$", 4, newline=False)
            else:
                self.send(seconds=2)
        raise ConsoleError("could not reach the root shell, the console shows: %r" % state[-80:])

    def logout(self):
        state = ""
        for _ in range(8):
            state = self.state()
            if "Username" in state:
                return
            if "Selection" in state:
                self.send("Q", "", 2, newline=False)
            elif "(config" in state:
                self.send("end", CLI_PROMPT, 4)
            elif re.search(r"[#>]\s*$", state):
                self.send("exit", r"Username|Press|[#>] ?$", 6)
            else:
                self.send(seconds=2)
        raise ConsoleError("could not log out, the console shows: %r" % state[-80:])

    def run(self, command, prompt):
        """Runs one command and returns its output without the echo and the prompt."""
        text, matched = self.send(command, prompt, self.seconds)
        if not matched:
            raise ConsoleError("no prompt within %g s after %r" % (self.seconds, command))
        lines = text.split("\n")
        while lines and not lines[0].strip():
            lines.pop(0)
        if lines and command in lines[0]:
            lines.pop(0)
        while lines and (not lines[-1].strip() or re.search(r"# ?$", lines[-1])):
            lines.pop()
        return "\n".join(lines)


def session(console, enter, prompt, commands, before=()):
    """Logs in with ENTER, runs COMMANDS, logs out whatever happens."""
    try:
        enter()
        for command in before:
            console.run(command, prompt)
        for command in commands:
            output = console.run(command, prompt)
            print("### " + command)
            print(mask(output))
    finally:
        console.logout()


def flash_hash(console, size):
    if not 0 < size <= FIRMWARE_PARTITION_BYTES:
        raise ConsoleError("SIZE must be 1..%d" % FIRMWARE_PARTITION_BYTES)
    console.seconds = max(console.seconds, 120.0)
    try:
        console.to_root_shell()
        try:
            read = console.run("mtd_debug read %s 0 %d %s" % (FIRMWARE_DEVICE, size, READ_BACK_FILE), ROOT_PROMPT)
            digest = console.run("openssl dgst -sha256 %s" % READ_BACK_FILE, ROOT_PROMPT)
        finally:
            console.run("rm -f %s" % READ_BACK_FILE, ROOT_PROMPT)
        print(read)
        print(digest)
    finally:
        console.logout()


def main(argv):
    if len(argv) >= 2 and argv[1] == "check" and len(argv) == 4 and argv[2] in ("cli", "sh"):
        commands = read_commands(argv[3], refused_cli if argv[2] == "cli" else refused_shell)
        print("%d lines would be sent:" % len(commands))
        print("\n".join(commands))
        return 0
    if len(argv) == 3 and argv[1] == "cli":
        commands = read_commands(argv[2], refused_cli)
        console = Console()
        session(console, console.to_cli, CLI_PROMPT, commands, before=("terminal length 0",))
        return 0
    if len(argv) == 3 and argv[1] == "sh":
        commands = read_commands(argv[2], refused_shell)
        console = Console()
        session(console, console.to_root_shell, ROOT_PROMPT, commands)
        return 0
    if len(argv) == 3 and argv[1] == "flash-hash" and argv[2].isdigit():
        flash_hash(Console(), int(argv[2]))
        return 0
    if len(argv) == 2 and argv[1] == "state":
        print("console shows: %r" % Console().state()[-80:])
        return 0
    if len(argv) == 2 and argv[1] == "logout":
        Console().logout()
        print("console at the login screen")
        return 0
    sys.stderr.write(__doc__)
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except ConsoleError as error:
        sys.stderr.write("STOP: %s\n" % error)
        sys.exit(1)
