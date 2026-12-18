#!/usr/bin/env python3
"""Checks of the allow lists in tools/ro/ (nothing is sent anywhere).

    python3 tests/test_ro.py
"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools", "ro"))
import console  # noqa: E402
import web  # noqa: E402

SHELL_ALLOWED = [
    "cat /proc/mounts", "cat /etc/rc /etc/passwd", "cat /mnt/startup-config",
    "cat /mnt/ssh/ssh_host_ecdsa_key.pub", "cat /mnt/ssh/ssl_cert.pem", "cat /proc/1/status",
    "ls", "ls -la /mnt /tmp", "ls -l /tmp/login_http_*", "ps", "ps w", "netstat -lntu",
    "ifconfig", "ifconfig -a", "ifconfig eth0", "route -n", "arp -an", "ip addr", "ip -6 addr show",
    "ip route show dev eth0", "mount", "df -k", "uname -a", "date", "lsmod", "pwd",
    "/sqfs/bin/swguard phy-status",
]
SHELL_REFUSED = [
    "rm /tmp/x", "reboot", "cat /mnt/ssh/ssl_key.pem", "cat /mnt/ssh/ssh_host_rsa_key",
    "cat /dev/mtdchar10", "cat /proc/kcore", "cat /proc/kmsg", "cat /mnt/ssh/*",
    "cat /etc/rc > /tmp/x", "cat /etc/rc; reboot", "cat /etc/rc | sh", "cat `ls`", "cat $(ls)",
    "cat /etc/../mnt/ssh/ssl_key.pem", "cat /tmp/../dev/mem", "cat", "cat build/secrets.txt",
    "ls /tmp; reboot", "ls -l /tmp && reboot", "ps; reboot", "ifconfig eth0 down",
    "ifconfig eth0 10.0.0.1", "route add default gw 10.0.0.1", "arp -d 10.0.0.1", "arp -s a b",
    "ip link set eth0 down", "ip addr add 10.0.0.1/24 dev eth0", "ip route del default",
    "mount -o remount,rw /", "date -s 2020", "date 010100002020", "hostname x", "/sqfs/bin/swguard phy",
    "/sqfs/bin/swguard boot", "/sqfs/bin/swguard phy-status x", "swguard phy-status", "mtd_debug erase /dev/mtdchar10 0 65536",
    "mtd_debug read /dev/mtdchar10 0 16 /tmp/x", "flash_erase /dev/mtd5 0 0", "kill 1",
    "echo 1 > /proc/sys/x", "sh", "cli", "openssl dgst -sha256 /tmp/x", "netstat -l; reboot",
    "uname -a\nreboot", "ls\treboot",
]
CLI_ALLOWED = ["show version", "show running-config", "show interfaces te1", "show ip https",
               "show mac address-table", "show line ssh", "show logging buffered"]
CLI_REFUSED = ["reboot", "configure", "show", "show version | include x", "show version; reboot",
               "no ip ssh", "copy running-config startup-config", "clear logging", "show `x`",
               "delete startup-config", "show version\nreboot", "enable", "terminal length 0",
               " show version", "show  $x"]
WEB_ALLOWED = ["sys_sysinfo", "port_port", "swg_phy", "vlan_conf&vid=1", "anon:sys_sysinfo",
               "home_login", "/", "/html/port_port.html", "/js/swg_phy.js", "/~root/x",
               "/cgi.real/get.cgi", "/webtmp/x.cfg"]
WEB_REFUSED = ["/cgi/set.cgi", "/cgi/set.cgi?cmd=sys_reboot", "/cgi/login.cgi",
               "/cgi-bin/httpupload.cgi", "/cgi/httprestorecfg.cgi", "/CGI/SET.CGI",
               "sys_sysinfo&x=a b", "sys_sysinfo&x=;reboot", "sys_reboot;x", "../set.cgi?cmd=x",
               "set.cgi?cmd=sys_reboot", "anon:", "", "http://other/", "/a?b=c", "/a b", "/a%2e",
               "sys_sysinfo\nx", "x&y", "1abc"]
MASKED = [
    ('username "admin" privilege admin secret encrypted QUJD', 'username "admin" privilege admin secret <masked>'),
    ("snmp community public ro", "snmp community <masked>"),
    ("enable password 0 abc", "enable password <masked>"),
    ("-rw------- 1 root root 1675 ssl_key.pem", "-rw------- 1 root root 1675 ssl_key.pem"),
    ("ip ssh", "ip ssh"),
]


def main():
    failed = 0

    def check(name, ok):
        nonlocal failed
        if not ok:
            failed += 1
            print("FAIL " + name)

    for line in SHELL_ALLOWED:
        check("shell allows %r (%s)" % (line, console.refused_shell(line)), console.refused_shell(line) is None)
    for line in SHELL_REFUSED:
        check("shell refuses %r" % line, console.refused_shell(line) is not None)
    for line in CLI_ALLOWED:
        check("cli allows %r" % line, console.refused_cli(line) is None)
    for line in CLI_REFUSED:
        check("cli refuses %r" % line, console.refused_cli(line) is not None)
    for item in WEB_ALLOWED:
        check("web allows %r (%s)" % (item, web.refused(item)), web.refused(item) is None)
    for item in WEB_REFUSED:
        check("web refuses %r" % item, web.refused(item) is not None)
    for text, want in MASKED:
        check("mask %r -> %r" % (text, console.mask(text)), console.mask(text) == want)
    check("web preview masks a password field",
          web.SECRET_FIELD.sub(r'\1"<masked>"', '{"user":"a","password":"QUJD","x":1}')
          == '{"user":"a","password":"<masked>","x":1}')

    # A file with one refused line is refused as a whole, before anything is sent.
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as handle:
        handle.write("# comment\nshow version\n\nreboot\n")
        path = handle.name
    try:
        console.read_commands(path, console.refused_cli)
        check("a file with a refused line is refused", False)
    except console.ConsoleError as error:
        check("the refusal names the line", "line 4" in str(error))
    with open(path, "w") as handle:
        handle.write("# comment\nshow version\n\nshow ip https\n")
    check("comments and empty lines are skipped",
          console.read_commands(path, console.refused_cli) == ["show version", "show ip https"])
    os.unlink(path)

    total = (len(SHELL_ALLOWED) + len(SHELL_REFUSED) + len(CLI_ALLOWED) + len(CLI_REFUSED)
             + len(WEB_ALLOWED) + len(WEB_REFUSED) + len(MASKED) + 4)
    print("RESULT: %d checks, %d failed" % (total, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
