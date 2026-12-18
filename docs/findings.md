# Findings

Stock firmware 3.5.0.10 (2024-07-31) of the RTL9303 + 8x RTL8261BE board.
"Live" means seen on the running unit, "code" means read in the decompiled
code only, "emulation" means shown with the vendor programs under
qemu-user. The last column says what the hardened image h6 does about it;
h7 differs from h6 only in four language entries.

## Stock firmware

| # | Finding | Basis | In h6 |
|---|---|---|---|
| 1 | SSH (off by default): every account passes authentication with method "none"; the real login is asked by the CLI afterwards, but TCP forwarding works before it | live | forwarding off, modern algorithms only; the "none" login stays (the vendor account system depends on it), keep SSH off |
| 2 | The web session is a file named after client address and browser family: no cookie, no CSRF protection. Another user of the same address and browser family is logged in too | live | secret session cookie, `Origin` check for every change |
| 3 | A line break in the password of the login form shifts lines in a temporary file, so the login program (root) overwrites a file of the attacker's choice before login | code | control characters refused in every field |
| 4 | The traceroute host goes into a root shell command unfiltered | code | shell characters refused in ordinary fields |
| 5 | `set.cgi` never checks the privilege level: a read-only account can change everything | code | changes need privilege 15 |
| 6 | Configuration and firmware backups stay downloadable without login | live | links removed one minute after they appear |
| 7 | Passwords in the configuration are unsalted MD5 | live | not changed |
| 8 | HTTP only by default; the login page can keep the password in a cookie | live | HTTPS only by default; the password box is gone |
| 9 | Every unit has the same TLS key (the certificate expired in 2025) | live | key and certificate made on the unit at first boot |
| 10 | Two fixed service passwords, the same on every unit (debug menu of the CLI, password recovery on the console) | code | replaced by passwords generated at build time |
| 11 | `/~root/NAME` with `Host: localhost` serves `/tmp/NAME` without login; `/tmp` holds the session files | emulation | user directories off |
| 12 | `no ip ssh` leaves port 22 open until a restart (the vendor stops inetd with a signal it ignores) | live | patched in `libsal.so` |
| 13 | Firmware images carry CRC-32 only, no signature | code | not changed |
| 14 | Old components: Linux 3.18.24, OpenSSL 1.0.2h, OpenSSH 6.2p2, BusyBox 1.20.2; the vendor programs are built without any hardening | code | not changed |
| 15 | telnet server in the image | code | removed |

Nothing in the firmware calls home: no cloud client, no update check, no
fixed outside addresses were found.

## Second review (of image h5)

A second, independent review with read-only access to the unit found no
memory error in the filter and 27 findings (26 problems and one list of
things in order). The table gives them in our words.

| # | Finding | In h6 |
|---|---|---|
| F-01 | Factory password in use, one VLAN, no management ACL | configuration, left to the owner |
| F-02 | The web server itself takes a firmware upload before login into a file in RAM and holds the upgrade lock (nothing is written to flash) | not fixable in the filter; management ACL |
| F-03 | A cut-off POST restarts the web server | same |
| F-04 | Values of an LLDP neighbour are printed as markup in the neighbour pages | escaped |
| F-05 | Texts from the device reach `eval()` in the page scripts; the log page prints lines as markup | `eval()` replaced by a reader that runs nothing; pages escaped |
| F-06 | Filling the login state table locks everybody out | oldest pending login gives up its place |
| F-07 | The vendor programs accept any beginning of a category name, which passed the filter's read rules | only the exact command names of the vendor tables pass |
| F-08 | Filter and vendor program read a form body differently | exact wrapper required |
| F-09 | A fixed SNMP community exists when SNMP is on | not changed; keep SNMP off |
| F-10 | SSH: authentication "none" for every name (finding 1 above) | not changed; keep SSH off |
| F-11 | A power cut between two renames could leave a TLS key and a certificate that do not belong together | pair checked at boot, new pair made |
| F-12 | Unsigned images, service passwords as text in the defaults module, unsalted password hashes | not changed |
| F-13 | The tech-support file was never removed from the download directory | removed like the backups |
| F-14 | Saving one port restarted the negotiation of other ports with stored choices | only the edited ports |
| F-15 | Old TLS stack (old protocol versions and ciphers, no forward secrecy) | not changed |
| F-16 | The filter's own PHY command outlived the vendor session time limit | asks the vendor program first |
| F-17 | No `Host` check (DNS rebinding); password cookie | cookie removed; `Host` check left out on purpose |
| F-18 | The language switch needed no login | needs login and privilege 15 |
| F-19 | A percent-encoded command name crashed the vendor program or passed the login exemption | refused |
| F-20 | Endless loop in the configuration upload programs on a malformed body | such bodies refused |
| F-21 | Weak points of the network features around it (flat L2, time, the optional web portal) | not changed |
| F-22 | End-of-life platform, no hardening of the vendor binaries | not changed |
| F-23 | `swguard` was not reachable by its bare name on the console | link added |
| F-24 | Small robustness issues in the filter's file handling | fixed |
| F-25 | Build defects: file modes changed by the host umask, builds not reproducible, passwords on a command line | fixed; two builds give the same bytes |
| F-26 | The private key of the login form was readable by every account | mode 0600 |
| F-27 | Things in order (memory safety of the filter, clocks, closed vendor bugs) | - |

Found on the way while fixing F-04 and F-05: the detail page of an LLDP
neighbour hands the LLDP-MED inventory texts (revisions, serial number,
manufacturer, model, asset ID) to the text function that used `eval()`, so
one LLDP frame could run script in the administrator's browser. The UDLD
neighbour page and the DNS host table print outside text as markup too.
All of them are covered in h6.

## Vendor bugs seen, not security

- The cable test names a text the language table does not have
  (`lblCopperMismatch`, the table has `lblCopperMisMatch`), as do two LLDP
  texts and one password error. The vendor pages show a message box and
  "undefined" for them, h6 shows the bare `lang(...)` text, and h7 adds the
  four entries to both language tables.
- The DoS page calls a script function that no file defines.
- The image page shows "Size undefined Bytes" for the second image on a
  single-image unit.
- The CLI line "input packets with dribble condition" prints the
  `dot3StatsFrameTooLongs` counter (frames above the standard size, which
  jumbo frames are); it is not part of the error sum.
- The speed list has no 5G; "Auto" never offers 5G by itself.
