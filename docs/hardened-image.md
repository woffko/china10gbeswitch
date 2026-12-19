# The hardened image

A rebuild of the stock image 3.5.0.10. Kernel code, vendor programs and
libraries stay byte-identical apart from the patches listed here; all
changes are inside the initramfs. `tools/verify_hardened.py STOCK IMAGE`
unpacks both images on its own and lists every difference.

## What it changes

- **Request filter** `src/swguard.c` (C89, static, musl) takes the place of
  the seven CGI programs of the web interface; the vendor programs move out
  of the web root and are started by the filter. For each request it
  - passes on only the exact command names the vendor programs know, by
    the right method, with every field checked (control characters refused
    everywhere, shell characters in ordinary fields);
  - adds a secret session cookie (`HttpOnly`, `SameSite=Strict`, `Secure`
    over HTTPS) to the vendor session, which is keyed by address and
    browser family only;
  - requires `Origin` or `Referer` to match `Host` for every change and
    upload;
  - refuses changes, uploads and the account, SNMP, RADIUS, TACACS+, AAA
    and file pages to sessions below privilege 15;
  - removes configuration, firmware and tech-support download links one
    minute after they appear;
  - refuses bodies the vendor programs would crash or loop on.
- **Pages**: the vendor scripts no longer hand device texts to `eval()`
  (`src/web/swg_eval.js`); pages that show text from outside (LLDP and
  UDLD neighbours, DNS hosts, the log) print it as text; the login page
  keeps no password.
- **Keys**: at first boot the unit makes its own TLS key and certificate
  (RSA 2048) and an ECDSA SSH host key; the pair is checked at every boot.
- **SSH**: protocol 2, current key exchange, ciphers and MACs only, no
  forwarding of any kind. The vendor OpenSSH 6.2 stays.
- **Defaults** (`defdb.ko`): own service passwords and default account
  password (generated at build time, in `build/secrets.txt`), HTTP off,
  HTTPS on, remote debug off, version text `3.5.0.10-hN`.
- **Removed**: telnetd and 24 unused BIND tools (this makes the room).
- **Fixed vendor bug**: `no ip ssh` now really closes port 22.
- **Port features** (`src/web/swg_phy.js`, command `swg_phy` of the
  filter): 5G in the speed list, master/slave choice, offered speeds per
  port, what the link partner offers, PHY temperature, temperature of the
  switch chip. The choices are stored in `/mnt/swguard_phy.conf` and
  applied at boot.

## Versions

| | Date | Change | On the unit |
|---|---|---|---|
| h1 | 2026-12-16 | filter, keys, SSH, defaults | booted from RAM |
| h2 | 2026-12-16 | `no ip ssh` fix | first image in flash |
| h3 | 2026-12-16 | Save and Logout of the top bar (the pages send them as GET) | flash |
| h4 | 2026-12-17 | 5G, master/slave, offers per port | flash |
| h5 | 2026-12-17 | temperatures | flash; this image went to the second review |
| h6 | 2026-12-18 | fixes after the second review, reproducible build | flash |
| h7 | 2026-12-18 | four language entries the vendor tables lack (cable test result, two LLDP-MED texts, a password error) | flash, running |

## Build

Needs Python 3, `xz`, `gzip`, `mksquashfs` and `unsquashfs` 4.x with xz,
and a MIPS32 big-endian musl compiler (the OpenWrt SDK for ath79 works).

    export STAGING_DIR=<OpenWrt SDK>/staging_dir
    python3 tools/build_hardened.py --stock system-firmware.bin \
        --cc $STAGING_DIR/toolchain-mips_24kc_gcc-14.3.0_musl/bin/mips-openwrt-linux-musl-gcc

Output in `build/`: `system-firmware-hardened.bin`, `manifest.txt` and
`secrets.txt` (mode 0600, reused by later builds; never publish it).
`--time EPOCH` fixes the time stamp: two builds with the same value give
the same bytes. `--keep-http` leaves HTTP on, `--version-tag` sets the
version text.

The script checks every piece before it changes it (texts of the pages,
the command tables of the CGI programs, the slots of the defaults module)
and stops on a difference, so it works on the stock image named in the
README and refuses others.

## The published build

The image in Releases, `sr-st3008-3.5.0.10-h7.bin` (11131749 bytes), is h7
built with `--time 1797614420` and the passwords of
`release/h7/passwords.txt`. To get the same bytes, copy that file to
`build/secrets.txt` before the build. `release/h7/manifest.txt` is the
build's own record, `release/h7/verify.txt` the output of
`tools/verify_hardened.py` for it.

The unit of this project runs h7 built with the same time stamp and other
passwords. The two images were unpacked and compared: the kernel outside
the initramfs is the same but for the length field of the archive, both
hold the same 911 files and links, the verifier lists the same differences
from the stock image for both, and one file differs between them:
`defdb.ko`, in 36 bytes inside the three password strings. The emulation
suite (`tests/emu/run.sh`) gives the same output for both apart from
random values (cookies, form boundaries, ports, times). The published
image has not run on a device.

Its three passwords are public, so treat them as the stock firmware's
well-known ones: change the admin password after a factory reset, and
count the serial console as full access.

## Trying and flashing

Serial console: RJ45, Cisco pinout, 115200 8N1.

1. **From RAM first.** Stop the loader with Esc at its countdown, then

       loady 0x84f00000          (YMODEM, about 20 minutes at 115200)
       iminfo 0x84f00000
       bootm 0x84f00000

   The boot log shows `swguard: TLS key new; SSH ECDSA host key new` the
   first time. A restart returns to the image in flash. Note that even a
   RAM boot writes the new keys to the configuration partition; the stock
   firmware works with them.
2. **To flash** through the upgrade page of the running image:
   `SW_PASS=... tools/web_upgrade.sh HOST IMAGE`. The upload itself starts
   the write; there is no dry run. The switch does not restart by itself.
3. **Check before the restart**: read the partition back in the root shell
   and compare the hash with the file
   (`mtd_debug read /dev/mtdchar10 0 SIZE /tmp/f`, `openssl dgst -sha256`;
   `tools/ro/console.py flash-hash SIZE` does it).
4. `reboot` from the CLI. All links are down for about 50 seconds.
5. `SW_PASS=... tests/live_check.sh HOST` (reads only).

Back to the stock image: the same way with the stock file. A bad flash is
recovered from the loader over the serial console only.

`tools/swcon.ps1` drives a console on a Windows host (send and wait, stop
the loader, YMODEM); `tools/ro/` has helpers that can only read.

## Tests

- `tests/test_swguard.py`: 25 tests of the filter, built natively with
  ASan and UBSan and for MIPS under qemu-user (50 runs). A mutation pass
  over the code added for h6: 35 deliberate defects, all caught.
- `tests/web/`: the vendor pages in headless Chromium against a mock
  switch (`mock.py`). `test_eval.js` uses the vendor scripts as the
  yardstick: about 7200 comparisons give the same value with and without
  `eval()`, hostile texts run in the vendor pages and not in the new ones,
  and every text name inside the vendor programs has an entry in the
  language table.
- `QEMU_MIPS=<qemu-mips-static> tests/emu/run.sh IMAGE DIR`: unpacks the built image and runs the
  vendor web server, SSH server and boot script under qemu-user in a
  namespace: login flow over HTTP and HTTPS, uploads, key generation, SSH
  algorithms.
- For a running unit, reading only: `tests/live_check.sh` (35 checks),
  `tests/live_session_timeout.sh`, `tests/web/live_look.js`,
  `tests/web/live_walk.js` (opens every menu page once in a browser that
  drops every request other than a GET), `tests/web/live_texts.js` (the
  language entries added in h7).

## Things to know

- HTTPS offers RSA key exchange only (TLS 1.2 with AES-GCM at best); a
  browser may refuse it one day. The certificate is self-made and dated
  1970 to 2069, because the clock is not set yet when it is made.
- The first boot takes longer (RSA key generation on the switch CPU).
- A saved configuration that lists the admin account keeps its password;
  the new default password applies after a factory reset.
- Ordinary fields (descriptions, names) cannot contain
  `` ` $ ; | & < > \ ' " ``.
- One web session per client address and browser family, as in the stock
  firmware.
- Saving a port restarts its negotiation: the link is down for a few
  seconds. So does the cable test of the stock interface.
- The stored PHY choices are not part of a configuration backup.
- The root shell exists on the serial console only: Ctrl+T in the CLI,
  the debug password from `secrets.txt`, then `S`.

## Not checked on hardware

An accepted configuration upload, a factory reset, a start from power off
with h6 or h7, a cable test that ends in "impedance mismatch" under h7, the
loader's own TFTP upgrade, SSH and SNMP switched on (both are
off on the unit), any other unit or model.
