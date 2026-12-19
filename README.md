# china10gbeswitch

Security review and hardened rebuild of the stock firmware of a low-cost
managed 8-port 10GBASE-T switch: Realtek RTL9303 with eight RTL8261BE PHYs,
Realtek "turnkey" firmware 3.5.0.10 (the board is the Sirivision SR-ST3008,
sold under several brand names).

The repository holds our own sources, tools, tests and notes. It holds no
vendor firmware and no passwords of any unit. A ready-made image is in
[Releases](https://github.com/woffko/china10gbeswitch/releases); read the
warning under [Ready-made image](#ready-made-image) first. An image with
passwords of your own is built locally from a stock image you supply.

> **Tested on one switch only.** Everything ran on a single unit sold as
> Abart Pro ABP-SW10GM08 (board Sirivision SR-ST3008). That unit runs builds
> with its own passwords; the published file is the same build with other
> passwords and has **not run on a device itself**. No other unit and no
> other model has run any of this. A bad flash is recovered only over the
> serial console. Not a product of Realtek, Sirivision or any seller, and
> without any warranty.

![Port Setting page of the hardened image](docs/img/port-setting.png)

*Port Setting page of the hardened image (test data from the mock switch of
the test suite): role, offered speeds, partner offers and temperatures are
additions.*

## What was done

1. **Static review of the stock firmware**: image format, unpacking,
   decompilation of the web server, the CGI programs, the CLI and the
   defaults module. Read-only checks on a running unit. Result: a list of
   findings ([docs/findings.md](docs/findings.md)), the worst of them
   reachable before login.
2. **Hardened image.** The stock image is rebuilt with a small request
   filter in front of the vendor CGI programs (`src/swguard.c`, C89, static,
   about 119 kB), a stricter SSH configuration, own TLS and SSH keys made on
   the unit, own service passwords, HTTPS only, and without telnet. The
   kernel and the vendor programs stay as they are. Seven versions (h1 to
   h7) ran on the unit: h1 from RAM over the serial console, h2 to h7 from
   flash ([docs/hardened-image.md](docs/hardened-image.md)).
3. **Port features the vendor interface lacks**: 5G in the speed list,
   master/slave choice and the offered speeds per port (this fixed a link
   that came up at 1G only against an Intel X710), PHY temperatures and the
   temperature of the switch chip.
4. **Independent second review** of image h5 with read-only access to the
   unit: no memory error found in the filter, 27 findings of other kinds.
   Image h6 closes those that can be closed without replacing the vendor
   programs.
5. **Draft OpenWrt device tree** for the board (`openwrt/`), derived from a
   supported sibling. Not built, not booted.

## Devices

### Tested

Everything here was run on **one unit**:

| | |
|---|---|
| Sold as | Abart Pro ABP-SW10GM08 |
| Board | PCB marking "SR-ST3008P V1.2" (Sirivision SR-ST3008) |
| Hardware | RTL9303, 8x RTL8261BE (10G/5G/2.5G/1G/100M), 512 MB RAM, 16 MB SPI flash, RJ45 serial console |
| Loader | 3.6.11.55242 (U-Boot 2011.12) |
| Stock firmware | 3.5.0.10 of 2024-07-31, "RTK_TURNKEY GS9303-8", board profile `RTL9303_8x8261BE` (id 9300029) |
| Stock image | 11333613 bytes, SHA-256 `2309698fb6ea3fdefe22406456d65e3a7777e5bfb71fc238ff59b6df94e63d96` |

On this unit: images h1 to h7 (h1 from RAM, h2 to h7 from flash), the
flash through the web upgrade page, the serial console procedures, all
port features, all eight ports at 10G. h7 has been running since
2026-12-18.

### Expected to work as it is (not tested)

The same board with the same stock image:

- **Sirivision SR-ST3008**, the board's own model name, and any other
  rebrand of it that shows firmware 3.5.0.10, loader 3.6.11.55242 and
  "GS9303-8" with eight copper 10G ports.

The condition is a stock image with the SHA-256 above. `build_hardened.py`
checks every piece it changes and stops when the stock image differs, so a
different firmware does not silently give a broken image.

Unknown: the PoE model **SR-ST3008P**. It shares the PCB; whether it runs
the same image was not looked at.

### Probably works after adapting the build (not tested)

Sibling boards of the same maker with the same firmware family. Board
profiles for such boards are inside the very same 3.5.0.10 firmware, and
OpenWrt describes the same flash layout for them (and the same loader and
firmware version for the SR-S5G3008). The
filter, the SSH and TLS hardening and the build method should carry over;
the constants of the build (offsets, command tables, the patched strings)
must be checked against that model's own stock image, and the port
features are written for eight RTL8261BE PHYs.

| Model | Ports | Profile in the firmware | Port features |
|---|---|---|---|
| Sirivision SR-ST3408F | 4x RTL8261BE + 4x SFP+ | `RTL9303_4x8261BE_4XGE` | need a new port map |
| Sirivision SR-ST3808F | 8x SFP+ | probably `RTL9303_8XGE` | not applicable |
| Sirivision SR-S5G3008 (Cirinet outside China) | 8x RTL8251B, 5G | not identified | other PHY, not applicable |
| a 5-port RTL8261BE board, retail name unknown | 5x 10GBASE-T | `RTL9303_5x8261BE` | need a new port map |

### Same interface family, needs porting (not tested)

- **FN SWITCH 8 PRO** (6x 10GBASE-T + 2x SFP+, made with the same ODM, same
  loader version, own firmware line 1.1.x): the same web server and
  `get.cgi` / `set.cgi` interface by public description. Every constant
  would have to be derived again.
- Other switches with Realtek turnkey firmware and the "Hydra" web server.
  The idea of the filter applies; nothing else is known.

### Not for these

Switches with the same RTL9303 but other firmware and another flash layout.
The XikeStor SKS8300-8T is one (same port wiring, firmware at another flash
offset). An image built here must never be written to them.

Sources for the sibling data: OpenWrt pull requests
[#23686](https://github.com/openwrt/openwrt/pull/23686) (SR-ST3408F) and
[#27025](https://github.com/openwrt/openwrt/pull/27025) (SR-S5G3008, loader
3.6.11.55242 and firmware 3.5.0.10), OpenWrt commit `74c0efc39d`
(SR-ST3808F), a public write-up of the FN SWITCH 8 PRO
([netpulse-integrations #36](https://github.com/gnacho/netpulse-integrations/pull/36)),
and the board tables inside the stock firmware.

## Is my unit the same?

- CLI `show version`: firmware 3.5.0.10, loader 3.6.11.55242.
- The configuration starts with "System Description: RTK_TURNKEY GS9303-8
  Switch"; eight ports named te1 to te8, media type copper.
- Make a firmware backup in the web interface and compare its SHA-256 with
  the value above.

## Ready-made image

`sr-st3008-3.5.0.10-h7.bin` in
[Releases](https://github.com/woffko/china10gbeswitch/releases) is image h7
built from this repository for a stock image with the SHA-256 above. It is
for the board in the table under [Tested](#tested) and for nothing else.

- **What ran where.** The one tested unit ran h1 to h7 built with passwords
  that are not published. The published file was built with other
  passwords. Unpacked side by side, the two images hold the same 911 files
  and links; one differs, the defaults module `defdb.ko`, in 36 bytes: the
  three password strings. The published file ran in the emulation suite of
  `tests/emu/` with the same results as the image of the unit. It has not
  run on a device.
- **Its passwords are public.** `passwords.txt` next to the image holds
  them: the password of the account `admin` after a factory reset, the
  console password recovery and the hidden debug mode of the console. A
  saved configuration that lists the admin account keeps its own password.
  After a factory reset, set a new admin password at once. The two console
  passwords cannot be changed on the unit: with this image, as with the
  stock firmware, whoever reaches the serial console has the switch.
- **Passwords of your own** need your own build, which is the one command
  under [Quick start](#quick-start).
- HTTP is off in this image, the web interface answers on HTTPS only, and
  telnet is gone. Check that you can reach `https://` on the management
  address before you count on it, and have the serial console at hand.

Compare the SHA-256 of the download with `release/h7/SHA256SUMS`, then
follow "Trying and flashing" in
[docs/hardened-image.md](docs/hardened-image.md): from RAM first, then to
flash.

## Quick start

    export STAGING_DIR=<OpenWrt SDK>/staging_dir
    python3 tools/build_hardened.py --stock system-firmware.bin \
        --cc $STAGING_DIR/toolchain-mips_24kc_gcc-14.3.0_musl/bin/mips-openwrt-linux-musl-gcc

The result is `build/system-firmware-hardened.bin`, with `manifest.txt` and
`secrets.txt` (the generated passwords; keep that file to yourself). Try
the image from RAM over the serial console before writing it to flash, and
have the console ready: a bad flash is recovered only there. The steps are
in [docs/hardened-image.md](docs/hardened-image.md).

## Layout

- `src/swguard.c` - the request filter, the boot step for keys and the PHY
  commands. `src/web/` - page scripts added to the web interface.
  `src/etc/sshd_config` - the SSH configuration of the image.
- `tools/` - image header and repacking tools, the build script, the
  verifier that lists every difference from the stock image, console and
  web helpers (including read-only ones), `phyrd` for PHY and SoC registers.
- `tests/` - unit tests of the filter (native with sanitizers and MIPS
  under qemu-user), browser tests of the pages against a mock switch,
  emulation of the vendor web server and SSH server with the built image,
  read-only checks for a running unit.
- `docs/` - findings, the hardened image, hardware notes.
- `release/h7/` - records of the published image: build manifest, the
  verifier's list of every difference from the stock image, check sums and
  its (public) passwords.
- `openwrt/` - draft device tree and image recipe.

## Limits

The image is a filter in front of old software, not a new firmware. Left
as they are: kernel 3.18.24, OpenSSL 1.0.2h (TLS with RSA key exchange
only), OpenSSH 6.2, the vendor web server (two findings of the second
review are inside it, before any CGI program runs), no signature on
firmware images. Keep the management interface away from networks you do
not trust: a management ACL or VLAN, SSH and SNMP off.

No licence has been chosen for this repository yet.
