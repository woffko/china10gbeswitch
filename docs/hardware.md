# Hardware and firmware notes

## Board

- PCB "SR-ST3008P V1.2" (Sirivision SR-ST3008; the PCB is shared with the
  PoE model). Realtek RTL9303, eight single RTL8261BE PHYs with a heat
  sink each, 512 MB RAM, 16 MB SPI flash, RJ45 serial console (Cisco
  pinout, 115200 8N1), a small two-wire fan the firmware does not control.
- Loader 3.6.11.55242 (U-Boot 2011.12, Esc stops it). Stock firmware
  3.5.0.10: Linux 3.18.24, uClibc, BusyBox 1.20.2, web server boa
  ("Hydra/0.1.8"), a Cisco-like CLI.
- Board profile in the firmware: `RTL9303_8x8261BE` (id 9300029). Ports
  te1..te8 are SDK ports 0, 8, 16, 20, 24, 25, 26, 27: the first four on
  SMI bus 0 addresses 0-3, the others on bus 1 addresses 0-3, SerDes 2 to
  9 in USXGMII.

## Image and flash

- Image: 64-byte legacy U-Boot header with magic `0x93000000`, two CRC-32
  values, no signature; LZMA kernel; inside it a gzip initramfs (cpio) in a
  slot of fixed size; inside that `sqfs.img` (programs, libraries, web
  files) and `modsqfs.img` (kernel modules), both squashfs with xz.
  `tools/hdr.py` checks and unpacks an image, `tools/repack.py` rebuilds
  one; with no changes the result is byte-identical to the stock image.
- Flash: LOADER `0x0`, BDINFO `0xe0000`, SYSINFO `0xf0000`, JFFS2 CFG
  `0x100000`, JFFS2 LOG `0x200000`, RUNTIME (the firmware) from `0x300000`
  to the end. In the running system RUNTIME is `/dev/mtdchar10`.
- The defaults of the system (accounts, service passwords, services) are
  code in the module `defdb.ko`; `tools/defdb.py` lists them,
  `tools/defdb_patch.py` changes some.
- The web interface is `get.cgi` and `set.cgi` with a command name;
  `tools/cgitable.py` prints their command tables. The web server hands a
  request body of up to 4095 bytes to a CGI program through a pipe and a
  longer one as a file.

## PHY access

The kernel module `rtdrv.ko` offers the Realtek SDK calls as socket
options. `tools/phyrd/phyrd.c` is a small static program for the root
shell that uses them: speed, role, abilities, MMD registers of a port, and
SoC registers through `/dev/mem`. The filter uses the same calls for its
port features.

What the stock software does: "Auto" on a port offers 100M, 1G, 2.5G and
10G, never 5G; the speed list has no 5G; there is no master/slave setting.

Two links that came up at 1G only:

- Against an Intel X710 (10GBASE-T) both ends offered 10G and the switch
  PHY took the master role: three training attempts at 10G and three at
  2.5G gave up after about two seconds each, and the link settled at 1G
  after half a minute. With the switch PHY forced to slave the link trains
  at 10G at once and has stayed there.
- A second link, to an unmanaged multi-gigabit switch, also ran at 1G. It
  runs at 10G since the switch PHY is stored as slave and the cables were
  plugged in again, so the cause is not separated there.

The master/slave choice and the offered speeds are what image h4 added to
the port dialog.

## Temperatures

- Each RTL8261BE has a temperature register (MMD 30, `0x1a8` and `0x1a9`:
  sign, eight bits of degrees, ten bits of fraction). The PHY's own
  warning threshold reads 121.75 C.
- The RTL9303 has a thermal meter the vendor software never turns on
  (control register at `0x1b000068`, bit 16; result at `0x1b00006c`). The
  filter turns it on and reads it.
- Seen on the tested unit with all eight ports at 10G: PHYs 73 to 79 C,
  switch chip 56 to 58 C.
- RTL9303 datasheet: junction temperature at most 125 C, ambient 0 to
  70 C. No datasheet of the RTL8261BE was found.

## OpenWrt

OpenWrt supports sibling boards of the same maker (SR-ST3408F, SR-ST3808F,
SR-S5G3008), not this one. `openwrt/` has a draft device tree and image
recipe for it, derived from the SR-ST3408F tree with the four SFP+ ports
replaced by four more RTL8261BE ports as the stock board profile describes
them. It has not been built or booted. Open points: LEDs, reset button,
behaviour of the loader's network commands, a SoC reset with this loader.
