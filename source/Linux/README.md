# Appa Alpha 1 for Linux x86_64

Riely Dionne and the JIMNET team

Extract the complete folder into a location you own. In a terminal there run `./Appa`. If a ZIP tool stripped execute permissions, run `chmod u+x Appa runtime/cef/appa-guest`. Start from a normal graphical Linux user session with X11 or XWayland. Never run Appa as root. This build uses an actual Linux Chromium Embedded Framework runtime, including Chromium **158.0.8127.108**, CEF 158.0.7+g8900448. No Windows binary or WebKit host is used.

Use Live Web for sites. Words typed into the Live Web bar submit to Appa Explore. In **Research → Explore → Answer → Source choices**, pick 1–12 pages, specify include/exclude words or phrases, and select any/all matching. The ordinary default is three. Sites opened directly show their actual address. Appa may use outside search providers for submitted Explore queries. This build has local excerpt answers without a connected model.

## System requirements

64-bit x86 Linux with glibc and libstdc++ compatible with Ubuntu 24.04 or newer, Python 3.10+, X11 or XWayland, system CA certificates, NSS/NSPR, ALSA, GBM and common desktop libraries. An ordinary up-to-date Fedora Workstation or Ubuntu Desktop provides most of these. Packaging is portable, with Ubuntu WSL test coverage; other distributions need separate qualification. ARM64 and musl distributions are outside this package.

Run `./Appa --check` to check the inventory and identify missing runtime libraries. On Ubuntu 24.04 typical dependencies include python3, libnss3, libnspr4, libasound2t64, libgbm1, libx11-6, libxcomposite1, libxdamage1, libxfixes3, libxrandr2, libxcb1, libxkbcommon0, libatk-bridge2.0-0t64, libatk1.0-0t64, libatspi2.0-0t64, libcups2t64, libglib2.0-0t64, libdrm2, libpango-1.0-0, libcairo2, libcurl4t64 and ca-certificates. Fedora equivalents include python3, nss, nspr, alsa-lib, mesa-libgbm, libX11, libXcomposite, libXdamage, libXfixes, libXrandr, libxcb, libxkbcommon, at-spi2-core, cups-libs, glib2, libdrm, pango, cairo, libcurl and ca-certificates. Keep the distro current. xclip is optional for copying a withheld download link. The optional private library index also needs a working desktop Secret Service, Python GObject bindings for libsecret, and Python cryptography.

The Chromium sandbox needs unprivileged user namespaces with kernel and local security policy support. Appa does not request a privileged helper or change system security settings. If the distro prevents sandbox startup, do not weaken the machine's global settings. Use a compatible environment until the distribution can support this portable package. No custom browser is installed or made default.

## Protection and differences

Research and Live Web use independent native Chromium request contexts. Appa checks public HTTPS navigation and resources, proxies connections through its authenticated local service and applies host, address and exact-page rules. Cloudflare receives hostname checks. Local matching needs fresh threat data. Lists can miss threats or block ordinary pages. No claim of Chrome reputation parity or independently audited security is made.

Website attachments are withheld on this version. Linux has no port of the Windows Defender staged download flow. To continue intentionally, use **Copy file address** and paste into a maintained browser. The other browser's security settings apply. Local Research library and passage exports are separate and can contain private text. Sensitive device features are restricted. Desktop integration, accessibility and display scaling can differ across compositors.

The personal profile is under `~/.local/share/appa-alpha1` (or `$XDG_DATA_HOME/appa-alpha1`). This version uses a separate profile from older Fedora test packages. Export on the old build first if needed. Use `./Appa --temporary` for a temporary isolated profile; an abnormal exit can leave temporary artifacts. Use `./Appa --verify` for inventory verification, `--smoke-test` for startup, and `--network-test` for benign online controls. Session and proxy credentials stay out of the command line.

## Trust and maintenance

No application updater or publisher signature is included. Obtain replacement builds manually, compare SHA-256 through a trusted channel, and retire versions behind relevant Chromium fixes. The local inventory detects missing or changed package files. Someone replacing both it and the program can bypass that check.

CEF comes from the [CEF automated builds index](https://cef-builds.spotifycdn.com/index.html#linux64). The source SDK archive has SHA-256 `c3000d1c405d083ecc8607908a1c211a1ea069c208a129de32d1fdf462381085` and matches SHA-1 `8254a68ce46a6eff19c76ad964dcab5f5d50b02d` in its upstream HTTPS index. Redistribution notices accompany the engine in runtime/cef. Network data notes are in runtime/app/engine/appa/NETWORK-DATA.txt. Appa's original project supplied no new software license grant.

