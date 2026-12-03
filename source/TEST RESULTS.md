# Appa Alpha 1 platform checks

December 3, 2026 · Riely Dionne and the JIMNET team

These are local preview builds. No store submission, public upload, independent security audit or universal compatibility claim accompanies them.

## Linux x86_64

The Linux directory contains a native x86_64 Chromium Embedded Framework application using Chromium 158.0.8127.108. It needs a compatible graphical desktop, Python and system libraries. Keep Chromium sandbox support enabled. If your distribution prevents startup, leave its security policy intact and use a supported environment. The portable directory has no publisher signature. Verify the archive against a trusted release digest before use.

Testing used Ubuntu 24.04 under WSL 2, an isolated X11 display and additional desktop libraries in a test directory. The native browser opened its trusted workspace. Typing words in the Appa bar returned cited Explore excerpts with 24 candidates and three selected. Inventory, startup, shutdown and online checks were exercised. This is a limited Linux test configuration. Fedora, other distributions, physical desktop installations and ARM Linux have not been qualified.

The Linux and Windows desktop builds use the same Chromium version. Each has a native binary for its own operating system. The Linux browser uses separate browsing and Research contexts and the Appa local connection policy. Cloudflare can receive hostname checks. Linux does not include Windows Defender publication of downloaded files. See [Linux requirements and limitations](Linux/README.md).

The extracted Linux release passed dependency checks, seven Explore regression tests and thirteen URL protection tests in the Linux environment. The separate Linux source ZIP includes native build instructions. You do not need to compile the browser to run it.

## Android

The original Android material available for this port was a compiled unsigned APK. This package uses a separate native implementation with its own app identity and library. The previous APK was neither repackaged nor signed. There is no automatic migration. Android text exports preserve readable material and cannot be imported as a library backup.

The delivered APK is signed with a local preview identity. It is installable without a local development toolchain. Android signature verification and a second clean compilation using the same local credential reproduced the same file. This does not independently establish a verified public publisher. Future in-place replacements need the same signing identity. No private credentials are included.

The final APK passed the [14 recorded checks](Android/emulator-results.json) on a disposable Android 15 x86_64 emulator. They covered app search from the web bar, native page rendering, a benign advertising block, recovery, tab isolation of the warning, saved choices, twelve Wikipedia excerpts, Crossref abstract retrieval, an unmatched rule, reset, passage comparison and actual system-picker export. The exported text contained both expected source links.

The emulator used WebView 124. That old test engine is not in the APK. The installed Android provider supplies the actual Chromium engine. See [Chromium’s WebView provider documentation](https://chromium.googlesource.com/chromium/src/+/main/android_webview/docs/webview-providers.md). A physical phone, ARM devices, the oldest declared Android version and a current production WebView remain untested.

The APK requests Internet access. It disables cleartext, file access, third-party cookies, automatic windows and website permission grants, requests platform Safe Browsing and keeps remote JavaScript separate from native app commands. Native checks can inspect some resolved addresses before navigation. WebView does not expose every request, redirect or final socket peer. There is no equivalent to the desktop network proxy.

## Protection data

Both ports include exact HTTPS phishing-address records, phishing host reports, threat IP data and a fixed AdAway host list. These lists are incomplete, can become outdated and sometimes affect legitimate sites. Public data downloads can reveal the network address to providers. Submitted queries and selected page reads also contact their respective services.

The Android seed contains 40,157 page keys, 56,125 host keys, 18,800 address keys and 6,540 ad hosts. The host and address refreshes encountered a public provider quota delay during testing. Their existing data remained eligible at test time. Fresh retrieval of both supplemental feeds on the final device is unconfirmed. Exact-page records expire after 72 hours. Checked page loads can pause until fresh data arrives. Supplemental host and address rules lapse after 72 hours and seven days respectively.

A host-JVM exercise read the bundled Android snapshots, rejected altered data and checked benign shared-page, fragment, expiry and rollback cases. The Java parser accepted 40,135 keys from a live page feed using the host JVM's international name handling and Android's narrower address rules. The desktop parser accepted 40,157. The same-generation consistency check correctly retained the bundled data when the sets differed. A simulated later timestamp passed the comparison. This does not demonstrate a full on-device refresh after expiry.

## Before wider use

Test representative hardware and networks, verify engine patch status, retest protection refresh and review redistribution rights. Keep the Android signing identity backed up privately. Desktop releases need manual replacement when Chromium fixes ship. An updated threat list cannot patch an engine. No Windows Defender website-download workflow is provided on either port.
