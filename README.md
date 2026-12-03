# Appa

**An independent research browser by Riely Dionne and the JIMNET team.**

Appa lets you choose the pages behind an answer and keep the passages that matter. Save a paragraph with its original link, add a note, and compare it with a passage from a second source in your local research library.

## Download Alpha 1

<!-- release-downloads:begin -->

| Platform | Download | Launch |
| --- | --- | --- |
| Windows x64 | [Windows ZIP · 202 MiB][windows] | Extract the whole ZIP. Open `Appa/Appa.exe` with the `runtime` folder beside it. |
| Linux x86-64 | [Linux and Android ZIP · 378 MiB][combined] | Extract on a Linux filesystem. In an X11 or XWayland desktop session, open a terminal in `Linux` and run `./Appa`. Dependencies are listed in `Linux/README.md`. |
| Android 9 or newer | [Linux and Android ZIP · 378 MiB][combined] | Extract `Android/Appa-Alpha-1-Android.apk` and open it on your phone. Appa uses the device’s Android System WebView. |

<!-- release-downloads:end -->

[Release notes and SHA-256 checksums for v0.5.0-alpha.1][release]

## Try a first search on desktop

1. Open **Explore**, choose **Answer**, and open **Source choices**. Set the page count to three, include `solar corona`, exclude `astrology`, and apply.
2. Search for `solar eclipses`. Inspect the checked pages and change any selection before asking for an answer. Source choices match titles, descriptions, and site names. A narrow filter can yield fewer than three matches.
3. Follow an excerpt back to the original page in **Live Web**. Select a useful sentence, right-click, and choose **Save passage**.
4. Open **Research → Saved**. Your passage keeps the source address and capture time. Add a note about why you kept it, or save a passage from a second page and compare the two.

Explore can select up to 12 pages. Without a connected answer model, you can still read linked excerpts. Android Explore searches Wikipedia articles and Crossref research records.

## Run the offline example

From a clone or download of this repository, run the example with Python 3.9 or newer. It calls Appa’s [desktop query parser and ranking code](source/Windows/runtime/app/engine/query.py) on four fictional search results. It uses the standard library and makes no network requests.

```sh
python3 appa_example.py
```

The default query keeps three PDF results. The diverse ranking places the museum result second, ahead of a second PDF from the same observatory. The second command restricts the results to one domain.

```sh
python3 appa_example.py "eclipse site:museum.example filetype:pdf"
```

This returns one result, *Classroom eclipse observations*. On Windows, use `py -3` in place of `python3`.

## Explore the release source

| Area | Where to start |
| --- | --- |
| Windows | [Packaged application code and interface](source/Windows/runtime/) · [Desktop start guide](source/Windows/START-HERE.txt) |
| Linux | [Native Chromium guest, rebuild guide, and tests](source/Linux/source/BUILD.md) · [Desktop requirements](source/Linux/README.md) |
| Android | [Java application, build instructions, and WebView behavior](source/Android/source/README.md) |
| Test evidence | [Platform test notes](source/TEST%20RESULTS.md) · [Android emulator results](source/Android/emulator-results.json) |

The [source inventory](source/README.md) identifies what shipped for each platform. The Windows launcher and native Chromium guest are distributed as binaries in the Windows download.

## What was tested

The combined ZIP includes `TEST RESULTS.md` and `Android/emulator-results.json`. The Linux run used Ubuntu 24.04 under WSL 2 with X11 and exercised startup, search, and shutdown. The Android run recorded 14 checks on an Android 15 x86-64 emulator, including passage comparison and text export. Physical Fedora desktops and Android phones remain outside that recorded test scope.

On a test network that requires a system proxy, desktop Live Web showed “The site protection service could not be reached. Try again later.” when opening example.com and Wikipedia. The phishing snapshot was fresh. The protection service’s DNS-over-HTTPS request did not use the system proxy. This can block ordinary browsing on a network with that requirement.

If Live Web cannot open any site, download the [Alpha 1 desktop connection check](https://github.com/8-bit-riely/Appa-Releases/raw/refs/heads/main/tools/Appa-Alpha-1-Live-Web-Check.zip). Extract it outside your Appa folder. On Windows, open `Check-Windows.cmd` and select the folder containing `Appa.exe`. On Linux, run `sh Check-Linux.sh /path/to/Appa`. The check tries Google and YouTube independently through Appa’s protection service and local connection proxy. It reports the HTTP result or the step that stopped. It uses a temporary profile. Rendering and video playback require the native Appa window. [Read the check and its source](tools/live-web-check/README.txt).

Windows and Linux bundle Chromium and receive browser-engine updates through replacement builds. Both desktop packages are unsigned. Android uses a preview signing identity. Website downloads have limited support on Windows and are unavailable on Linux and Android in Alpha 1.

[Report an issue with your platform, steps, and observed result][issues] · [Cite this release](CITATION.cff)

[windows]: https://github.com/8-bit-riely/Appa-Releases/releases/download/v0.5.0-alpha.1/Appa-Windows-x64-0.5.0.6.zip
[combined]: https://github.com/8-bit-riely/Appa-Releases/releases/download/v0.5.0-alpha.1/Appa.Alpha.1.Linux.and.Android.zip
[release]: https://github.com/8-bit-riely/Appa-Releases/releases/tag/v0.5.0-alpha.1
[issues]: https://github.com/8-bit-riely/Appa-Releases/issues
