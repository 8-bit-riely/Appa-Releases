# Appa

**An independent research browser by Riely Dionne and the JIMNET team.**

Appa lets you choose the pages behind an answer and keep the passages that matter. Save a paragraph with its original link, add a note, and compare it with a passage from a second source in your local research library.

## Download Alpha 1

<!-- release-downloads:begin -->

| Platform | Download | Launch |
| --- | --- | --- |
| Windows x64 | [Windows ZIP · 202 MiB][windows] | Extract the whole ZIP and open `Appa/Appa.exe` with the `runtime` folder beside it. |
| Fedora 44 x86-64 | [Fedora ZIP · 322 MiB][fedora] | Extract the ZIP. In the extracted folder, run `sudo dnf install ./appa-chromium-0.5.0~alpha.1-2.fc44.x86_64.rpm`. Open **Appa Alpha 1** from Applications or run `appa-chromium`. |
| Android 9 or newer | [Android ZIP · 3.80 MiB][android] | Extract the ZIP in Files, tap `Appa-Alpha-1-Android.apk`, then tap **Install**. Appa uses Android System WebView. |

<!-- release-downloads:end -->

[Release notes and SHA-256 checksums for v0.5.0-alpha.1][release]

## Try a first search on desktop

1. Open **Explore**, choose **Answer**, and open **Source choices**. Set the page count to three, include `solar corona`, exclude `astrology`, and apply.
2. Search for `solar eclipses`. Inspect the checked pages and change any selection before asking for an answer. Source choices match titles, descriptions, and site names. A narrow filter can yield fewer than three matches.
3. Follow an excerpt back to the original page in **Live Web**. Select a useful sentence, right-click, and choose **Save passage**.
4. Open **Research → Saved**. Your passage keeps the source address and capture time. Add a note about why you kept it, or save a passage from a second page and compare the two.

Explore can select up to 12 pages. Without a connected answer model, you can still read linked excerpts. Android Explore searches Wikipedia articles and Crossref research records.

## Built-in ad filtering

Appa checks requests against a local AdAway list of 6,540 advertising and analytics hostnames. Ads served from a publisher’s own domain or an unlisted host can still appear. [List provenance and filtering details](source/Windows/runtime/app/engine/appa/NETWORK-DATA.txt)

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
| Original portable Linux build | [Native Chromium guest, rebuild guide, and tests](source/Linux/source/BUILD.md) · [Desktop requirements](source/Linux/README.md) |
| Android | [Java application, build instructions, and WebView behavior](source/Android/source/README.md) |
| Test evidence | [Platform test notes](source/TEST%20RESULTS.md) · [Android emulator results](source/Android/emulator-results.json) |

The [source inventory](source/README.md) describes the original Alpha 1 source snapshot. The Windows launcher and native Chromium guest are distributed as binaries in the Windows download.

## What was tested

The Fedora ZIP includes `TEST RESULTS.md`. Tests covered package installation, X11 and XWayland browsing in Fedora 44 userspace under WSL 2, and graphical startup in a separate Fedora 44 Cloud VM. The standalone Android ZIP contains the APK tested in [14 checks on an Android 15 x86-64 emulator](source/Android/emulator-results.json), including passage comparison and text export. The documented test coverage is for virtual environments.

The original desktop test record describes a Live Web issue on a network that required a system proxy. The protection service attempted a direct DNS-over-HTTPS connection, which could stop ordinary page loads on that network.

For the Fedora RPM, run `appa-chromium --check` to check the installation. The [desktop connection checker](https://github.com/8-bit-riely/Appa-Releases/raw/refs/heads/main/tools/Appa-Alpha-1-Live-Web-Check.zip) documents the Windows and original portable Linux layouts and checks Google and YouTube from a temporary profile. On Windows, extract the checker outside the Appa folder, run `Check-Windows.cmd`, and select the folder containing `Appa.exe`. [Checker instructions and source](tools/live-web-check/README.txt).

Windows and Fedora bundle Chromium and receive browser-engine updates through replacement builds. Both desktop packages are unsigned. Android uses a preview signing identity. Website downloads have limited support on Windows and are unavailable on Fedora and Android in Alpha 1.

[Report an issue with your platform, steps, and observed result][issues] · [Cite this release](CITATION.cff)

[windows]: https://github.com/8-bit-riely/Appa-Releases/releases/download/v0.5.0-alpha.1/Appa-Windows-x64-0.5.0.6.zip
[fedora]: https://github.com/8-bit-riely/Appa-Releases/releases/download/v0.5.0-alpha.1/Appa.Alpha.1.Fedora.zip
[android]: https://github.com/8-bit-riely/Appa-Releases/releases/download/v0.5.0-alpha.1/Appa.Alpha.1.Android.zip
[release]: https://github.com/8-bit-riely/Appa-Releases/releases/tag/v0.5.0-alpha.1
[issues]: https://github.com/8-bit-riely/Appa-Releases/issues
