# Rebuild the Linux native Chromium host

This developer kit contains the native host source, CMake target, Python controller, service, UI, local data and comparison tests used for the Linux release. Files in release-files run without a build step. The native host needs the Linux CEF binary SDK, which supplies libcef, CEF headers and wrapper sources. Build with an ordinary account in a clean directory. No system browser profile or remote-debugging port is involved.

The validated SDK is CEF 158.0.7+g8900448, Chromium 158.0.8127.108, linux64 minimal. Obtain the matching minimal binary distribution from the [CEF build index](https://cef-builds.spotifycdn.com/index.html#linux64). Check the SDK archive SHA-256 before extracting. The release used `c3000d1c405d083ecc8607908a1c211a1ea069c208a129de32d1fdf462381085`. Its upstream archive SHA-1 is `8254a68ce46a6eff19c76ad964dcab5f5d50b02d`. These hashes identify the SDK, not a regenerated Appa binary.

The tested toolchain was GCC 13.3 and CMake 3.28 on Ubuntu 24.04 x86_64. Install your distribution’s C++ compiler, CMake, Ninja, C library headers, X11/XCB headers and libcurl development headers along with the runtime packages listed in release-files/README.md. For example, the Ubuntu development packages are build-essential, cmake, ninja-build, libx11-dev, libxcb1-dev and libcurl4-openssl-dev. Fedora equivalents include gcc-c++, cmake, ninja-build, libX11-devel, libxcb-devel and libcurl-devel.

```sh
export CEF_ROOT=/absolute/path/to/extracted/cef-binary-sdk
cmake -S native -B obj -G Ninja -DCEF_ROOT="$CEF_ROOT" -DCMAKE_BUILD_TYPE=Release
cmake --build obj --parallel 2
python3 rebuild.py --out ./Appa --sdk "$CEF_ROOT" --guest ./obj/appa-guest
./Appa/Appa --verify
./Appa/Appa --check
./Appa/Appa --smoke-test
./Appa/Appa --network-test
```

Use an ordinary graphical account. The graphical tests require X11 or XWayland and a working Chromium sandbox. The network test uses real public HTTPS controls. It checks normal browsing, two benign threat-category test domains, an advertising host, and a return to a normal page. The host refuses to run as root or accept arbitrary command-line switches. For testing without displaying windows to the desktop, provide a private Xvfb display as that user. Do not add a sandbox-disabling switch.

Run the shipped offline Explore suite against the release service with `python3 -I -B tests/test_explore_sources.py`. It uses synthetic documents and compares source counts, scheduling, selection order, excerpts and citations. Local threat-data regression tests use their own fixtures. Application and third-party upstream notices remain in the release files and CEF SDK. The project owner should choose appropriate software redistribution terms before publishing.

