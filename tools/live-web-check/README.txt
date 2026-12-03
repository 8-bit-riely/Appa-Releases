Appa Alpha 1 desktop Live Web check

Extract this entire diagnostic ZIP to a folder outside Appa. This check supports the original Windows x64 and Linux x86-64 Alpha 1 packages on GitHub.

Windows
Double-click Check-Windows.cmd. Choose the extracted folder containing Appa.exe and runtime. The check uses a verified temporary copy of the bundled Python runtime. The console waits for a key when it finishes.

Linux
In a terminal, run:
  sh Check-Linux.sh "/path/to/Appa-Alpha-1-Linux-x86_64"
Use the folder containing Appa and runtime. When launched from that folder, the script can detect it automatically. The check uses the same system Python 3.10+ dependency as Appa.

What the check does
The diagnostic copies the exact Appa service and protection files it needs, verifies their hashes, and starts the packaged service on loopback with a fresh temporary profile. Appa makes its ordinary network protection lookups and may refresh its protection data. The check sends a GET to https://example.com/ through the authenticated Appa browser proxy only after the normal document protections permit it. TLS verifies the certificate and hostname. The check never follows redirects. Session credentials and machine paths are omitted from its status output. It saves no report and cleans up its temporary working files on normal exit. The check does not read or change an existing Appa profile, install files, or change security settings.

Reading the result
A protection STOP means the check could not permit the example page at that stage. A proxy CONNECT error means that a public tunnel did not open. A TLS or HTTP failure after a successful CONNECT pinpoints a later stage. PASS at the final step confirms that Python could read a response through Appa's packaged transport at that time. Chromium rendering, browser toolbar navigation and an existing profile are separate checks. To share your result in a GitHub issue, copy the bracketed status lines from the console.
