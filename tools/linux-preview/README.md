# Appa Alpha 1 Linux Network Preview updater

The updater builds a new copy of the Linux x86-64 app from the original Alpha 1 installation. Use Python 3.10 or newer. Allow about 2 GiB free for the automatic download, or 1.6 GiB to update from an existing extraction. The desktop app still needs the system libraries listed in its Linux README.

## One-command setup

Download [Appa-Linux-Network-Preview.pyz](./Appa-Linux-Network-Preview.pyz?raw=1) on Linux. From a folder you own outside any existing Appa installation, run:

```sh
python3 Appa-Linux-Network-Preview.pyz --download-original
```

This retrieves the original Linux and Android ZIP from the official GitHub release and checks its published size and SHA-256 before opening it. Only the Linux application files are copied. The verified preview appears in `Appa-Alpha-1-Linux-x86_64-Network-Preview` in the current directory. The temporary download is removed when the command exits.

## Offline setup from an existing extraction

1. Extract the Linux and Android ZIP from the [original Alpha 1 release](https://github.com/8-bit-riely/Appa-Releases/releases/tag/v0.5.0-alpha.1). The original standalone Linux tar.gz works as well.
2. Download [Appa-Linux-Network-Preview.pyz](./Appa-Linux-Network-Preview.pyz?raw=1). Its SHA-256 is `3a311384f8b7255deed6c138ace2eac1aef45a305be51099bcb2264284558114`.
3. From the folder containing the updater, run the following command, replacing the quoted path with the extracted Linux folder that contains `Appa` and `inventory.json`.

```sh
python3 Appa-Linux-Network-Preview.pyz "/path/to/Linux"
```

The updater checks the original inventory and every one of the 300 application files, copies them to a temporary sibling folder, and replaces six Python modules with the reviewed preview versions. It restores executable permissions on the copied `Appa` and `runtime/cef/appa-guest` if an archive tool stripped them. It then runs the bundled launcher's `--verify` and `--check` before publishing the new `Appa-Alpha-1-Linux-x86_64-Network-Preview` folder. The original is only read; an existing destination is never overwritten. Linux and the destination filesystem must support atomic no-replace rename.

The updater prints the launch command and the verified preview inventory SHA-256, `c20f7335dc332bed5031a53754d1d30f816e5710f130c0b0b1f93748e28918f3`. Run `python3 Appa-Linux-Network-Preview.pyz --info` to inspect the expected input and output.

This is a diagnostic preview of the NAT64 address handling and protective resolver connection changes. The install checks establish file integrity and shared-library availability. Live site behavior must be tested in a graphical desktop session on the affected network.

## Inspect or rebuild

The updater is a standard Python ZIP application. Run `python3 -m zipfile -l Appa-Linux-Network-Preview.pyz` to list the launcher and six embedded replacements. [update_linux.py](./update_linux.py) is the launcher. From a checkout containing the matching reviewed Linux sources, run `python3 -B tools/linux-preview/build.py` to rebuild the byte-identical updater.
