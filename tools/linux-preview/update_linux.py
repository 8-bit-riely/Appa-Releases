"""Create the Appa Linux Network Preview from an extracted original Alpha 1 release."""
import argparse
import ctypes
import hashlib
import json
import os
import platform
from pathlib import Path
import shlex
import stat
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from zipfile import BadZipFile, ZipFile


ORIGINAL_ZIP_URL = "https://github.com/8-bit-riely/Appa-Releases/releases/download/v0.5.0-alpha.1/Appa.Alpha.1.Linux.and.Android.zip"
ORIGINAL_ZIP_SHA = "3080aab4ee4d0807ba8cde973cd1a362e0ee120881b6149338d31b2f73d0288d"
ORIGINAL_ZIP_BYTES = 396107913
ORIGINAL_INVENTORY = "27f462ec33a2965522288981abb04abad2ca9a7dcbff5603273bedf2a2a4d223"
PREVIEW_INVENTORY = "c20f7335dc332bed5031a53754d1d30f816e5710f130c0b0b1f93748e28918f3"
PREVIEW_FOLDER = "Appa-Alpha-1-Linux-x86_64-Network-Preview"
EXECUTABLES = {"Appa", "runtime/cef/appa-guest"}
REPLACEMENTS = {
    "runtime/app/desktop_policy.py": "7f244f45b7717ba1aaa6d72e5f350c7c2f56a127b805b405cd82bf56f88ec88e",
    "runtime/app/engine/appa/net_lists.py": "0a64d109c577806696ade8a8a2304edd9130ad6210c59d2a2a8cf0560b166a2a",
    "runtime/app/engine/appa/network.py": "a474c937d37c7171876008bf9a46f9a7347ffa7f4f1a0279707539d468bfaa26",
    "runtime/app/engine/appa/public.py": "99b66bd32963ced5abfbc7b7c884cb0c08cb07975b111603836dcccfb35d97e5",
    "runtime/app/engine/appa/threat_dns.py": "f80319c94d2e72f4b084ce663d958763a8e36f3435a28727e8b1cdd73bba1d5b",
    "runtime/app/launcher_service.py": "05711221eb01dedfac0b8e86b972c0b62cc2ef12ddc106adef1e2bfef54da604",
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def regular_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ValueError(f"Expected a regular release file: {path}")
    return os.fdopen(fd, "rb")


def source_inventory(source):
    with regular_file(source / "inventory.json") as handle:
        raw = handle.read(1024 * 1024)
        if sha(raw) != ORIGINAL_INVENTORY or handle.read(1):
            raise ValueError("This folder does not have the official Alpha 1 Linux inventory.")
    manifest = json.loads(raw)
    expected = set(manifest) | {"inventory.json"}
    present = set()
    def fail(error):
        raise error
    for directory, folders, files in os.walk(source, followlinks=False, onerror=fail):
        for name in folders:
            if (Path(directory) / name).is_symlink():
                raise ValueError(f"Unexpected symbolic link: {Path(directory) / name}")
        for name in files:
            path = Path(directory) / name
            if not stat.S_ISREG(path.lstat().st_mode):
                raise ValueError(f"Unexpected non-regular file: {path}")
            present.add(path.relative_to(source).as_posix())
    if present != expected:
        raise ValueError("Files are missing or additional files are present. Use a fresh extraction.")
    return manifest


def copy_verified(open_input, name, dest, expected_hash):
    digest = hashlib.sha256()
    with open_input(name) as original, dest.open("xb") as target:
        while block := original.read(1024 * 1024):
            digest.update(block)
            target.write(block)
    if digest.hexdigest() != expected_hash:
        raise ValueError(f"Original file differs from the release: {name}")


def publish(staging, dest):
    # Atomic no-overwrite even if two copies of the updater finish together.
    libc = ctypes.CDLL(None, use_errno=True)
    rename = getattr(libc, "renameat2", None)
    if rename is None:
        raise RuntimeError("Publishing a new folder requires Linux renameat2 support.")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    if rename(-100, os.fsencode(staging), -100, os.fsencode(dest), 1) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), str(dest))


def destination_in(parent):
    for folder in (parent, *parent.parents):
        if (folder / "Appa").is_file() and (folder / "inventory.json").is_file():
            raise ValueError("Choose a working folder outside any existing Appa installation.")
    return parent / PREVIEW_FOLDER


def create_preview(source):
    if not (source / "inventory.json").exists() and (source / "Linux/inventory.json").is_file():
        source = source / "Linux"
    if source.is_symlink():
        raise ValueError("Choose the extracted Linux folder itself.")
    source = source.resolve(strict=True)
    if not source.is_dir():
        raise ValueError("Choose the extracted folder containing Appa and inventory.json.")
    dest = destination_in(source.parent)
    assemble(source_inventory(source), lambda name: regular_file(source / name), dest)


class GithubRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, msg, headers, target):
        parts = urlsplit(target)
        if (parts.scheme != "https" or parts.netloc not in
                {"github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"}):
            raise ValueError("GitHub returned an unexpected release download redirect.")
        return super().redirect_request(request, response, code, msg, headers, target)


def download_zip(path):
    request = Request(ORIGINAL_ZIP_URL, headers={"User-Agent": "Appa-Linux-Preview-Updater/1"})
    opener = build_opener(GithubRedirect())
    count = 0
    digest = hashlib.sha256()
    with opener.open(request, timeout=60) as response, path.open("xb") as target:
        if response.status != 200:
            raise ValueError("GitHub did not return the original release ZIP.")
        while block := response.read(1024 * 1024):
            count += len(block)
            if count > ORIGINAL_ZIP_BYTES:
                raise ValueError("Release download exceeded its published size.")
            digest.update(block)
            target.write(block)
    if count != ORIGINAL_ZIP_BYTES or digest.hexdigest() != ORIGINAL_ZIP_SHA:
        raise ValueError("The downloaded ZIP does not match the published Alpha 1 release.")


def preview_from_zip(path, dest):
    with ZipFile(path) as archive:
        raw = archive.read("Linux/inventory.json")
        if sha(raw) != ORIGINAL_INVENTORY:
            raise ValueError("The original ZIP inventory does not match Alpha 1.")
        manifest = json.loads(raw)
        expected = {"Linux/" + name for name in manifest} | {"Linux/inventory.json"}
        seen = set()
        for info in archive.infolist():
            if not info.filename.startswith("Linux/"):
                continue
            if (info.filename not in expected or info.filename in seen
                    or not stat.S_ISREG(info.external_attr >> 16)):
                raise ValueError(f"Unexpected Linux ZIP member: {info.filename}")
            seen.add(info.filename)
        if seen != expected:
            raise ValueError("The Linux ZIP member list differs from the original inventory.")
        assemble(manifest, lambda name: archive.open("Linux/" + name), dest)


def create_from_download():
    dest = destination_in(Path.cwd())
    if os.path.lexists(dest):
        raise ValueError(f"Destination already exists: {dest}")
    with tempfile.TemporaryDirectory(prefix=".appa-download-", dir=dest.parent) as work:
        path = Path(work) / "original.zip"
        print("Downloading the verified Alpha 1 Linux and Android ZIP from GitHub…", flush=True)
        download_zip(path)
        preview_from_zip(path, dest)


def assemble(manifest, open_input, dest):
    if os.path.lexists(dest):
        raise ValueError(f"Destination already exists: {dest}")
    proposed = {**manifest, **REPLACEMENTS}
    raw = (json.dumps(proposed, indent=2, sort_keys=True) + "\n").encode()
    if sha(raw) != PREVIEW_INVENTORY:
        raise ValueError("The proposed preview does not match the expected inventory.")
    with ZipFile(sys.argv[0]) as kit:
        new_data = {name: kit.read("updates/" + name) for name in REPLACEMENTS}
    for name, data in new_data.items():
        if sha(data) != REPLACEMENTS[name]:
            raise ValueError(f"Update payload differs from the published release: {name}")
    with tempfile.TemporaryDirectory(prefix=".appa-preview-", dir=dest.parent) as work:
        staging = Path(work) / PREVIEW_FOLDER
        staging.mkdir()
        for name, expected in manifest.items():
            path = staging / name
            path.parent.mkdir(exist_ok=True, parents=True)
            copy_verified(open_input, name, path, expected)
            if name in new_data:
                path.write_bytes(new_data[name])
            path.chmod(0o755 if name in EXECUTABLES else 0o644)
        inv = staging / "inventory.json"
        inv.write_bytes(raw)
        inv.chmod(0o644)
        for flag in ("--verify", "--check"):
            subprocess.run([str(staging / "Appa"), flag], check=True, timeout=180)
        publish(staging, dest)
    print(f"Verified {len(manifest)} original files and created the Network Preview in {dest}")
    print(f"Preview inventory SHA-256: {PREVIEW_INVENTORY}")
    print(f"Start in your graphical session: {shlex.quote(str(dest / 'Appa'))}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, nargs="?", help="original extracted Linux folder with Appa and inventory.json")
    parser.add_argument("--download-original", action="store_true",
                        help="download the pinned Alpha 1 ZIP from GitHub and build the preview in the current folder")
    parser.add_argument("--info", action="store_true", help="show the expected input and verified output")
    args = parser.parse_args()
    if args.info:
        print("Appa Alpha 1 Linux x86-64 Network Preview. Input: the extracted Linux folder from the original public Linux and Android ZIP, or the original Linux tar.gz.")
        print("Use --download-original to fetch the pinned release from GitHub. Run with Python 3.10+ on Linux. Output: a new sibling folder containing 300 verified application files plus inventory.json. Six Python modules are updated. Original files are only read.")
        print(f"Original inventory SHA-256: {ORIGINAL_INVENTORY}\nPreview inventory SHA-256: {PREVIEW_INVENTORY}")
        return
    if bool(args.source) == args.download_original:
        parser.error("Choose an extracted Linux folder or --download-original.")
    if sys.version_info < (3, 10) or sys.platform != "linux" or platform.machine() != "x86_64":
        parser.error("Run the updater with Python 3.10+ on x86-64 Linux.")
    try:
        if args.download_original:
            create_from_download()
        else:
            create_preview(args.source)
    except (OSError, ValueError, KeyError, BadZipFile, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Appa update stopped: {error}\n")


if __name__ == "__main__":
    main()
