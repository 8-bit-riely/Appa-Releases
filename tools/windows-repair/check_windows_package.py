"""Verify the exact ZIP from the Windows repair build, then exercise its extracted launcher."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import zipfile


ARCHIVE = "Appa-Alpha-1-Live-Web-Repair-Windows-x64.zip"
ORIGINAL = "4675ebfef8665d4566f5920a6486fb3296bb5c071dc105871ffc337908a3dd93"


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate_and_extract(build, dest, pin):
    receipt = json.loads((build / "build.json").read_bytes())
    archive = build / ARCHIVE
    inventory = build / "runtime-inventory.json"
    require(receipt["source_commit"] == pin["source_commit"], "Build source revision mismatch")
    require(receipt["input_archive_sha256"] == pin["input_archive_sha256"] == ORIGINAL, "Original release mismatch")
    require(digest(archive) == receipt["archive_sha256"], "Build ZIP checksum mismatch")
    require(digest(inventory) == receipt["runtime_sha256"] == pin["runtime_sha256"], "Runtime inventory mismatch")
    require(receipt["launcher_sha256"] != pin["baseline_launcher_sha256"], "Builder returned the original launcher")

    # The pinned inventory defines the only runtime files permitted in the release.
    rows = json.loads(inventory.read_bytes())
    checksums = {"Appa/runtime/" + row["path"]: row["sha256"] for row in rows}
    require(len(checksums) == len(rows), "Duplicate runtime inventory entry")
    checksums["Appa/Appa.exe"] = receipt["launcher_sha256"]
    checksums["Appa/START-HERE.txt"] = digest(build / "Appa/START-HERE.txt")
    staged = {f.relative_to(build).as_posix() for f in (build / "Appa").rglob("*") if f.is_file()}
    require(set(checksums) == staged, "Unexpected staged package members")
    dest.mkdir()
    with zipfile.ZipFile(archive) as z:
        names = z.namelist()
        require(len(set(names)) == len(names) and set(names) == staged, "ZIP file list differs from verified build")
        for name, expected in checksums.items():
            require(digest(build / name) == expected, "Staged file differs: " + name)
            path = dest / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with z.open(name) as source, path.open("xb") as target:
                shutil.copyfileobj(source, target, length=1 << 20)
            require(digest(path) == expected, "Extracted file differs: " + name)
    for filename in ("build.json", "runtime-inventory.json"):
        shutil.copyfile(build / filename, dest / filename)
    return receipt


def launcher_check(app, argument, expected):
    result = subprocess.run([str(app / "Appa.exe"), argument], cwd=app, capture_output=True, timeout=240)
    output = result.stdout.decode("utf-8", "replace").strip()
    if result.returncode or output != expected:
        raise RuntimeError(f"Launcher {argument} failed (exit {result.returncode}): {output[:500]}")
    print(expected, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("extracted", type=Path)
    parser.add_argument("pin", type=Path)
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("This build acceptance command requires Windows.")
    receipt = validate_and_extract(args.build.resolve(strict=True), args.extracted.resolve(), json.loads(args.pin.read_bytes()))
    launcher_check(args.extracted.resolve() / "Appa", "--verify", "APPA_VERIFIED")
    launcher_check(args.extracted.resolve() / "Appa", "--smoke-test", "APPA_SMOKE_OK")
    print("Verified extracted Windows ZIP", receipt["archive_sha256"], flush=True)


if __name__ == "__main__":
    main()
