"""Build the Windows Alpha 1 Live Web repair from the original ZIP and reviewed source."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import stat
import struct
import sys
import subprocess
import tarfile
import tempfile
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

PROJECT = Path(__file__).resolve().parents[1]
INPUTS_SHA256 = "9202cad614e46b58ebddb1dbaa7efc41cf4f3505c883462b92d814ada9ae0cb1"
VERSION = "0.5.0-alpha.1+chromium.4"
FILE_VERSION = "0.5.0.6"
ARCHIVE_NAME = "Appa-Alpha-1-Live-Web-Repair-Windows-x64.zip"
LLVM_ARCHIVE_ROOT = "llvm-mingw-20261202-ucrt-ubuntu-22.04-x86_64"
LLVM_ARCHIVE_SHA256 = "a6e2251b0e80035795726afe6b8f5be7c095826ff28434188ce18c4b82f0802b"


def check(valid, message):
    if not valid:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file_digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def rows_bytes(rows):
    return (json.dumps(sorted(rows, key=lambda row: row["path"]), indent=2) + "\n").encode("ascii")


def locked_text(path, expected):
    # Windows Git checkouts may expand LF to CRLF. Only bytes that canonicalize
    # to the pinned file enter the staged runtime or native compiler inputs.
    data = path.read_bytes().replace(b"\r\n", b"\n")
    check(digest(data) == expected, "Changed reviewed source input: " + str(path))
    return data


def read_inputs():
    manifest = locked_text(PROJECT / "build/live-web-inputs.json", INPUTS_SHA256)
    pins = json.loads(manifest)
    layouts = [p for p in (PROJECT / "service", PROJECT / "runtime/app") if p.is_dir()]
    check(len(layouts) == 1, "Provide the Appa-Source service or repository runtime/app source layout")
    replacements = {}
    for name, expected in pins["replacements"].items():
        replacements["app/" + name] = locked_text(layouts[0] / name, expected)
    for name, expected in pins["additions"].items():
        check(re.fullmatch(r"(?:[a-z_][a-z0-9_]*/)*[a-z_][a-z0-9_]*\.py", name) is not None,
              "Invalid added Python module path: " + name)
        check("app/" + name not in replacements, "Source listed as both added and replaced: " + name)
        replacements["app/" + name] = locked_text(layouts[0] / name, expected)
    ui_root = PROJECT / "ui" if layouts[0] == PROJECT / "service" else PROJECT / "runtime/ui"
    for name, expected in pins["ui_replacements"].items():
        replacements["ui/" + name] = locked_text(ui_root / name, expected)
    return pins, replacements


def stage_compiler(work, pins):
    compiler = work / "compiler"
    for name, expected in pins["compiler_inputs"].items():
        data = locked_text(PROJECT / name, expected)
        if name == "launcher/launcher.rc":
            for old, new, count in ((b"0,5,0,3", FILE_VERSION.replace(".", ",").encode(), 2),
                                     (b"0.5.0.3", FILE_VERSION.encode(), 1),
                                     (b"0.5.0-alpha.1+chromium.1", VERSION.encode(), 1)):
                check(data.count(old) == count, "Unexpected baseline Windows version resource")
                data = data.replace(old, new)
        if name == "launcher/launcher.manifest":
            old = b'<assemblyIdentity version="0.5.0.3"'
            check(data.count(old) == 1, "Unexpected baseline Windows assembly identity")
            data = data.replace(old, b'<assemblyIdentity version="' + FILE_VERSION.encode() + b'"')
        target = compiler / name
        target.parent.mkdir(exist_ok=True, parents=True)
        target.write_bytes(data)
    return compiler


def stage_runtime(windows, app, pins, replacements):
    original_rows = []
    replaced = set()
    additions = {"app/" + name for name in pins["additions"]}
    files = set()
    with windows.open("rb") as stream:
        check(hashlib.file_digest(stream, "sha256").hexdigest() == pins["input_archive_sha256"],
              "Select the original, unmodified Alpha 1 Windows ZIP")
        stream.seek(0)
        with ZipFile(stream) as archive:
            for entry in archive.infolist():
                name = entry.filename
                check(name not in files and not entry.is_dir(), "Unexpected or duplicate release member")
                files.add(name)
                if name in ("Appa/Appa.exe", "Appa/START-HERE.txt"):
                    continue
                check(name.startswith("Appa/runtime/"), "Unexpected release member: " + name)
                rel = name[len("Appa/runtime/"):]
                parts = PurePosixPath(rel)
                check(parts.as_posix() == rel and not parts.is_absolute() and ".." not in parts.parts
                      and "\\" not in rel and ":" not in rel, "Invalid member pathname")
                target = app / "runtime" / rel
                target.parent.mkdir(exist_ok=True, parents=True)
                original = hashlib.sha256()
                with archive.open(entry) as source, target.open("xb") as output:
                    while chunk := source.read(1024 * 1024):
                        original.update(chunk)
                        output.write(chunk)
                original_rows.append(dict(path=rel, size=target.stat().st_size, sha256=original.hexdigest()))
                if rel in replacements and rel not in additions:
                    check(original.hexdigest() != digest(replacements[rel]), "Unchanged replacement: " + rel)
                    target.write_bytes(replacements[rel])
                    replaced.add(rel)
            check(digest(archive.read("Appa/Appa.exe")) == pins["baseline_launcher_sha256"],
                  "Unexpected original launcher")
            guide = archive.read("Appa/START-HERE.txt")
    check(len(original_rows) == 343 and digest(rows_bytes(original_rows)) == pins["base_inventory_sha256"],
          "The original runtime does not match the handoff's complete inventory")
    check(replaced == replacements.keys() - additions, "The archive is missing a reviewed replacement")
    # Additions may only introduce pinned modules into existing runtime directories.
    # Check for names that Windows would treat as an existing file before writing.
    occupied = {row["path"].casefold() for row in original_rows}
    for rel in sorted(additions):
        target = app / "runtime" / rel
        check(rel.casefold() not in occupied and target.parent.is_dir(), "Invalid runtime addition: " + rel)
        occupied.add(rel.casefold())
        with target.open("xb") as new_file:
            new_file.write(replacements[rel])
    for old, new in ((b"0.5.0-alpha.1+chromium.1", VERSION.encode()), (b"0.5.0.3", FILE_VERSION.encode())):
        check(guide.count(old) == 1, "Unexpected baseline guide version")
        guide = guide.replace(old, new)
    old = b"Live domain checks also require the resolver to be reachable."
    check(guide.count(old) == 1, "Unexpected baseline guide description of domain checks")
    guide = guide.replace(old, b"If online domain protection cannot be reached, you can choose "
                          b"Open with local protection for this Appa session. This uses your system's DNS "
                          b"and Appa's local threat lists. Live domain filtering is unavailable during the outage. "
                          b"The website must still pass HTTPS certificate validation. To switch back, open "
                          b"the browser tools and choose Require online protection.")
    old = b"Appa checks website hostnames with Cloudflare's malware and phishing DNS resolver over HTTPS."
    check(guide.count(old) == 1, "Unexpected baseline resolver description")
    guide = guide.replace(old, old + b" If the domain check encounters a TLS error, Appa can retry "
                          b"that same HTTPS service using Windows certificate validation. If Windows "
                          b"also rejects the connection, Appa displays the reason when Windows provides one.")
    (app / "START-HERE.txt").write_bytes(guide)


def runtime_inventory(runtime):
    rows = []
    for path in sorted(runtime.rglob("*")):
        info = path.lstat()
        check(not path.is_symlink() and not (getattr(info, "st_file_attributes", 0) & 0x400),
              "Unexpected link in staged runtime")
        if path.is_dir():
            continue
        check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "Unexpected staged runtime file type")
        rows.append(dict(path=path.relative_to(runtime).as_posix(), size=info.st_size, sha256=file_digest(path)))
    return rows


def prepare_header(work, rows, inventory_hash):
    generated = work / "generated"
    generated.mkdir()
    lines = ["#pragma once",
             "struct RuntimeFile { const wchar_t* name; unsigned long long size; const char* sha256; };",
             f'inline constexpr wchar_t kRuntimeId[] = L"{inventory_hash}";',
             "inline constexpr RuntimeFile kRuntimeFiles[] = {"]
    for row in sorted(rows, key=lambda r: r["path"]):
        lines.append('    {L"%s", %dULL, "%s"},' % (row["path"], row["size"], row["sha256"]))
    (generated / "runtime_manifest.h").write_bytes(("\n".join(lines + ["};", ""])).encode("ascii"))
    return generated


def compile_msvc(compiler, generated, app):
    interpreter = Path(os.environ["SystemRoot"]) / "System32/cmd.exe"
    env = dict(os.environ, APPA_GENERATED=str(generated), APPA_CANDIDATE=str(app))
    subprocess.run(r'cmd.exe /d /v:off /c .\compile.cmd "%APPA_GENERATED%" "%APPA_CANDIDATE%"',
                   executable=str(interpreter), cwd=compiler / "build", env=env, check=True)


def compile_llvm(archive, compiler, generated, app):
    """Build with the upstream LLVM-MinGW UCRT release, using its complete SDK."""
    with archive.open("rb") as stream:
        check(hashlib.file_digest(stream, "sha256").hexdigest() == LLVM_ARCHIVE_SHA256,
              "Incorrect LLVM-MinGW toolchain archive")
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode="r|xz") as release:
            # The exact upstream archive is pinned above, including its internal SDK links.
            release.extractall(compiler.parent, filter="data")
    tool = compiler.parent / LLVM_ARCHIVE_ROOT / "bin"
    launcher = compiler / "launcher"
    res = generated / "launcher-res.o"
    # Give the resource compiler the SDK utilities (clang) from this same, verified release.
    env = dict(os.environ, PATH=str(tool) + os.pathsep + os.defpath)
    subprocess.run([tool / "x86_64-w64-mingw32-windres", "--codepage=65001",
                    "-I", app / "runtime/app/art", "-I", launcher, "-O", "coff",
                    "-i", "launcher.rc", "-o", res], cwd=launcher, env=env, check=True)
    subprocess.run([tool / "x86_64-w64-mingw32-clang++", "-std=c++17", "-O2", "-static",
                    "-fstack-protector-strong", "-mguard=cf", "-fcf-protection=full",
                    "-DUNICODE", "-D_UNICODE", "-D_WIN32_WINNT=0x0A00",
                    f"-ffile-prefix-map={compiler.parent}=AppaBuild", "-I", generated,
                    "-municode", "-mwindows", "-Wl,--dynamicbase,--high-entropy-va,--nxcompat,"
                    "--enable-reloc-section,--dependent-load-flag=0x800,--Xlink=/cetcompat,"
                    "--Xlink=/Brepro,-s", "launcher.cpp", "verified_runtime.cpp", res,
                    "-o", app / "Appa.exe", "-luser32", "-ladvapi32", "-lbcrypt", "-lshell32",
                    "-lole32", "-luuid"], cwd=launcher, env=env, check=True)


def validate_launcher(app, runtime_hash):
    data = (app / "Appa.exe").read_bytes()
    check(data[:2] == b"MZ" and len(data) >= 64, "The compiler did not produce a Windows executable")
    offset = struct.unpack_from("<I", data, 60)[0]
    check(data[offset:offset+6] == b"PE\0\0\x64\x86", "Launcher is not Windows x64")
    for label in (runtime_hash, VERSION, FILE_VERSION):
        check(label.encode("utf-16-le") in data, "The launcher does not contain the reviewed runtime and version")
    check(b'<assemblyIdentity version="' + FILE_VERSION.encode() + b'"' in data,
          "Unexpected launcher assembly identity")
    major, minor, build, revision = map(int, FILE_VERSION.split("."))
    upper, lower = (major << 16) | minor, (build << 16) | revision
    fixed_version = struct.pack("<6I", 0xfeef04bd, 0x10000, upper, lower, upper, lower)
    check(fixed_version in data, "Unexpected numeric launcher file or product version")
    return digest(data)


def create_archive(out, app, rows, launcher_hash):
    expected = {"Appa/runtime/" + row["path"]: row["sha256"] for row in rows}
    expected.update({"Appa/Appa.exe": launcher_hash, "Appa/START-HERE.txt": file_digest(app / "START-HERE.txt")})
    staged = {path.relative_to(out).as_posix() for path in app.rglob("*") if path.is_file()}
    check(staged == expected.keys(), "Unexpected files in the built application")
    archive_path = out / ARCHIVE_NAME
    with ZipFile(archive_path, "x", compression=ZIP_DEFLATED) as archive:
        for name in sorted(expected):
            path = out / name
            info = ZipInfo(name, (2026, 12, 3, 0, 0, 0))
            info.compress_type = ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            with path.open("rb") as source, archive.open(info, "w") as target:
                shutil.copyfileobj(source, target, 1024 * 1024)
    with ZipFile(archive_path) as archive:
        check(archive.namelist() == sorted(expected), "Packaged ZIP file list mismatch")
        for name, wanted in expected.items():
            with archive.open(name) as stream:
                check(hashlib.file_digest(stream, "sha256").hexdigest() == wanted,
                      "Packaged ZIP bytes differ from the staged release: " + name)
    return file_digest(archive_path)


def run(windows, target, llvm_archive=None):
    pins, replacements = read_inputs()
    if llvm_archive is not None:
        check(target is not None and sys.platform == "linux" and platform.machine() == "x86_64",
              "--llvm-archive requires a Linux x64 build with --out")
    if target is not None:
        check(os.name == "nt" or llvm_archive is not None,
              "Use Windows x64 with Visual Studio C++, or specify --llvm-archive on Linux x64")
        check(not target.exists(), "Choose a fresh output directory")
        target.parent.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(prefix="appa-repair-", dir=target.parent if target else None) as temp:
        work = Path(temp)
        out = work / "release"
        app = out / "Appa"
        compiler = stage_compiler(work, pins)
        stage_runtime(windows, app, pins, replacements)
        rows = runtime_inventory(app / "runtime")
        inventory = rows_bytes(rows)
        runtime_hash = digest(inventory)
        check(runtime_hash == pins["runtime_sha256"], "Staged runtime does not match the reviewed repair inventory")
        generated = prepare_header(work, rows, runtime_hash)
        if target is None:
            print(f"Verified {len(rows)} runtime files and launcher compiler inputs. Runtime SHA-256 {runtime_hash}")
            return
        if llvm_archive is None:
            compile_msvc(compiler, generated, app)
        else:
            compile_llvm(llvm_archive, compiler, generated, app)
        launcher_hash = validate_launcher(app, runtime_hash)
        archive_hash = create_archive(out, app, rows, launcher_hash)
        (out / "runtime-inventory.json").write_bytes(inventory)
        receipt = dict(build=VERSION, file_version=FILE_VERSION, chromium="158.0.8127.108",
                       files=len(rows), runtime_sha256=runtime_hash, launcher_sha256=launcher_hash,
                       archive_sha256=archive_hash, input_archive_sha256=pins["input_archive_sha256"],
                       source_commit=pins["source_commit"], publisher_signature="unsigned",
                       compiler="LLVM-MinGW 20261202 UCRT" if llvm_archive else "MSVC x64")
        if llvm_archive:
            receipt["toolchain_archive_sha256"] = LLVM_ARCHIVE_SHA256
        (out / "build.json").write_bytes((json.dumps(receipt, indent=2) + "\n").encode("ascii"))
        (out / "SHA256SUMS.txt").write_bytes(f"{archive_hash}  {ARCHIVE_NAME}\n".encode("ascii"))
        out.rename(target)
    print(target / ARCHIVE_NAME)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("windows", type=Path, help="Original unsigned Alpha 1 Windows ZIP")
    parser.add_argument("--llvm-archive", type=Path,
                        help=f"Build on Linux x64 with upstream {LLVM_ARCHIVE_ROOT}.tar.xz")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--check", action="store_true", help="Verify the entire staged runtime without compiling")
    action.add_argument("--out", type=Path, help="New directory for the Windows executable, ZIP and receipt")
    args = parser.parse_args()
    if sys.version_info < (3, 12):
        parser.error("Python 3.12 or newer is required")
    try:
        run(args.windows.resolve(strict=True), args.out.resolve() if args.out else None,
            args.llvm_archive.resolve(strict=True) if args.llvm_archive else None)
    except (ValueError, OSError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(1, "Appa Windows repair: " + str(error) + "\n")
