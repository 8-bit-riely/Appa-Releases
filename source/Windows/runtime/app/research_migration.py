"""One-time transfer of the previous dedicated Research storage into its new CEF profile."""
from contextlib import ExitStack
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile

from download_guard import locked


ORIGIN = "https_research.appa.invalid_0"
LEVEL_FILE = re.compile(r"CURRENT|MANIFEST-[0-9]+|[0-9]+\.(?:ldb|sst|log)|IDENTITY")
SQLITE_FILE = re.compile(r"(?:[A-Z2-7]{52}|Empty)(?:-wal|-journal)?", re.IGNORECASE)
HEX = re.compile(r"[a-fA-F0-9]{1,16}")
WARN = "Appa could not carry over the previous Research library. The original is still saved."


def migrate_research(state, cef_root):
    """The launcher has exclusive ownership of the saved profile before this call."""
    legacy, new = state / "research-browser", cef_root / "Research"
    if not os.path.lexists(legacy) or os.path.lexists(new):
        return ""
    copied = 0
    size = 0

    def transfer(source, out):
        nonlocal copied, size
        with locked(source) as info:
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("Unexpected legacy storage file")
            if size + info.st_size > 256 * 1024**2 or copied >= 8192:
                raise ValueError("Legacy storage exceeds the copy budget")
            out.parent.mkdir(parents=True, exist_ok=True)
            with source.open("rb") as src, out.open("xb") as dst:
                shutil.copyfileobj(src, dst, 128 * 1024)
            if out.stat().st_size != info.st_size:
                raise OSError("Incomplete storage copy")
            size += info.st_size
            copied += 1

    def leveldb(source, out):
        if not os.path.lexists(source):
            return
        with locked(source, directory=True):
            marker = source / "CURRENT"
            if not os.path.lexists(marker):
                return
            with locked(marker) as info:
                if info.st_size > 80:
                    raise ValueError("Invalid LevelDB CURRENT")
                manifest = marker.read_bytes().decode("ascii").strip()
            if not re.fullmatch(r"MANIFEST-[0-9]+", manifest) or not (source / manifest).is_file():
                raise ValueError("Incomplete LevelDB manifest")
            for file in source.iterdir():
                if LEVEL_FILE.fullmatch(file.name):
                    transfer(file, out / file.name)

    def blobs(source, out, depth=0):
        with locked(source, directory=True):
            for child in source.iterdir():
                if not HEX.fullmatch(child.name):
                    continue
                if depth < 2:
                    blobs(child, out / child.name, depth+1)
                else:
                    transfer(child, out / child.name)

    try:
        with ExitStack() as locks:
            for directory in (state, legacy, cef_root):
                locks.enter_context(locked(directory, directory=True))
                if directory.resolve() != directory:
                    raise ValueError("Unexpected profile location")
            # Stage on the same volume and publish only after the complete copy.
            with tempfile.TemporaryDirectory(dir=cef_root, prefix="research-migration-") as temp:
                out = Path(temp) / "Research"
                area = legacy / "Local Storage"
                if os.path.lexists(area):
                    with locked(area, directory=True):
                        leveldb(area / "leveldb", out / "Local Storage/leveldb")
                # Chromium can also use SQLite for local storage. A checkpoint
                # may still require its WAL or rollback journal. SHM is rebuilt.
                if os.path.lexists(legacy / "LocalStorage"):
                    for name in ("LocalStorage", "LocalStorage-wal", "LocalStorage-journal"):
                        if os.path.lexists(legacy / name):
                            transfer(legacy / name, out / name)
                idx = legacy / "IndexedDB"
                if os.path.lexists(idx):
                    with locked(idx, directory=True):
                        name = ORIGIN + ".indexeddb.leveldb"
                        leveldb(idx / name, out / "IndexedDB" / name)
                        name = ORIGIN + ".indexeddb.blob"
                        if os.path.lexists(idx / name):
                            blobs(idx / name, out / "IndexedDB" / name)
                        if os.path.lexists(idx / ORIGIN):
                            with locked(idx / ORIGIN, directory=True):
                                for file in (idx / ORIGIN).iterdir():
                                    if SQLITE_FILE.fullmatch(file.name):
                                        transfer(file, out / "IndexedDB" / ORIGIN / file.name)
                if copied:
                    # Windows rename refuses an existing destination directory.
                    out.rename(new)
        return ""
    except (OSError, ValueError, UnicodeError):
        return WARN
