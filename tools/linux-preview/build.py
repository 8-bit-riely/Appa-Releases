"""Build the deterministic updater from the Linux runtime sources in this checkout."""
import importlib.util
from pathlib import Path
from zipfile import ZipFile, ZipInfo, ZIP_STORED

here = Path(__file__).resolve().parent
runtime = here.parents[1] / "source/Linux/source/release-files"
spec = importlib.util.spec_from_file_location("linux_updater", here / "update_linux.py")
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)
target = here / "Appa-Linux-Network-Preview.pyz"
entries = {"__main__.py": (here / "update_linux.py").read_bytes()}
for name, expected in app.REPLACEMENTS.items():
    data = (runtime / name).read_bytes()
    if app.sha(data) != expected:
        raise SystemExit(f"Source does not match the approved preview: {name}")
    entries["updates/" + name] = data
with target.open("wb") as out:
    out.write(b"#!/usr/bin/env python3\n")
    with ZipFile(out, "w", compression=ZIP_STORED) as archive:
        for name, data in sorted(entries.items()):
            entry = ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, data)
print(app.sha(target.read_bytes()), target.name)
