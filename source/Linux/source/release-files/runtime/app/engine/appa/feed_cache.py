"""Bounded, checksummed snapshots stored in Appa's private state directory."""
from hashlib import sha256
import os
from pathlib import Path
import stat
import struct
import tempfile


def check_change(old_stamp, old, stamp, new, *, packed=False):
    """Reject abrupt changes between nearby reports, including equal-size swaps.

    After a long gap the old population is no longer a useful baseline.
    This consistency check cannot authenticate an upstream report.
    """
    if stamp < old_stamp:
        raise ValueError("Feed rollback")
    if not old or stamp - old_stamp > 48 * 3600:
        return
    if packed:
        # Both snapshots contain sorted unique SHA-256 keys. Merge in constant space.
        i = j = common = 0
        while i < len(old) and j < len(new):
            a, b = old[i:i+32], new[j:j+32]
            if a <= b:
                i += 32
            if a >= b:
                j += 32
            if a == b:
                common += 1
        before, after = len(old)//32, len(new)//32
    else:
        before, after = len(old), len(new)
        common = sum(entry in new for entry in old)
    if 2 * (before - common) > before or 2 * (after - common) > before:
        raise ValueError("Unusually large feed change")


def encode_snapshot(magic, version, payload):
    data = struct.pack(">Q", version) + payload
    return magic + sha256(data).digest() + data


def read_snapshot(file, magic, limit):
    info = file.lstat()
    if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError("Invalid feed file type")
    header_size = len(magic) + 32
    with file.open("rb") as stream:
        encoded = stream.read(header_size + 8 + limit + 1)
    data = encoded[header_size:]
    if (not encoded.startswith(magic) or not 8 <= len(data) <= 8 + limit
            or sha256(data).digest() != encoded[len(magic):header_size]):
        raise ValueError("Invalid feed snapshot")
    return struct.unpack_from(">Q", data)[0], data[8:]


def atomic_write(target, data):
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(dir=target.parent, prefix="feed-", delete=False) as f:
            tmp = Path(f.name)
            f.write(data)
        os.replace(tmp, target)
    finally:
        if tmp:
            tmp.unlink(missing_ok=True)
