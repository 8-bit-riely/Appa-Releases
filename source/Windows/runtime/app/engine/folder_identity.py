"""Open an owner-selected directory and compare the filesystem object's identity."""
from contextlib import ExitStack, contextmanager
import ctypes
import errno
from functools import lru_cache
import hashlib
import os
from pathlib import Path
import sys


class FolderUnavailable(ValueError):
    pass


class _StatxTimestamp(ctypes.Structure):
    _fields_ = [("seconds", ctypes.c_int64), ("nanos", ctypes.c_uint32),
                ("reserved", ctypes.c_int32)]


class _Statx(ctypes.Structure):
    # Linux's fixed-size statx ABI. stx_atime and stx_btime start at offsets 64 and 80.
    _fields_ = [("mask", ctypes.c_uint32), ("prefix", ctypes.c_byte * 60),
                ("atime", _StatxTimestamp), ("birth", _StatxTimestamp), ("tail", ctypes.c_byte * 160)]


_statx = getattr(ctypes.CDLL(None, use_errno=True), "statx", None) if sys.platform.startswith("linux") else None
if _statx is not None:
    _statx.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_uint32, ctypes.POINTER(_Statx))
    _statx.restype = ctypes.c_int


def _linux_birth(fd):
    # AT_EMPTY_PATH asks the kernel about this open file description.
    result = _Statx()
    if _statx is None:
        raise FolderUnavailable("The system cannot verify the selected folder's creation identity")
    while _statx(fd, b"", 0x1000, 0x800, ctypes.byref(result)):
        error = ctypes.get_errno()
        if error != errno.EINTR:
            raise OSError(error, "The selected folder identity is unavailable")
    if not result.mask & 0x800:
        raise FolderUnavailable("The filesystem cannot verify the selected folder's creation identity")
    return result.birth.seconds * 1_000_000_000 + result.birth.nanos


def _posix_identity(fd):
    info = os.fstat(fd)
    birth = getattr(info, "st_birthtime_ns", None)
    if birth is None:
        birth = (_linux_birth(fd) if sys.platform.startswith("linux") else
                 getattr(info, "st_birthtime", None))
    if not info.st_ino or not birth:
        raise FolderUnavailable("The filesystem cannot verify the selected folder identity")
    filesystem = getattr(os.fstatvfs(fd), "f_fsid", None)
    if not filesystem:
        raise FolderUnavailable("The filesystem cannot verify the selected volume identity")
    return f"posix/{info.st_dev}:{filesystem}/{info.st_ino}/{birth}"


@lru_cache(maxsize=1)
def _windows_api():
    from ctypes import wintypes
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)

    class Info(ctypes.Structure):
        _fields_ = [("attributes", wintypes.DWORD), ("creation", wintypes.FILETIME),
                    ("access", wintypes.FILETIME), ("write", wintypes.FILETIME),
                    ("rest", wintypes.DWORD * 6)]

    class FileId(ctypes.Structure):
        _fields_ = [("volume", ctypes.c_uint64), ("id", ctypes.c_ubyte * 16)]

    kernel.CreateFileW.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                                    wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel.CloseHandle.restype = wintypes.BOOL
    kernel.GetFileInformationByHandle.argtypes = (wintypes.HANDLE, ctypes.POINTER(Info))
    kernel.GetFileInformationByHandle.restype = wintypes.BOOL
    kernel.GetFileInformationByHandleEx.argtypes = (wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD)
    kernel.GetFileInformationByHandleEx.restype = wintypes.BOOL
    return kernel, Info, FileId


def _windows_open(stack, path, *, folder):
    kernel, Info, _ = _windows_api()
    # FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES participates in share checking.
    # Deny write and delete sharing while traversing, including reparse changes.
    access = 0x81 if folder else 0x80000000  # GENERIC_READ for the final file
    flags = 0x00200000 | (0x02000000 if folder else 0)  # OPEN_REPARSE_POINT, BACKUP_SEMANTICS
    handle = kernel.CreateFileW(str(path), access, 1, None, 3, flags, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    stack.callback(kernel.CloseHandle, handle)
    info = Info()
    if not kernel.GetFileInformationByHandle(handle, ctypes.byref(info)):
        raise ctypes.WinError(ctypes.get_last_error())
    if bool(info.attributes & 0x10) != folder or info.attributes & 0x400:
        raise FolderUnavailable("The selected resource contains a link or is unavailable")
    return handle, info


def _windows_dir(stack, path, *, identity=False):
    handle, info = _windows_open(stack, path, folder=True)
    if identity:
        kernel, _, FileId = _windows_api()
        obj = FileId()
        if not kernel.GetFileInformationByHandleEx(handle, 18, ctypes.byref(obj), ctypes.sizeof(obj)):
            raise ctypes.WinError(ctypes.get_last_error())
        birth = (info.creation.dwHighDateTime << 32) | info.creation.dwLowDateTime
        if not obj.volume or not any(obj.id) or not birth:
            raise FolderUnavailable("The filesystem cannot verify the selected folder identity")
        return f"windows/{obj.volume}/{bytes(obj.id).hex()}/{birth}"


def windows_file_descriptor(path):
    import msvcrt
    with ExitStack() as cleanup:
        handle, _ = _windows_open(cleanup, path, folder=False)
        descriptor = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY | os.O_NOINHERIT)
        # The CRT descriptor now owns the same verified handle.
        cleanup.pop_all()
        return descriptor


@contextmanager
def directory(root, expected=None, relative=()):
    """Yield a verified directory fd (POSIX) or rename-locked path (Windows)."""
    root = Path(root)
    if not root.is_absolute() or ".." in root.parts or any(
            not p or p in (".", "..") or Path(p).name != p for p in relative):
        raise FolderUnavailable("The selected private folder is unavailable")
    with ExitStack() as stack:
        if os.name == "posix" and os.open in os.supports_dir_fd:
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            current = os.open(root.anchor, flags)
            stack.callback(os.close, current)
            for part in root.parts[1:]:
                current = os.open(part, flags, dir_fd=current)
                stack.callback(os.close, current)
            identity = _posix_identity(current)
        elif os.name == "nt":
            current = Path(root.anchor)
            identity = _windows_dir(stack, current, identity=current == root)
            for part in root.parts[1:]:
                current /= part
                identity = _windows_dir(stack, current, identity=current == root)
        else:
            raise FolderUnavailable("Verified private folders are unavailable on this platform")
        if expected is not None and identity != expected:
            raise FolderUnavailable("The selected private folder has changed; reselect it and authorize access again")
        for part in relative:
            if os.name == "nt":
                current /= part
                _windows_dir(stack, current)
            else:
                current = os.open(part, flags, dir_fd=current)
                stack.callback(os.close, current)
        yield current, identity


def capture(root):
    try:
        with directory(root) as (_fd, identity):
            return identity
    except (OSError, FolderUnavailable):
        return ""


def index_id(connector, root, identity):
    if not identity:
        raise FolderUnavailable("The selected private folder identity is unavailable")
    return hashlib.sha256(("\0".join(("folder-v2", connector, str(root), identity))).encode()).hexdigest()
