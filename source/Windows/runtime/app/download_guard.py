"""Scan a private download, then atomically publish the checked file on NTFS.

The trusted Electron main process supplies one small JSON request on stdin.
The bundled isolated Python interpreter runs this ASAR-integrity-checked code.
"""
import ctypes as C
from ctypes import wintypes as W
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from uuid import UUID


MAX_BYTES = 128 * 1024 * 1024
SYSTEM32 = 0x800
FILE_READ_ATTRIBUTES = 0x80
GENERIC_READ = 0x80000000
FILE_SHARE_READ = 1
FILE_SHARE_WRITE = 2
OPEN_EXISTING = 3
OPEN_REPARSE_POINT = 0x00200000
BACKUP_SEMANTICS = 0x02000000
CREATE_NO_WINDOW = 0x08000000
kernel = C.WinDLL("kernel32.dll", use_last_error=True, winmode=SYSTEM32)
kernel.CreateFileW.argtypes = (W.LPCWSTR, W.DWORD, W.DWORD, W.LPVOID, W.DWORD, W.DWORD, W.HANDLE)
kernel.CreateFileW.restype = W.HANDLE
kernel.CloseHandle.argtypes = (W.HANDLE,)


class ScanUncleared(Exception):
    """Defender reported a detection or could not complete its scan."""


class ScanUnavailable(Exception):
    """A protected Windows scanner could not be reached."""


@contextmanager
def locked(path, directory=False):
    access = FILE_READ_ATTRIBUTES if directory else GENERIC_READ
    sharing = FILE_SHARE_READ | FILE_SHARE_WRITE if directory else FILE_SHARE_READ
    flags = OPEN_REPARSE_POINT | (BACKUP_SEMANTICS if directory else 0)
    handle = kernel.CreateFileW(str(path), access, sharing, None, OPEN_EXISTING, flags, None)
    if handle == W.HANDLE(-1).value:
        raise C.WinError(C.get_last_error())
    try:
        info = path.lstat()
        if info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT or directory != stat.S_ISDIR(info.st_mode):
            raise ValueError("Unexpected file type")
        yield info
    finally:
        kernel.CloseHandle(handle)


def known_folder(identifier):
    shell = C.WinDLL("shell32.dll", winmode=SYSTEM32)
    ole = C.WinDLL("ole32.dll", winmode=SYSTEM32)
    shell.SHGetKnownFolderPath.argtypes = (W.LPVOID, W.DWORD, W.HANDLE, C.POINTER(W.LPVOID))
    ole.CoTaskMemFree.argtypes = (W.LPVOID,)
    folder_id = C.create_string_buffer(UUID(identifier).bytes_le)
    address = W.LPVOID()
    if shell.SHGetKnownFolderPath(folder_id, 0, None, C.byref(address)) != 0:
        raise ScanUnavailable()
    try:
        return Path(C.wstring_at(address))
    finally:
        ole.CoTaskMemFree(address)


def protected_scanner():
    # Use Windows' x64 Program Files known folder, independent of environment
    # variables, working directory, PATH and user-writable download metadata.
    scanner = known_folder("6D809377-6AF0-444B-8957-A3773F02200E") / "Windows Defender" / "MpCmdRun.exe"
    sfc = C.WinDLL("sfc.dll", winmode=SYSTEM32)
    sfc.SfcIsFileProtected.argtypes = (W.HANDLE, W.LPCWSTR)
    if not sfc.SfcIsFileProtected(None, str(scanner)):
        raise ScanUnavailable()
    return scanner


def defender_running():
    adv = C.WinDLL("advapi32.dll", use_last_error=True, winmode=SYSTEM32)
    adv.OpenSCManagerW.argtypes = (W.LPCWSTR, W.LPCWSTR, W.DWORD)
    adv.OpenSCManagerW.restype = W.HANDLE
    adv.OpenServiceW.argtypes = (W.HANDLE, W.LPCWSTR, W.DWORD)
    adv.OpenServiceW.restype = W.HANDLE
    adv.QueryServiceStatus.argtypes = (W.HANDLE, W.LPVOID)
    adv.CloseServiceHandle.argtypes = (W.HANDLE,)
    # WinDefend is the protected Defender Antivirus Service. Only query rights
    # are requested. The scan's exit status remains the final decision.
    with ExitStack() as handles:
        manager = adv.OpenSCManagerW(None, None, 1)  # SC_MANAGER_CONNECT
        if not manager:
            return False
        handles.callback(adv.CloseServiceHandle, manager)
        service = adv.OpenServiceW(manager, "WinDefend", 4)  # SERVICE_QUERY_STATUS
        if not service:
            return False
        handles.callback(adv.CloseServiceHandle, service)
        status = (W.DWORD * 7)()  # SERVICE_STATUS, dwCurrentState at index 1
        return bool(adv.QueryServiceStatus(service, status)) and status[1] == 4  # SERVICE_RUNNING


def defender_scan(staged):
    try:
        if not defender_running():
            raise ScanUnavailable()
        # The launcher deliberately supplies a minimal child environment.
        # Known-folder expansion for ProgramData can use %SystemDrive%.
        # Recreate this process-local value from Windows itself.
        windows = C.create_unicode_buffer(32768)
        length = kernel.GetSystemWindowsDirectoryW(windows, len(windows))
        if not 0 < length < len(windows):
            raise ScanUnavailable()
        os.environ["SystemDrive"] = Path(windows.value).drive
        scanner = protected_scanner()
        with locked(scanner):
            program_data = str(known_folder("62AB5D82-FDC1-4DC3-A9DD-070D1D495D97"))
            environment = dict(os.environ, ProgramFiles=str(scanner.parent.parent),
                               ProgramData=program_data, ALLUSERSPROFILE=program_data)
            # DisableRemediation makes the custom scan ignore file exclusions,
            # examine archives, and leave detection handling to this caller.
            # Only code 0 clears the file. Code 2 covers both detections and
            # scan errors. Do not parse localized output or claim certainty.
            result = subprocess.run([str(scanner), "-Scan", "-ScanType", "3", "-File",
                                     str(staged), "-DisableRemediation"],
                                    cwd=scanner.parent, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    creationflags=CREATE_NO_WINDOW, timeout=90, check=False, env=environment)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ScanUnavailable() from error
    if result.returncode != 0:
        raise ScanUncleared()


def publish(staged, target, origin, limit, scan=defender_scan):
    staged, target = Path(staged), Path(target)
    if (not staged.is_absolute() or not target.is_absolute() or staged.drive.lower() != target.drive.lower()
            or len(target.drive) != 2 or not target.drive[0].isalpha() or target.drive[1] != ":"
            or any(part == ".." or ":" in part for p in (staged, target) for part in p.parts[1:])
            or type(limit) is not int or not 0 <= limit <= MAX_BYTES):
        raise ValueError("Unexpected download paths or limit")
    if (not isinstance(origin, str) or not origin.startswith("https://")
            or any(c in origin[8:] for c in "/?#@\\") or not origin.isascii()
            or any(ord(c) <= 32 or ord(c) >= 127 for c in origin)):
        raise ValueError("Unexpected origin")
    # Pin all parent directory components against replacement, including the
    # target directory. OPEN_REPARSE_POINT lets us reject links explicitly.
    with ExitStack() as locks:
        directories = set(staged.parents) | set(target.parents)
        for directory in sorted(directories, key=lambda p: (len(p.parts), str(p))):
            locks.enter_context(locked(directory, directory=True))
        info = locks.enter_context(locked(staged))
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
            raise ValueError("Unexpected staged file")
        mark = ("[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=" + origin + "/\r\n").encode("ascii")
        zone = Path(str(staged) + ":Zone.Identifier")
        zone.write_bytes(mark)
        if zone.read_bytes() != mark:
            raise OSError("Internet zone could not be verified")
        scan(staged)
        # Keep deny-write, deny-delete handles throughout the scan and link.
        # On NTFS link() creates a new name for this same file and zone stream.
        # A target that already exists always causes this operation to fail.
        os.link(staged, target)


def main():
    # The launcher normally uses UTF-8 mode. Binary stdin also avoids locale
    # and Windows text-mode translation of Unicode paths from the JS caller.
    raw = sys.stdin.buffer.read(16385)
    if len(raw) > 16384:
        return 3
    try:
        req = json.loads(raw.decode("utf-8"))
        if not isinstance(req, dict) or set(req) != {"staged", "target", "origin", "limit"}:
            return 3
        publish(req["staged"], req["target"], req["origin"], req["limit"])
    except ScanUncleared:
        return 7
    except ScanUnavailable:
        return 8
    except OSError as error:
        # ERROR_VIRUS_INFECTED / ERROR_VIRUS_DELETED can be reported when the
        # realtime filter acts before the explicit custom scan can start.
        if getattr(error, "winerror", None) in (225, 226):
            return 7
        return 3
    except (ValueError, TypeError):
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
