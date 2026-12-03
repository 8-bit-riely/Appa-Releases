"""Windows file selection and checked publication for the native browser."""
import ctypes as C
from ctypes import wintypes as W
from contextlib import ExitStack
from pathlib import Path
import os
import re
import unicodedata
import uuid

from download_guard import known_folder, locked, publish, ScanUnavailable, ScanUncleared

LIMIT = 128 * 1024**2
SHELL = re.compile(r"(?i)^(con|prn|aux|nul|conin\$|conout\$|com[0-9¹²³]|lpt[0-9¹²³])(?:\.|$)")
WIN_DLL = {"winmode":0x800}
PROGRAM = frozenset("exe com msi msp msix msixbundle appx appxbundle appinstaller scr cpl bat cmd ps1 ps1xml vbs vbe js jse wsf wsh hta reg jar chm pif".split())
DOCUMENT = frozenset("pdf txt csv rtf doc docx xls xlsx ppt pptx jpg jpeg png gif webp mp3 mp4 zip".split())


def safe_name(name):
    return (isinstance(name,str) and 0<len(name)<=180 and len(name.encode("utf-16-le",errors="surrogatepass"))<=360
            and not name[0].isspace() and not name[-1].isspace() and name==name.strip(" .")
            and not SHELL.match(name.partition(".")[0].rstrip(" "))
            and not any(ord(c)<32 or 127<=ord(c)<=159 or unicodedata.category(c)=="Cs" or c in '<>:"/\\|?*\u2028\u2029\u061c\u200e\u200f'
                        or unicodedata.bidirectional(c) in {"LRE","RLE","LRO","RLO","PDF","RLI","LRI","FSI","PDI"} for c in name))


def suggested(name):
    if not safe_name(name):
        return "download.bin"
    stem,ext=os.path.splitext(name)
    if any(c in name for c in "\u200b\u2060\ufeff"):
        return "download.bin"
    # Preserve normal installers. Give a misleading document/program pair
    # an inert default while keeping the real extension visible in the picker.
    prior=unicodedata.normalize("NFKC",stem).rstrip().rpartition(".")[2].casefold()
    if ext[1:].casefold() in PROGRAM and prior in DOCUMENT:
        clean=name+".download"
        return clean if safe_name(clean) else "download.bin"
    if ext.lower() in {".lnk",".scf",".url",".local"} or ext.startswith(".{") or name.lower() in {"desktop.ini","autorun.inf"}:
        clean=stem+".download"
        return clean if safe_name(clean) else "download.bin"
    return name


def picker_title(host, filename):
    name=suggested(filename)
    if name!=filename:
        return "File type unclear. Check the name before saving from "+host
    ext=os.path.splitext(name)[1][1:].lower()
    if ext in PROGRAM:
        return "Can run code (."+ext+"). Save only if you trust "+host
    return "Save a new file from "+host


class InactiveWindow(ValueError):
    pass


class FileDialog(C.Structure):
    _fields_ = [
        ("lStructSize",W.DWORD),("hwndOwner",W.HWND),("hInstance",W.HINSTANCE),("lpstrFilter",W.LPCWSTR),
        ("lpstrCustomFilter",W.LPWSTR),("nMaxCustFilter",W.DWORD),("nFilterIndex",W.DWORD),("lpstrFile",W.LPWSTR),
        ("nMaxFile",W.DWORD),("lpstrFileTitle",W.LPWSTR),("nMaxFileTitle",W.DWORD),("lpstrInitialDir",W.LPCWSTR),
        ("lpstrTitle",W.LPCWSTR),("Flags",W.DWORD),("nFileOffset",W.WORD),("nFileExtension",W.WORD),
        ("lpstrDefExt",W.LPCWSTR),("lCustData",W.LPARAM),("lpfnHook",C.c_void_p),("lpTemplateName",W.LPCWSTR),
        ("pvReserved",C.c_void_p),("dwReserved",W.DWORD),("FlagsEx",W.DWORD)]


def choose_download(owner, profile, host, filename):
    user=C.WinDLL("user32",**WIN_DLL)
    user.GetForegroundWindow.restype=W.HWND
    if user.GetForegroundWindow()!=owner:
        raise InactiveWindow("Choose a link in the active browser")
    comdlg=C.WinDLL("comdlg32",**WIN_DLL)
    picker=comdlg.GetSaveFileNameW
    picker.argtypes=[C.POINTER(FileDialog)]
    picker.restype=W.BOOL
    name=C.create_unicode_buffer(suggested(filename),512)
    args=FileDialog()
    args.lStructSize=C.sizeof(args)
    args.hwndOwner=owner
    args.lpstrFile=C.cast(name,W.LPWSTR)
    args.nMaxFile=len(name)
    args.lpstrTitle=picker_title(host,filename)
    args.Flags=0x80000|0x800|0x8|0x10000000|0x00100000  # Explorer, valid path, keep cwd, no recent items, literal shortcuts
    try:
        downloads=known_folder("374DE290-123F-4565-9164-39C4925E467B")
        if downloads.is_dir():
            args.lpstrInitialDir=str(downloads)
    except OSError:
        pass
    if not picker(C.byref(args)):
        return None
    dest=Path(name.value)
    if (not dest.is_absolute() or dest.drive.lower()!=profile.drive.lower() or len(str(dest))>240
            or not all(safe_name(part) for part in dest.parts[1:]) or os.path.lexists(dest)):
        raise ValueError("Choose a new filename on your profile drive")
    return dest


def stage_name(profile,target):
    return profile / ("download-"+str(uuid.uuid4())+".partial"+target.suffix)


def discard_stage(stage):
    # A cleanup after a refused or interrupted scan must never traverse a
    # substituted junction. Lock each parent without following reparse points.
    try:
        with ExitStack() as handles:
            for directory in reversed(stage.parents):
                handles.enter_context(locked(directory,directory=True))
            stage.unlink(missing_ok=True)
    except (ValueError,OSError):
        pass


def checked_save(stage,target,origin):
    try:
        publish(str(stage),str(target),origin,LIMIT)
        return "Saved "+target.name+"."
    except ScanUnavailable:
        return "Download withheld. Windows antivirus scanning is unavailable."
    except ScanUncleared:
        return "Download withheld. Microsoft Defender did not clear the file."
    except (ValueError,OSError):
        return "Download withheld. The file could not be verified and saved."
    finally:
        discard_stage(stage)


def copy_address(owner, text):
    user=C.WinDLL("user32",**WIN_DLL)
    kernel=C.WinDLL("kernel32",**WIN_DLL)
    kernel.GlobalAlloc.argtypes=[W.UINT,C.c_size_t]
    kernel.GlobalAlloc.restype=W.HGLOBAL
    kernel.GlobalLock.argtypes=[W.HGLOBAL]
    kernel.GlobalLock.restype=C.c_void_p
    kernel.GlobalUnlock.argtypes=[W.HGLOBAL]
    kernel.GlobalFree.argtypes=[W.HGLOBAL]
    user.SetClipboardData.argtypes=[W.UINT,W.HANDLE]
    user.SetClipboardData.restype=W.HANDLE
    user.OpenClipboard.argtypes=[W.HWND]
    data=(text+"\0").encode("utf-16-le")
    mem=kernel.GlobalAlloc(2,len(data))
    if not mem:
        return False
    try:
        addr=kernel.GlobalLock(mem)
        if not addr:
            return False
        C.memmove(addr,data,len(data))
        kernel.GlobalUnlock(mem)
        if not user.OpenClipboard(owner):
            return False
        try:
            if user.EmptyClipboard() and user.SetClipboardData(13,mem):
                mem=None
                return True
        finally:
            user.CloseClipboard()
    finally:
        if mem:
            kernel.GlobalFree(mem)
    return False
