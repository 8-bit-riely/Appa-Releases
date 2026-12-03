"""Use the Windows ICU implementation of UTS #46 for browser and feed hostnames."""
import atexit
import ctypes as C
from functools import lru_cache


class _IdnaInfo(C.Structure):
    _fields_ = [("size",C.c_int16),("transitional",C.c_uint8),("reserved",C.c_uint8),
                ("errors",C.c_uint32),("reserved2",C.c_int32),("reserved3",C.c_int32)]


@lru_cache(maxsize=1)
def _idna():
    # The combined ICU DLL ships in System32 on Windows 10 1903 and later.
    # Nontransitional UTS #46 keeps the browser and DNS on the same domain.
    lib=C.WinDLL("icu.dll",winmode=0x800)
    lib.uidna_openUTS46.argtypes=[C.c_uint32,C.POINTER(C.c_int32)]
    lib.uidna_openUTS46.restype=C.c_void_p
    lib.uidna_nameToASCII_UTF8.argtypes=[C.c_void_p,C.c_char_p,C.c_int32,C.c_char_p,C.c_int32,
                                          C.POINTER(_IdnaInfo),C.POINTER(C.c_int32)]
    lib.uidna_nameToASCII_UTF8.restype=C.c_int32
    lib.uidna_close.argtypes=[C.c_void_p]
    lib.uidna_close.restype=None
    err=C.c_int32()
    converter=lib.uidna_openUTS46(2|4|8|16,C.byref(err)) # STD3, bidi, joiner, nontransitional ASCII.
    if not converter or err.value>0:
        raise ValueError("IDN normalization unavailable")
    atexit.register(lib.uidna_close,converter)
    return lib,converter


def ascii_host(host):
    if host.isascii() and not any(label.startswith("xn--") for label in host.split(".")):
        return host
    lib,converter=_idna()
    raw=host.encode("utf-8")
    buf=C.create_string_buffer(256)
    info=_IdnaInfo(size=C.sizeof(_IdnaInfo))
    err=C.c_int32()
    n=lib.uidna_nameToASCII_UTF8(converter,raw,len(raw),buf,len(buf),C.byref(info),C.byref(err))
    if err.value>0 or info.errors or not 0<n<256:
        raise ValueError("Invalid international hostname")
    return buf.raw[:n].decode("ascii").lower()
