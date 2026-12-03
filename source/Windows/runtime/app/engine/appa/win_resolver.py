"""Windows system-trusted HTTPS for Appa's single protective DNS endpoint."""
import ctypes as C
from contextlib import ExitStack
from functools import lru_cache
import ipaddress
import itertools
import os
import re
import sys
import threading
import time

from .threat_dns import MAX_BODY, PROVIDER, domain

DWORD = C.c_uint32
HANDLE = C.c_void_p
WIDE = C.c_wchar_p
PDWORD = C.POINTER(DWORD)
SECURE_FAILURE = 0x10000
_requests = {}
_request_ids = itertools.count(1)
_lock = threading.Lock()
_slots = threading.BoundedSemaphore(8)

_TLS_FLAGS = (
    (0x04, "resolver-win-cert-revoked"), (0x10, "resolver-win-cert-name"),
    (0x20, "resolver-win-cert-date"), (0x08, "resolver-win-cert-authority"),
    (0x40, "resolver-win-cert-usage"), (0x01, "resolver-win-cert-revocation"),
    (0x02, "resolver-win-cert-invalid"), (0x80000000, "resolver-win-channel"),
)
_ERRORS = {
    12002: "resolver-win-timeout", 12007: "resolver-win-dns",
    12029: "resolver-win-connect", 12030: "resolver-win-connect",
    12037: "resolver-win-cert-date", 12038: "resolver-win-cert-name",
    12044: "resolver-win-client-cert", 12045: "resolver-win-cert-authority",
    12057: "resolver-win-cert-revocation", 12157: "resolver-win-channel",
    12169: "resolver-win-cert-invalid", 12170: "resolver-win-cert-revoked",
    12175: "resolver-win-tls", 12179: "resolver-win-cert-usage",
    12187: "resolver-win-client-cert", 12188: "resolver-win-tls",
}


class WinResolverError(OSError):
    def __init__(self, code, flags=0):
        super().__init__(code, "Windows could not verify the protected DNS connection")
        self.verdict = _ERRORS.get(code, "resolver-tls")
        if code in (12175, 12188):
            self.verdict = next((label for mask, label in _TLS_FLAGS if flags & mask), self.verdict)


def _record_failure(_handle, context, status, info, size):
    if status == SECURE_FAILURE and info and size == C.sizeof(DWORD):
        flags = C.cast(info, PDWORD)[0]
        with _lock:
            if context in _requests:
                _requests[context] |= flags


# WinHTTP may deliver a late notification. Keep one callback alive for the
# process; a completed request's integer context can never address freed memory.
_callback = None
if os.name == "nt":
    _callback = C.WINFUNCTYPE(None, HANDLE, C.c_size_t, DWORD, HANDLE, DWORD)(_record_failure)


@lru_cache(maxsize=1)
def _api():
    dll = C.WinDLL("winhttp.dll", use_last_error=True, winmode=0x800)  # System32 only.
    functions = {
        "WinHttpOpen": (HANDLE, [WIDE, DWORD, WIDE, WIDE, DWORD]),
        "WinHttpConnect": (HANDLE, [HANDLE, WIDE, C.c_uint16, DWORD]),
        "WinHttpOpenRequest": (HANDLE, [HANDLE, WIDE, WIDE, WIDE, WIDE, C.POINTER(WIDE), DWORD]),
        "WinHttpCloseHandle": (C.c_int, [HANDLE]),
        "WinHttpSetOption": (C.c_int, [HANDLE, DWORD, HANDLE, DWORD]),
        "WinHttpSetTimeouts": (C.c_int, [HANDLE, C.c_int, C.c_int, C.c_int, C.c_int]),
        "WinHttpSetStatusCallback": (HANDLE, [HANDLE, HANDLE, DWORD, C.c_size_t]),
        "WinHttpSendRequest": (C.c_int, [HANDLE, WIDE, DWORD, HANDLE, DWORD, DWORD, C.c_size_t]),
        "WinHttpReceiveResponse": (C.c_int, [HANDLE, HANDLE]),
        "WinHttpQueryHeaders": (C.c_int, [HANDLE, DWORD, WIDE, HANDLE, PDWORD, PDWORD]),
        "WinHttpReadData": (C.c_int, [HANDLE, HANDLE, DWORD, PDWORD]),
    }
    for name, (result, args) in functions.items():
        function = getattr(dll, name)
        function.restype, function.argtypes = result, args
    return dll


def _proxy_name(endpoint):
    if endpoint is None:
        return None
    if not isinstance(endpoint, tuple) or len(endpoint) != 2:
        raise ValueError("Invalid Windows DNS proxy")
    host, port = endpoint
    if type(port) is not int or not 1 <= port <= 65535 or not isinstance(host, str) or len(host) > 253:
        raise ValueError("Invalid Windows DNS proxy")
    if ":" in host and "%" not in host:
        host = "[" + ipaddress.IPv6Address(host).compressed + "]"
    elif not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", item, re.I | re.ASCII)
                 for item in host.removesuffix(".").split(".")):
        raise ValueError("Invalid Windows DNS proxy")
    return f"{host}:{port}"


def query(name, qtype, proxy=None, *, timeout=6.0):
    if os.name != "nt" or domain(name) != name or qtype not in ("A", "AAAA"):
        raise ValueError("Invalid Windows DNS request")
    proxy_name = _proxy_name(proxy)
    timeout = min(6.0, timeout)
    if timeout <= 0 or not _slots.acquire(blocking=False):
        raise WinResolverError(12002)
    deadline = time.monotonic() + timeout
    done = threading.Event()
    result = []
    def work():
        try:
            result.append(_request(name, qtype, proxy_name, deadline))
        except Exception as exc:
            result.append(exc)
        finally:
            _slots.release()
            done.set()
    # Chain construction/revocation is controlled by Windows and may outlast
    # individual socket timeouts. Keep the UI deadline and outstanding calls bounded.
    try:
        threading.Thread(target=work, name="Appa Windows DNS TLS", daemon=True).start()
    except RuntimeError:
        _slots.release()
        raise WinResolverError(12002) from None
    if not done.wait(max(0.0, deadline - time.monotonic())):
        raise WinResolverError(12002)
    if isinstance(result[0], Exception):
        raise result[0]
    return result[0]


def _request(name, qtype, proxy, deadline):
    api = _api()
    with _lock:
        key = next(_request_ids)
        _requests[key] = 0

    def check(result):
        if not result:
            code = C.get_last_error()
            with _lock:
                flags = _requests.get(key, 0)
            raise WinResolverError(code, flags)
        return result

    def option(handle, number, value):
        setting = DWORD(value)
        check(api.WinHttpSetOption(handle, number, C.byref(setting), C.sizeof(setting)))

    def timeouts(handle):
        ms = min(2500, int((deadline - time.monotonic()) * 1000))
        if ms <= 0:
            raise WinResolverError(12002)
        check(api.WinHttpSetTimeouts(handle, ms, ms, ms, ms))

    try:
        with ExitStack() as handles:
            def own(handle):
                check(handle)
                handles.callback(api.WinHttpCloseHandle, handle)
                return handle

            # Direct or one prevalidated manual HTTP proxy. No WPAD or PAC.
            session = own(api.WinHttpOpen("Appa/0.5", 3 if proxy else 1, proxy, None, 0))
            timeouts(session)
            protocols = 0x800  # TLS 1.2; add TLS 1.3 on supported Windows 11.
            if sys.getwindowsversion().build >= 22000:
                protocols |= 0x2000
            option(session, 84, protocols)
            option(session, 4, 1)  # one connection attempt
            connection = own(api.WinHttpConnect(session, PROVIDER, 443, 0))
            request = own(api.WinHttpOpenRequest(connection, "GET", f"/dns-query?name={name}&type={qtype}",
                                                 None, None, None, 0x800000))  # WINHTTP_FLAG_SECURE
            option(request, 63, 1 | 2 | 4)  # disable cookies, redirects and authentication
            check(api.WinHttpSetOption(request, 47, None, 0))  # explicit empty client certificate
            option(request, 77, 2)          # no automatic Windows credentials
            option(request, 79, 1)          # enable TLS certificate revocation checks
            option(request, 91, 16384)      # maximum response-header bytes
            previous = api.WinHttpSetStatusCallback(request, C.cast(_callback, HANDLE), SECURE_FAILURE, 0)
            if previous == HANDLE(-1).value:
                check(False)
            headers = "Accept: application/dns-json\r\nAccept-Encoding: identity\r\n"
            timeouts(request)
            check(api.WinHttpSendRequest(request, headers, len(headers), None, 0, 0, key))
            timeouts(request)
            check(api.WinHttpReceiveResponse(request, None))
            status = DWORD()
            size = DWORD(C.sizeof(status))
            check(api.WinHttpQueryHeaders(request, 0x20000000 | 19, None, C.byref(status), C.byref(size), None))
            if status.value != 200:
                return status.value, "", b""
            media = C.create_unicode_buffer(256)
            size = DWORD(C.sizeof(media))
            if not api.WinHttpQueryHeaders(request, 1, None, media, C.byref(size), None):
                raise ValueError("Invalid Windows DNS content type")
            if media.value.partition(";")[0].strip().lower() != "application/dns-json":
                raise ValueError("Invalid Windows DNS content type")
            data = bytearray()
            chunk = C.create_string_buffer(8192)
            while len(data) <= MAX_BODY:
                timeouts(request)
                used = DWORD()
                check(api.WinHttpReadData(request, chunk, min(len(chunk), MAX_BODY + 1 - len(data)), C.byref(used)))
                if not used.value:
                    return status.value, media.value, bytes(data)
                data.extend(chunk.raw[:used.value])
            raise ValueError("Windows DNS response limit")
    finally:
        with _lock:
            _requests.pop(key, None)
