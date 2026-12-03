"""Bounded nonblocking admission before allocating authenticated handler threads.

Incomplete local requests occupy only a small, expiring selector entry. A new
connection can replace an old incomplete entry; it never needs a handler slot
merely to present its credentials. Callbacks must do bounded CPU work only.
"""
from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass
import io
import json
import re
import selectors
import socket
import threading
import time


class AdmissionError(ValueError):
    def __init__(self, status=400, code="invalid_request", message="Invalid local request", *, headers=()):
        super().__init__(message)
        self.status, self.code, self.message, self.headers = status, code, message, headers


@dataclass(frozen=True)
class HTTPHead:
    method: str
    target: str
    version: str
    headers: dict[str, list[str]]
    end: int

    def one(self, name, default=""):
        values = self.headers.get(name.lower(), [])
        if len(values) > 1:
            raise AdmissionError(message="Duplicate local request header")
        return values[0] if values else default

    def get_all(self, name, default=None):
        return self.headers.get(name.lower(), default)


def http_head(data: bytes | bytearray, *, maximum=16384, fields=64, allow_lf=False, allow_obs_text=False):
    if allow_lf:
        match = re.search(rb"\r?\n\r?\n", data)
        start, end = (match.start(), match.end()) if match else (-1, -1)
    else:
        start = data.find(b"\r\n\r\n")
        end = start + 4 if start >= 0 else -1
    if start < 0:
        if len(data) >= maximum:
            raise AdmissionError(431, "headers_too_large", "Local request headers exceeded their limit")
        return None
    if end > maximum:
        raise AdmissionError(431, "headers_too_large", "Local request headers exceeded their limit")
    try:
        raw = bytes(data[:start])
        if not allow_lf and b"\n" in raw.replace(b"\r\n", b""):
            raise ValueError("Bare line feed")
        raw = raw.replace(b"\r\n", b"\n")
        if b"\r" in raw:
            raise ValueError("Bare carriage return")
        lines = raw.decode("latin-1" if allow_obs_text else "ascii", "strict").split("\n")
    except ValueError as exc:
        raise AdmissionError(message="Invalid local request headers") from exc
    parts = lines[0].split(" ")
    if (len(parts) != 3 or parts[2] not in ("HTTP/1.0", "HTTP/1.1")
            or not re.fullmatch(r"[A-Z]{1,16}", parts[0]) or not parts[1]
            or any(ord(c) <= 32 or ord(c) >= 127 for c in parts[1])):
        raise AdmissionError(message="Invalid local request line")
    if len(lines) - 1 > fields:
        raise AdmissionError(431, "headers_too_large", "Too many local request headers")
    headers = {}
    for line in lines[1:]:
        name, separator, value = line.partition(":")
        if (not separator or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name)
                or any((ord(c) < 32 and c != "\t") or ord(c) == 127 or (ord(c) > 127 and not allow_obs_text) for c in value)):
            raise AdmissionError(message="Invalid local request header")
        headers.setdefault(name.lower(), []).append(value.strip(" \t"))
    return HTTPHead(parts[0], parts[1], parts[2], headers, end)


class PrefixReader(io.RawIOBase):
    """Replay an already bounded preface, then read the original connection."""
    def __init__(self, connection, initial):
        super().__init__()
        self.connection, self.initial, self.offset = connection, initial, 0

    def readable(self):
        return True

    def readinto(self, target):
        if self.offset < len(self.initial):
            length = min(len(target), len(self.initial) - self.offset)
            target[:length] = self.initial[self.offset:self.offset + length]
            self.offset += length
            return length
        return self.connection.recv_into(target)


@dataclass
class _Pending:
    address: tuple
    deadline: float
    started: float
    data: bytearray
    grace: float | None = None
    minimum_rate: float | None = None

    def expires(self):
        if self.grace is None or self.minimum_rate is None:
            return self.deadline
        return min(self.deadline, self.started + self.grace + len(self.data) / self.minimum_rate)


class ConnectionAdmission:
    """One selector, bounded buffers, no per-connection pre-authentication thread."""
    def __init__(self, inspect, admitted, *, rejected=None, maximum=64, per_peer=8,
                 byte_limit=16384, timeout=1.0):
        self.inspect, self.admitted, self.rejected = inspect, admitted, rejected
        self.maximum, self.per_peer = maximum, per_peer
        self.byte_limit, self.timeout = byte_limit, timeout
        self.lock = threading.Lock()
        self.queue = deque()
        self.pending = OrderedDict()
        self.stopped = threading.Event()
        self.selector = selectors.DefaultSelector()
        self.reader, self.writer = socket.socketpair()
        self.reader.setblocking(False)
        self.writer.setblocking(False)
        self.selector.register(self.reader, selectors.EVENT_READ)
        self.thread = threading.Thread(target=self._run, name="Appa admission", daemon=True)
        self.thread.start()

    def submit(self, stream, address, *, deadline=None, grace=None, minimum_rate=None):
        stream.setblocking(False)
        evicted = None
        now = time.monotonic()
        expires = min(now + self.timeout, deadline) if deadline is not None else now + self.timeout
        entry = _Pending(address, expires, now, bytearray(), grace, minimum_rate)
        with self.lock:
            if self.stopped.is_set():
                evicted = (stream, entry)
            else:
                if len(self.queue) >= self.maximum:
                    evicted = self.queue.popleft()
                self.queue.append((stream, entry))
        if evicted is not None:
            self._close(evicted[0])
        try:
            self.writer.send(b".")
        except OSError:
            pass

    def _close(self, stream, error=None):
        if error is not None:
            body = json.dumps({"error": error.message, "code": error.code}, separators=(",", ":")).encode()
            reason = {400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 413: "Content Too Large",
                      407: "Proxy Authentication Required", 408: "Request Timeout",
                      431: "Request Header Fields Too Large", 503: "Service Unavailable"}.get(error.status, "Rejected")
            extra = "".join(name + ": " + value + "\r\n" for name, value in error.headers)
            response = (f"HTTP/1.1 {error.status} {reason}\r\nContent-Type: application/json\r\n"
                        f"Cache-Control: no-store\r\nConnection: close\r\nContent-Length: {len(body)}\r\n"
                        + extra + "\r\n").encode("ascii") + body
            try:
                stream.send(response)
            except OSError:
                pass
        stream.close()
        if self.rejected:
            self.rejected(stream)

    def _remove(self, stream):
        entry = self.pending.pop(stream, None)
        if entry is not None:
            try:
                self.selector.unregister(stream)
            except (KeyError, ValueError):
                pass
        return entry

    def _advance(self, stream):
        entry = self.pending.get(stream)
        if entry is None:
            return
        address, data = entry.address, entry.data
        try:
            if time.monotonic() >= entry.expires():
                raise AdmissionError(408, "request_timeout", "Local request admission expired")
            chunk = stream.recv(self.byte_limit + 1 - len(data))
            if not chunk:
                self._remove(stream)
                self._close(stream)
                return
            data.extend(chunk)
            if len(data) > self.byte_limit:
                raise AdmissionError(431, "headers_too_large", "Local request exceeded its byte limit")
            context = self.inspect(data, address)
            if context is None:
                return
            self._remove(stream)
            # The callback takes ownership only after bounded parsing and the
            # caller's credential checks succeeded.
            stream.setblocking(True)
            self.admitted(stream, address, bytes(data), context)
        except BlockingIOError:
            pass
        except AdmissionError as exc:
            self._remove(stream)
            self._close(stream, exc)
        except Exception:
            self._remove(stream)
            self._close(stream)

    def _enqueue(self):
        with self.lock:
            queued = list(self.queue)
            self.queue.clear()
        for stream, entry in queued:
            peers = [key for key, value in self.pending.items() if value.address[0] == entry.address[0]]
            victim = peers[0] if len(peers) >= self.per_peer else next(iter(self.pending), None) if len(self.pending) >= self.maximum else None
            if victim is not None:
                self._remove(victim)
                self._close(victim)
            self.pending[stream] = entry
            try:
                self.selector.register(stream, selectors.EVENT_READ)
            except (ValueError, OSError):
                self.pending.pop(stream, None)
                self._close(stream)
                continue
            # Give a newly arrived complete authenticated request a chance even
            # when every old entry is a silent or slow unauthenticated client.
            self._advance(stream)

    def _run(self):
        try:
            while not self.stopped.is_set():
                for key, _ in self.selector.select(.05):
                    if key.fileobj is self.reader:
                        try:
                            while self.reader.recv(4096):
                                pass
                        except BlockingIOError:
                            pass
                        self._enqueue()
                    else:
                        self._advance(key.fileobj)
                now = time.monotonic()
                for stream, entry in list(self.pending.items()):
                    if now >= entry.expires():
                        self._remove(stream)
                        self._close(stream)
        finally:
            for stream in list(self.pending):
                self._remove(stream)
                self._close(stream)
            with self.lock:
                queued = list(self.queue)
                self.queue.clear()
            for stream, _ in queued:
                self._close(stream)
            self.selector.close()
            self.reader.close()
            self.writer.close()

    def close(self):
        self.stopped.set()
        try:
            self.writer.send(b".")
        except OSError:
            pass
        self.thread.join(timeout=2)


class ExclusiveWindowsListener:
    """Reserve this ephemeral Windows endpoint before any credentials travel."""

    def server_bind(self):
        self.allow_reuse_address = False
        self.allow_reuse_port = False
        # Linux rejects a second listener for this address with both reuse options off.
        super().server_bind()
