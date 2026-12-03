"""Validate JSON structure before allocating objects; index large imports by record.

The scanner retains only a bounded stack of object keys and byte ranges. It never
decodes a large string merely to skip it, and the library reader materializes one
validated record at a time. Byte limits alone do not bound JSON object overhead.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import codecs
import json
import math
import re

_SPECIAL = re.compile(rb'["\\\x00-\x1f]')
_NUMBER = re.compile(rb'-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?')
_SPACE = b" \t\r\n"
_BAD = "The data exceeds Appa's JSON structure budget or is invalid. Nothing was changed."


def _raw_bytes(raw, limit):
    if isinstance(raw, str):
        # Check the cheap lower bound before making an encoded copy.
        if len(raw) > limit:
            raise ValueError(_BAD)
        raw = raw.encode("utf-8")
    if not isinstance(raw, bytes) or not 0 < len(raw) <= limit:
        raise ValueError(_BAD)
    return raw


class _Scanner:
    def __init__(self, raw, *, nodes=100_000, string_bytes=4 * 1024 * 1024,
                 members=128, elements=10_000):
        self.raw, self.i = raw, 0
        self.nodes, self.string_bytes = nodes, string_bytes
        self.members, self.elements = members, elements
        self.record_nodes = None

    def space(self):
        while self.i < len(self.raw) and self.raw[self.i] in _SPACE:
            self.i += 1

    def take(self, byte):
        self.space()
        if self.i < len(self.raw) and self.raw[self.i] == byte:
            self.i += 1
            return True
        return False

    def node(self):
        self.nodes -= 1
        if self.record_nodes is not None:
            self.record_nodes -= 1
        if self.nodes < 0 or self.record_nodes is not None and self.record_nodes < 0:
            raise ValueError(_BAD)

    def string(self, *, key=False, maximum=None):
        if self.i >= len(self.raw) or self.raw[self.i] != 34:
            raise ValueError(_BAD)
        start = self.i
        self.i += 1
        decoded_bytes = 0
        maximum = 1024 if key else self.string_bytes if maximum is None else maximum
        while self.i < len(self.raw):
            match = _SPECIAL.search(self.raw, self.i)
            if match is None:
                raise ValueError(_BAD)
            end = match.start()
            decoded_bytes += end - self.i
            if decoded_bytes > maximum:
                raise ValueError(_BAD)
            # Strict UTF-8 validation in small chunks, without a full string copy.
            decoder = codecs.getincrementaldecoder("utf-8")("strict")
            for offset in range(self.i, end, 65536):
                decoder.decode(self.raw[offset:min(end, offset + 65536)], final=False)
            decoder.decode(b"", final=True)
            self.i = end + 1
            token = self.raw[end]
            if token == 34:
                return json.loads(self.raw[start:self.i]) if key else None
            if token == 0:
                raise ValueError("The Appa file contains an unsupported NUL character.")
            if token != 92 or self.i >= len(self.raw):
                raise ValueError(_BAD)
            escape = self.raw[self.i]
            self.i += 1
            if escape == 117:
                scalar = self.hex4()
                if 0xD800 <= scalar <= 0xDBFF:
                    if self.raw[self.i:self.i + 2] != b"\\u":
                        raise ValueError(_BAD)
                    self.i += 2
                    low = self.hex4()
                    if not 0xDC00 <= low <= 0xDFFF:
                        raise ValueError(_BAD)
                    decoded_bytes += 4
                elif scalar == 0:
                    raise ValueError("The Appa file contains an unsupported NUL character.")
                elif 0xDC00 <= scalar <= 0xDFFF:
                    raise ValueError(_BAD)
                else:
                    decoded_bytes += 1 if scalar < 128 else 2 if scalar < 2048 else 3
            elif escape in b'"\\/bfnrt':
                decoded_bytes += 1
            else:
                raise ValueError(_BAD)
            if decoded_bytes > maximum:
                raise ValueError(_BAD)
        raise ValueError(_BAD)

    def hex4(self):
        end = self.i + 4
        part = self.raw[self.i:end]
        if len(part) != 4 or any(c not in b"0123456789abcdefABCDEF" for c in part):
            raise ValueError(_BAD)
        self.i = end
        return int(part, 16)

    def value(self, depth=0, *, scalar_only=False, maximum=None):
        if depth >= 64:
            raise ValueError(_BAD)
        self.node()
        self.space()
        if self.i >= len(self.raw):
            raise ValueError(_BAD)
        token = self.raw[self.i]
        if token == 34:
            self.string(maximum=maximum)
        elif token == 123 and not scalar_only:
            self.i += 1
            keys = set()
            if self.take(125):
                return
            while True:
                if len(keys) >= self.members:
                    raise ValueError(_BAD)
                self.space()
                key = self.string(key=True)
                if key in keys or not self.take(58):
                    raise ValueError(_BAD)
                keys.add(key)
                self.value(depth + 1)
                if self.take(125):
                    return
                if not self.take(44):
                    raise ValueError(_BAD)
        elif token == 91 and not scalar_only:
            self.i += 1
            count = 0
            if self.take(93):
                return
            while True:
                if count >= self.elements:
                    raise ValueError(_BAD)
                count += 1
                self.value(depth + 1)
                if self.take(93):
                    return
                if not self.take(44):
                    raise ValueError(_BAD)
        elif token in (116, 102, 110):
            literal = {116: b"true", 102: b"false", 110: b"null"}[token]
            if not self.raw.startswith(literal, self.i):
                raise ValueError(_BAD)
            self.i += len(literal)
        else:
            match = _NUMBER.match(self.raw, self.i)
            if match is None or match.end() - self.i > 128:
                raise ValueError(_BAD)
            part = match.group()
            if not math.isfinite(float(part)):
                raise ValueError(_BAD)
            self.i = match.end()

    def finish(self):
        self.space()
        if self.i != len(self.raw):
            raise ValueError(_BAD)


def bounded_loads(raw, *, limit=64 * 1024 * 1024):
    raw = _raw_bytes(raw, limit)
    scanner = _Scanner(raw)
    scanner.value()
    scanner.finish()
    # The entire allocation is bounded structurally BEFORE the JSON decoder runs.
    return json.loads(raw)


class RecordArray(Sequence):
    """Read-only ranges, not an attacker-controlled materialized object graph."""
    def __init__(self, raw, ranges):
        self._raw, self._ranges = raw, tuple(ranges)

    def __len__(self):
        return len(self._ranges)

    def __getitem__(self, index):
        if isinstance(index, slice):
            return [self[i] for i in range(*index.indices(len(self)))]
        start, end = self._ranges[index]
        return json.loads(codecs.decode(memoryview(self._raw)[start:end], "utf-8", "strict"))


class RootDocument(Mapping):
    def __init__(self, raw, fields):
        self.raw, self._fields = raw, fields

    def __len__(self):
        return len(self._fields)

    def __iter__(self):
        return iter(self._fields)

    def __getitem__(self, name):
        value = self._fields[name]
        if isinstance(value, RecordArray):
            return value
        start, end = value
        return json.loads(codecs.decode(memoryview(self.raw)[start:end], "utf-8", "strict"))


def indexed_object(raw, *, limit, arrays, scalars, objects=None):
    """Schema-aware root: bounded scalar fields and lazily decoded record arrays.

    arrays maps name to (record count, encoded record byte ceiling). scalars maps
    name to decoded string byte ceiling; containers there are rejected at once.
    objects permits a few small native metadata dictionaries with byte ceilings.
    Unknown root fields fail before traversing their contents.
    """
    raw = _raw_bytes(raw, limit)
    scanner = _Scanner(raw, nodes=4_000_000, elements=2000)
    objects = objects or {}
    if not scanner.take(123):
        raise ValueError(_BAD)
    fields = {}
    if scanner.take(125):
        scanner.finish()
        return RootDocument(raw, fields)
    while True:
        scanner.space()
        name = scanner.string(key=True)
        if name in fields or name not in arrays and name not in scalars and name not in objects or not scanner.take(58):
            raise ValueError(_BAD)
        scanner.space()
        start = scanner.i
        if name in arrays:
            maximum, record_bytes = arrays[name]
            if not scanner.take(91):
                raise ValueError(_BAD)
            ranges = []
            if not scanner.take(93):
                while True:
                    if len(ranges) >= maximum:
                        raise ValueError(_BAD)
                    scanner.space()
                    begin = scanner.i
                    scanner.record_nodes = 50_000
                    scanner.value(depth=1)
                    if scanner.i - begin > record_bytes:
                        raise ValueError(_BAD)
                    ranges.append((begin, scanner.i))
                    if scanner.take(93):
                        break
                    if not scanner.take(44):
                        raise ValueError(_BAD)
            scanner.record_nodes = None
            fields[name] = RecordArray(raw, ranges)
        else:
            scanner.record_nodes = 1024
            scanner.value(depth=1, scalar_only=name in scalars, maximum=scalars.get(name))
            scanner.record_nodes = None
            if name in objects and scanner.i - start > objects[name]:
                raise ValueError(_BAD)
            fields[name] = (start, scanner.i)
        if scanner.take(125):
            scanner.finish()
            return RootDocument(raw, fields)
        if not scanner.take(44):
            raise ValueError(_BAD)


def library_document(raw, *, saved=10_000, collections=1000, copies=2000, copy_bytes=4 * 1024 * 1024):
    return indexed_object(raw, limit=64 * 1024 * 1024,
        arrays={"saved": (saved, 65536), "collections": (collections, 8192),
                # Canonical copy limits are checked after normalization. Allow
                # pretty formatting and six-byte Unicode escapes on the wire.
                "packs": (copies, 6 * copy_bytes + 65536), "native_history": (1000, 8192)},
        scalars={"format": 100, "schema_version": 0, "exported_at": 100,
                 "native_revision": 0, "native_history_enabled": 0},
        objects={"native_preferences": 8192})


def envelope_document(raw, *, limit=96 * 1024 * 1024, clear_limit=64 * 1024 * 1024):
    return indexed_object(raw, limit=limit, arrays={}, scalars={
        "format": 100, "kdf": 100, "iterations": 0, "salt": 24, "cipher": 100,
        "nonce": 16, "payload_format": 100, "ciphertext": 4 * ((clear_limit + 18) // 3)})
