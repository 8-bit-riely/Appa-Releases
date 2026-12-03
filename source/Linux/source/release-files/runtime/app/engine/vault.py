"""Authenticated portable library encryption using maintained platform crypto."""
from __future__ import annotations

import base64
import hashlib
import json
import os

from engine.bounded_json import envelope_document

FORMAT = "appa-encrypted-library-v1"
PAYLOAD_FORMAT = "appa-saved-links-v2"
ITERATIONS = 600000
MAX_CLEAR = 64 * 1024 * 1024
MAX_ENVELOPE = 96 * 1024 * 1024
FIELDS = frozenset({"format", "kdf", "iterations", "salt", "cipher", "nonce", "payload_format", "ciphertext"})


class VaultError(ValueError):
    pass


def _password(value, *, exporting=False):
    if not isinstance(value, str):
        raise VaultError("Enter the export password")
    try:
        raw = value.encode("utf-8")
    except UnicodeError as exc:
        raise VaultError("Password contains unsupported Unicode") from exc
    if not raw or len(raw) > 1024 or exporting and len(value) < 12:
        raise VaultError("Use a password of at least 12 characters and at most 1024 UTF-8 bytes" if exporting else "Enter the export password")
    return raw


def _aes():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return AESGCM
    except ImportError as exc:
        raise VaultError("Encrypted export requires the platform cryptography package; no weaker encryption was used") from exc


def _b64(value):
    return base64.b64encode(value).decode("ascii")


def _decode(value, expected=None):
    if not isinstance(value, str):
        raise VaultError("Invalid encrypted export")
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, UnicodeError) as exc:
        raise VaultError("Invalid encrypted export") from exc
    if _b64(raw) != value or expected is not None and len(raw) != expected:
        raise VaultError("Invalid encrypted export")
    return raw


def aad(envelope):
    return "\n".join((FORMAT, "pbkdf2-sha256", str(ITERATIONS), envelope["salt"],
                       "aes-256-gcm", envelope["nonce"], PAYLOAD_FORMAT)).encode("utf-8")


def encrypt_library(raw: bytes, password: str, *, salt=None, nonce=None) -> bytes:
    password_bytes = _password(password, exporting=True)
    if not isinstance(raw, bytes) or not 1 <= len(raw) <= MAX_CLEAR:
        raise VaultError("The export exceeds the 64 MiB portable encryption budget")
    # These inputs are only exposed for reproducible interoperability tests.
    salt = os.urandom(16) if salt is None else salt
    nonce = os.urandom(12) if nonce is None else nonce
    if not isinstance(salt, bytes) or len(salt) != 16 or not isinstance(nonce, bytes) or len(nonce) != 12:
        raise VaultError("Invalid encryption parameters")
    envelope = {"format": FORMAT, "kdf": "pbkdf2-sha256", "iterations": ITERATIONS,
                "salt": _b64(salt), "cipher": "aes-256-gcm", "nonce": _b64(nonce),
                "payload_format": PAYLOAD_FORMAT}
    key = hashlib.pbkdf2_hmac("sha256", password_bytes, salt, ITERATIONS, dklen=32)
    envelope["ciphertext"] = _b64(_aes()(key).encrypt(nonce, raw, aad(envelope)))
    return json.dumps(envelope, ensure_ascii=True, separators=(",", ":")).encode("utf-8")


def decrypt_library(raw: bytes, password: str) -> bytes:
    password_bytes = _password(password)
    if not isinstance(raw, bytes) or not 1 <= len(raw) <= MAX_ENVELOPE:
        raise VaultError("The encrypted export exceeds its input budget")
    try:
        # Eight bounded scalar fields; containers and unknown fields are rejected
        # before any attacker-controlled object graph is materialized.
        envelope = envelope_document(raw)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise VaultError("Invalid encrypted export") from exc
    if (set(envelope) != FIELDS
            or envelope.get("format") != FORMAT or envelope.get("payload_format") != PAYLOAD_FORMAT
            or envelope.get("kdf") != "pbkdf2-sha256" or envelope.get("cipher") != "aes-256-gcm"
            or type(envelope.get("iterations")) is not int or envelope["iterations"] != ITERATIONS):
        raise VaultError("Unsupported encrypted export format")
    salt, nonce = _decode(envelope["salt"], 16), _decode(envelope["nonce"], 12)
    ciphertext = _decode(envelope["ciphertext"])
    if not 17 <= len(ciphertext) <= MAX_CLEAR + 16:
        raise VaultError("Invalid encrypted export size")
    key = hashlib.pbkdf2_hmac("sha256", password_bytes, salt, ITERATIONS, dklen=32)
    cipher = _aes()(key)
    try:
        return cipher.decrypt(nonce, ciphertext, aad(envelope))
    except Exception as exc:
        raise VaultError("The password is incorrect or the encrypted file was changed; no data was imported") from exc
