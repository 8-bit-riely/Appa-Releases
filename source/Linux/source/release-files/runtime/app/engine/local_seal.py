"""OS-protected local derivatives. No portable password or embedded master key."""
from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path


class LocalSeal:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name == "nt":
            path = self.directory / "index-key.dpapi"
            if path.exists():
                self.key = self._dpapi(path.read_bytes(), False)
            else:
                key = os.urandom(32)
                body = self._dpapi(key, True)
                try:
                    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                except FileExistsError:
                    self.key = self._dpapi(path.read_bytes(), False)
                else:
                    with os.fdopen(fd, "wb") as handle:
                        handle.write(body)
                        handle.flush()
                        os.fsync(handle.fileno())
                    self.key = key
        else:
            import gi
            gi.require_version("Secret", "1")
            from gi.repository import Secret
            schema = Secret.Schema.new("io.appa.PrivateIndex", Secret.SchemaFlags.NONE,
                {"profile": Secret.SchemaAttributeType.STRING})
            attributes = {"profile": hashlib.sha256(str(self.directory).encode()).hexdigest()}
            # Serialize creation across independently killable search workers.
            import fcntl
            descriptor = os.open(self.directory / "key.lock", os.O_CREAT | os.O_WRONLY, 0o600)
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX)
                raw = Secret.password_lookup_sync(schema, attributes, None)
                if raw is None:
                    raw = base64.b64encode(os.urandom(32)).decode("ascii")
                    if not Secret.password_store_sync(schema, attributes, Secret.COLLECTION_DEFAULT, "Appa private search index", raw, None):
                        raise ValueError("Protected index key could not be stored")
                self.key = base64.b64decode(raw, validate=True)
            finally:
                os.close(descriptor)
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            self.aes = AESGCM(self.key)
        if len(self.key) != 32:
            raise ValueError("Protected index key is invalid")

    @classmethod
    def from_key(cls, key):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        if len(key) != 32:
            raise ValueError("Invalid delegated derivative key")
        seal = object.__new__(cls)
        seal.key, seal.aes = key, AESGCM(key)
        return seal

    @staticmethod
    def _dpapi(body, encrypt):
        import ctypes
        from ctypes import wintypes
        class Blob(ctypes.Structure):
            _fields_ = [("length", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_ubyte))]
        buffer = ctypes.create_string_buffer(body)
        incoming = Blob(len(body), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte)))
        outgoing = Blob()
        dll = ctypes.WinDLL("crypt32", use_last_error=True)
        function = dll.CryptProtectData if encrypt else dll.CryptUnprotectData
        function.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.POINTER(Blob), ctypes.c_void_p,
                             ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob)]
        function.restype = wintypes.BOOL
        if not function(ctypes.byref(incoming), None, None, None, None, 1, ctypes.byref(outgoing)):
            raise ValueError("Windows could not protect or unlock the private index")
        try:
            return ctypes.string_at(outgoing.data, outgoing.length)
        finally:
            free = ctypes.WinDLL("kernel32", use_last_error=True).LocalFree
            free.argtypes = [ctypes.c_void_p]
            free.restype = ctypes.c_void_p
            free(outgoing.data)

    def encrypt(self, body):
        if os.name == "nt":
            return b"D1" + self._dpapi(body, True)
        nonce = os.urandom(12)
        return b"G1" + nonce + self.aes.encrypt(nonce, body, b"appa-private-index-v1")

    def decrypt(self, body):
        if os.name == "nt" and body.startswith(b"D1"):
            return self._dpapi(body[2:], False)
        if os.name != "nt" and body.startswith(b"G1"):
            try:
                return self.aes.decrypt(body[2:14], body[14:], b"appa-private-index-v1")
            except Exception as exc:
                raise ValueError("The protected derivative could not be authenticated") from exc
        raise ValueError("The private index belongs to another protection context")
