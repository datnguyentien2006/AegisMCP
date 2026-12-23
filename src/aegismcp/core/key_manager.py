"""Master-key resolution and HKDF-SHA256 subkey derivation.

The master key is resolved in strict order: the
``AEGISMCP_MASTER_KEY`` environment variable, then an OS-protected key
file under the key directory (DPAPI on Windows, a ``0600`` raw file on
POSIX). There is no constant fallback. Subkeys are derived per purpose
with RFC 5869 HKDF-SHA256 so each subsystem gets independent key
material from the one master secret; raw keys are never logged or
repr'd.
"""

from __future__ import annotations

import base64
import binascii
import ctypes
import hashlib
import hmac
import os
import secrets
import stat
import tempfile
import threading
from pathlib import Path
from typing import Any

__all__ = [
    "REQUIRED_SUBKEY_PURPOSES",
    "KeyManager",
    "KeyManagerError",
    "default_key_manager",
]

REQUIRED_SUBKEY_PURPOSES: tuple[str, ...] = (
    "l0_hmac",
    "entity_fingerprint",
    "taint_store_mac",
    "pin_store_mac",
    "audit_chain_mac",
    "dashboard_auth",
)

_CRYPTPROTECT_UI_FORBIDDEN = 0x01
_HASH_LEN = 32


class KeyManagerError(RuntimeError):
    """Raised when no trustworthy master key can be resolved."""


def _hkdf_extract(ikm: bytes, salt: bytes | None = None) -> bytes:
    """RFC 5869 HKDF-Extract with SHA-256 (salt defaults to HashLen zeros)."""
    if salt is None:
        salt = b"\x00" * _HASH_LEN
    return hmac.new(bytes(salt), bytes(ikm), hashlib.sha256).digest()


def _hkdf_expand(
    prk: bytes, info: bytes, length: int = 32, L: int | None = None
) -> bytes:
    """RFC 5869 HKDF-Expand with SHA-256."""
    if L is not None:
        length = L
    if length < 0 or length > 255 * _HASH_LEN:
        raise ValueError("length out of range for HKDF-SHA256")
    okm = b""
    block = b""
    counter = 1
    while len(okm) < length:
        block = hmac.new(
            bytes(prk), block + bytes(info) + bytes([counter]), hashlib.sha256
        ).digest()
        okm += block
        counter += 1
    return okm[:length]


class _DataBlob(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.c_ulong),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


def _blob_over(data: bytes) -> tuple[_DataBlob, ctypes.Array]:
    buffer = ctypes.create_string_buffer(data, len(data))
    blob = _DataBlob(
        len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte))
    )
    return blob, buffer


def _crypt32() -> tuple[Any, Any]:
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DataBlob),
        ctypes.c_wchar_p,
        ctypes.POINTER(_DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.POINTER(_DataBlob),
    ]
    crypt32.CryptProtectData.restype = ctypes.c_int
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DataBlob),
        ctypes.c_void_p,
        ctypes.POINTER(_DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.POINTER(_DataBlob),
    ]
    crypt32.CryptUnprotectData.restype = ctypes.c_int
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    return crypt32, kernel32


def _dpapi_protect(plain: bytes) -> bytes:
    crypt32, kernel32 = _crypt32()
    in_blob, in_buffer = _blob_over(plain)
    out_blob = _DataBlob()
    try:
        ok = crypt32.CryptProtectData(
            ctypes.byref(in_blob),
            None,
            None,
            None,
            None,
            _CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        )
        if not ok:
            raise KeyManagerError(
                f"DPAPI protect failed (error {ctypes.get_last_error()})"
            )
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(ctypes.cast(out_blob.pbData, ctypes.c_void_p))
        del in_buffer


def _dpapi_unprotect(ciphertext: bytes) -> bytes:
    crypt32, kernel32 = _crypt32()
    in_blob, in_buffer = _blob_over(ciphertext)
    out_blob = _DataBlob()
    try:
        ok = crypt32.CryptUnprotectData(
            ctypes.byref(in_blob),
            None,
            None,
            None,
            None,
            _CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        )
        if not ok:
            raise KeyManagerError(
                f"DPAPI unprotect failed (error {ctypes.get_last_error()})"
            )
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(ctypes.cast(out_blob.pbData, ctypes.c_void_p))
        del in_buffer


class KeyManager:
    """Resolve one master key and derive per-purpose HKDF subkeys."""

    _hkdf_extract = staticmethod(_hkdf_extract)
    _hkdf_expand = staticmethod(_hkdf_expand)

    def __init__(self, key_dir: str | Path | None = None) -> None:
        self._key_dir = self._resolve_key_dir(key_dir)
        self._master_key = self._resolve_master_key()
        self._subkeys: dict[str, bytes] = {}
        self._lock = threading.Lock()
        for purpose in REQUIRED_SUBKEY_PURPOSES:
            self.derive_subkey(purpose)

    def __repr__(self) -> str:
        return "KeyManager(<redacted>)"

    @staticmethod
    def _resolve_key_dir(key_dir: str | Path | None) -> Path:
        if key_dir is not None:
            return Path(key_dir)
        env_dir = os.environ.get("AEGISMCP_KEY_DIR")
        if env_dir:
            return Path(env_dir)
        return Path.home() / ".aegismcp"

    def _resolve_master_key(self) -> bytes:
        env_value = os.environ.get("AEGISMCP_MASTER_KEY")
        if env_value is not None:
            return self._decode_env_key(env_value)
        if os.name == "nt":
            return self._resolve_windows_key()
        return self._resolve_posix_key()

    @staticmethod
    def _decode_env_key(value: str) -> bytes:
        stripped = value.strip()
        if not stripped:
            raise KeyManagerError("AEGISMCP_MASTER_KEY is empty")
        try:
            decoded = bytes.fromhex(stripped)
        except ValueError:
            decoded = None
        if decoded is not None and len(decoded) >= 32:
            return decoded
        try:
            decoded = base64.b64decode(stripped, validate=True)
        except (binascii.Error, ValueError):
            decoded = None
        if decoded is not None and len(decoded) >= 32:
            return decoded
        raw = stripped.encode("utf-8")
        if len(raw) >= 32:
            return raw
        raise KeyManagerError(
            "AEGISMCP_MASTER_KEY decodes to fewer than 32 bytes"
        )

    @staticmethod
    def _read_windows_key(path: Path) -> bytes:
        try:
            ciphertext = path.read_bytes()
        except OSError as exc:
            raise KeyManagerError(
                f"master key file unreadable: {path}"
            ) from exc
        if not ciphertext:
            raise KeyManagerError(f"master key file is empty: {path}")
        plain = _dpapi_unprotect(ciphertext)
        if len(plain) < 32:
            raise KeyManagerError(
                "decrypted master key is shorter than 32 bytes"
            )
        return plain

    def _resolve_windows_key(self) -> bytes:
        path = self._key_dir / "master.key.dpapi"
        if os.path.lexists(path):
            return self._read_windows_key(path)
        plain = secrets.token_bytes(32)
        ciphertext = _dpapi_protect(plain)
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            dir=str(path.parent), prefix=path.name + ".", suffix=".tmp"
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(ciphertext)
                handle.flush()
                os.fsync(handle.fileno())
            if os.path.lexists(path):
                # Concurrent-create race: discard ours, re-read the winner.
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                return self._read_windows_key(path)
            os.replace(tmp_path, path)
        except BaseException:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise
        return plain

    def _read_posix_key(self, path: Path) -> bytes:
        try:
            info = os.lstat(path)
        except OSError as exc:
            raise KeyManagerError(f"master key file unreadable: {path}") from exc
        if stat.S_ISLNK(info.st_mode):
            raise KeyManagerError(f"master key file is a symlink: {path}")
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise KeyManagerError(
                f"master key file has permissive mode: {path}"
            )
        try:
            data = path.read_bytes()
        except OSError as exc:
            raise KeyManagerError(f"master key file unreadable: {path}") from exc
        if len(data) < 32:
            raise KeyManagerError(
                "master key file is shorter than 32 bytes"
            )
        return data

    def _resolve_posix_key(self) -> bytes:
        path = self._key_dir / "master.key"
        if os.path.lexists(path):
            return self._read_posix_key(path)
        plain = secrets.token_bytes(32)
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            dir=str(path.parent), prefix=path.name + ".", suffix=".tmp"
        )
        tmp_path = Path(tmp_name)
        try:
            os.chmod(tmp_path, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(plain)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp_path, 0o600)
            if os.path.lexists(path):
                # Concurrent-create race: discard ours, re-read the winner.
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                return self._read_posix_key(path)
            os.replace(tmp_path, path)
        except BaseException:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise
        return plain

    def derive_subkey(self, purpose: str) -> bytes:
        """Derive (and cache) the 32-byte HKDF-SHA256 subkey for ``purpose``."""
        if not isinstance(purpose, str) or not purpose:
            raise ValueError("purpose must be a non-empty string")
        try:
            info = purpose.encode("ascii")
        except UnicodeEncodeError as exc:
            raise ValueError("purpose must be ASCII") from exc
        with self._lock:
            cached = self._subkeys.get(purpose)
            if cached is not None:
                return cached
            prk = _hkdf_extract(self._master_key)
            derived = _hkdf_expand(prk, info, 32)
            self._subkeys[purpose] = derived
            return derived


def default_key_manager() -> KeyManager:
    """Construct a plain :class:`KeyManager` from env / key-directory."""
    return KeyManager()
