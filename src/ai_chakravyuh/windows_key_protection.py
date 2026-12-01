"""Current-user Windows DPAPI protection for locally persisted key material."""

import ctypes
import hashlib
import os
from ctypes import wintypes

_PREFIX = b"ACK-DPAPI-v1\x00"
_UI_FORBIDDEN = 0x1
_MAX_SECRET_BYTES = 1024 * 1024


class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]


class WindowsDpapiProtector:
    """Protect/unprotect small local secrets using the current Windows user profile."""

    def __init__(self, purpose: str) -> None:
        if os.name != "nt":
            raise OSError("Windows DPAPI protection is available only on Windows")
        if not purpose or len(purpose) > 128:
            raise ValueError("purpose must contain between 1 and 128 characters")
        self._entropy = hashlib.sha256(
            b"AI-CHAKRAVYUH-DPAPI-PURPOSE-V1\x00" + purpose.encode("utf-8")
        ).digest()
        self._crypt32 = ctypes.WinDLL("Crypt32.dll", use_last_error=True)
        self._kernel32 = ctypes.WinDLL("Kernel32.dll", use_last_error=True)
        self._protect = self._crypt32.CryptProtectData
        self._protect.argtypes = [
            ctypes.POINTER(_DataBlob),
            wintypes.LPCWSTR,
            ctypes.POINTER(_DataBlob),
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(_DataBlob),
        ]
        self._protect.restype = wintypes.BOOL
        self._unprotect = self._crypt32.CryptUnprotectData
        self._unprotect.argtypes = [
            ctypes.POINTER(_DataBlob),
            ctypes.c_void_p,
            ctypes.POINTER(_DataBlob),
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(_DataBlob),
        ]
        self._unprotect.restype = wintypes.BOOL
        self._local_free = self._kernel32.LocalFree
        self._local_free.argtypes = [ctypes.c_void_p]
        self._local_free.restype = ctypes.c_void_p

    @staticmethod
    def _blob(data: bytes) -> tuple[_DataBlob, ctypes.Array[ctypes.c_char]]:
        buffer = ctypes.create_string_buffer(data, len(data))
        blob = _DataBlob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_byte)))
        return blob, buffer

    def _transform(self, data: bytes, *, decrypt: bool) -> bytes:
        if not isinstance(data, bytes) or not data or len(data) > _MAX_SECRET_BYTES:
            raise ValueError("DPAPI input must be 1 byte to 1 MiB")
        source, source_buffer = self._blob(data)
        entropy, entropy_buffer = self._blob(self._entropy)
        output = _DataBlob()
        try:
            if decrypt:
                succeeded = self._unprotect(
                    ctypes.byref(source),
                    None,
                    ctypes.byref(entropy),
                    None,
                    None,
                    _UI_FORBIDDEN,
                    ctypes.byref(output),
                )
            else:
                succeeded = self._protect(
                    ctypes.byref(source),
                    "AI Chakravyuh protected key",
                    ctypes.byref(entropy),
                    None,
                    None,
                    _UI_FORBIDDEN,
                    ctypes.byref(output),
                )
            if not succeeded:
                raise ctypes.WinError(ctypes.get_last_error())
            result = ctypes.string_at(output.pbData, output.cbData)
        finally:
            if output.pbData:
                self._local_free(output.pbData)
            _ = source_buffer, entropy_buffer
        return result

    def protect(self, plaintext: bytes) -> bytes:
        """Return a versioned DPAPI ciphertext bound to this purpose and user."""
        return _PREFIX + self._transform(plaintext, decrypt=False)

    def unprotect(self, ciphertext: bytes) -> bytes:
        """Decrypt a value previously protected for the same purpose and user."""
        if not isinstance(ciphertext, bytes) or not ciphertext.startswith(_PREFIX):
            raise ValueError("unsupported DPAPI ciphertext format")
        return self._transform(ciphertext[len(_PREFIX) :], decrypt=True)
