"""Windows current-token identity adapter for local operator issuance.

This identifies the Windows account attached to the process token. It does not
authenticate a person to a tenant or establish enterprise identity.
"""

from __future__ import annotations

import ctypes
import os
from ctypes import wintypes

from ai_chakravyuh.issuance import ApproverIdentity


class WindowsIdentityUnavailable(RuntimeError):
    """Raised when a Windows account SID cannot be read from the process token."""


def _current_windows_sid() -> str:
    if os.name != "nt":
        raise WindowsIdentityUnavailable("current-token identity is available only on Windows")

    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    advapi.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi.OpenProcessToken.restype = wintypes.BOOL
    advapi.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi.GetTokenInformation.restype = wintypes.BOOL
    advapi.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    advapi.ConvertSidToStringSidW.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    token = wintypes.HANDLE()
    token_user = 1
    if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
        raise WindowsIdentityUnavailable("could not open current process token")
    try:
        needed = wintypes.DWORD()
        advapi.GetTokenInformation(token, token_user, None, 0, ctypes.byref(needed))
        if not needed.value:
            raise WindowsIdentityUnavailable("could not determine current token identity size")
        buffer = ctypes.create_string_buffer(needed.value)
        if not advapi.GetTokenInformation(
            token, token_user, buffer, needed.value, ctypes.byref(needed)
        ):
            raise WindowsIdentityUnavailable("could not read current token identity")
        sid_pointer = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p))[0]
        sid_text = wintypes.LPWSTR()
        if not advapi.ConvertSidToStringSidW(sid_pointer, ctypes.byref(sid_text)):
            raise WindowsIdentityUnavailable("could not convert current token SID")
        try:
            return sid_text.value
        finally:
            kernel.LocalFree(sid_text)
    finally:
        kernel.CloseHandle(token)


def operator_identity_from_sid(*, tenant_id: str, sid: str) -> ApproverIdentity:
    """Map a token SID into the issuance principal format."""
    if not sid.startswith("S-") or not sid[2:].replace("-", "").isdigit():
        raise ValueError("sid must be a Windows SID string")
    return ApproverIdentity(
        tenant_id=tenant_id,
        subject_id=sid,
        scopes=frozenset({"task:approve"}),
    )


def current_operator_identity(*, tenant_id: str) -> ApproverIdentity:
    """Build a local operator identity from the process token's Windows SID.

    Scope is restricted to local task approval and tenant selection remains an
    explicit trusted-operator configuration input.
    """
    return operator_identity_from_sid(tenant_id=tenant_id, sid=_current_windows_sid())
