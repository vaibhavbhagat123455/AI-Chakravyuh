import os

import pytest

from ai_chakravyuh.windows_key_protection import WindowsDpapiKeyStore, WindowsDpapiProtector


@pytest.mark.skipif(os.name != "nt", reason="Windows DPAPI is OS-specific")
def test_dpapi_roundtrip_and_purpose_binding() -> None:
    secret = b"test-only synthetic credential key"
    ciphertext = WindowsDpapiProtector("credential-broker-test").protect(secret)

    assert ciphertext != secret
    assert WindowsDpapiProtector("credential-broker-test").unprotect(ciphertext) == secret
    with pytest.raises(OSError):
        WindowsDpapiProtector("different-purpose").unprotect(ciphertext)


@pytest.mark.skipif(os.name != "nt", reason="Windows DPAPI is OS-specific")
def test_dpapi_rejects_changed_ciphertext_and_bad_input() -> None:
    protector = WindowsDpapiProtector("audit-key-test")
    ciphertext = protector.protect(b"checkpoint key")
    altered = ciphertext[:-1] + bytes([ciphertext[-1] ^ 0x01])

    with pytest.raises(OSError):
        protector.unprotect(altered)
    with pytest.raises(ValueError, match="unsupported"):
        protector.unprotect(b"unknown-format")
    with pytest.raises(ValueError, match="1 byte to 1 MiB"):
        protector.protect(b"")


def test_dpapi_constructor_rejects_empty_purpose() -> None:
    if os.name == "nt":
        with pytest.raises(ValueError, match="purpose"):
            WindowsDpapiProtector("")
    else:
        with pytest.raises(OSError, match="only on Windows"):
            WindowsDpapiProtector("test")


@pytest.mark.skipif(os.name != "nt", reason="Windows DPAPI is OS-specific")
def test_dpapi_key_store_persists_without_exposing_or_replacing_key(tmp_path) -> None:
    path = tmp_path / "checkpoint.dpapi"
    first_store = WindowsDpapiKeyStore(path, "checkpoint-key-test")
    first_key = first_store.load_or_create()

    assert len(first_key) == 32
    assert path.read_bytes() != first_key
    assert WindowsDpapiKeyStore(path, "checkpoint-key-test").load_or_create() == first_key
    with pytest.raises(OSError):
        WindowsDpapiKeyStore(path, "different-key-purpose").load_or_create()
