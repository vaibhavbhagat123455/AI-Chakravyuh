import pytest

from ai_chakravyuh import operator_identity


def test_sid_maps_to_single_local_approval_scope() -> None:
    identity = operator_identity.operator_identity_from_sid(
        tenant_id="tenant-local", sid="S-1-5-21-123-456-789-1001"
    )
    assert identity.tenant_id == "tenant-local"
    assert identity.subject_id == "S-1-5-21-123-456-789-1001"
    assert identity.scopes == frozenset({"task:approve"})


@pytest.mark.parametrize("sid", ["", "operator", "S-1-x", "S-1-5-21-nope"])
def test_invalid_sid_is_rejected(sid: str) -> None:
    with pytest.raises(ValueError, match="Windows SID"):
        operator_identity.operator_identity_from_sid(tenant_id="tenant-local", sid=sid)


def test_non_windows_does_not_fall_back_to_username(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(operator_identity.os, "name", "posix")
    with pytest.raises(operator_identity.WindowsIdentityUnavailable, match="only on Windows"):
        operator_identity.current_operator_identity(tenant_id="tenant-local")


def test_current_identity_uses_token_sid(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        operator_identity, "_current_windows_sid", lambda: "S-1-5-21-111-222-333-1001"
    )
    identity = operator_identity.current_operator_identity(tenant_id="tenant-local")
    assert identity.subject_id == "S-1-5-21-111-222-333-1001"
