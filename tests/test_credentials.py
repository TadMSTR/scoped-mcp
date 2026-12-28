"""Tests for credentials.py — env and file credential resolution."""

from __future__ import annotations

import textwrap

import pytest

from scoped_mcp.credentials import resolve_credentials
from scoped_mcp.exceptions import CredentialError

# ── env source ────────────────────────────────────────────────────────────────


def test_env_source_success(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MY_TOKEN", "secret-value")
    result = resolve_credentials("env", ["MY_TOKEN"])
    assert result == {"MY_TOKEN": "secret-value"}


def test_env_source_multiple_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KEY_A", "val-a")
    monkeypatch.setenv("KEY_B", "val-b")
    result = resolve_credentials("env", ["KEY_A", "KEY_B"])
    assert result["KEY_A"] == "val-a"
    assert result["KEY_B"] == "val-b"


def test_env_source_missing_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MISSING_KEY", raising=False)
    with pytest.raises(CredentialError, match="MISSING_KEY"):
        resolve_credentials("env", ["MISSING_KEY"])


def test_env_source_empty_list(monkeypatch: pytest.MonkeyPatch) -> None:
    result = resolve_credentials("env", [])
    assert result == {}


# ── file source ───────────────────────────────────────────────────────────────


def _write_creds_file(tmp_path: object, content: str, mode: int = 0o600) -> str:
    from pathlib import Path

    assert isinstance(tmp_path, Path)
    creds_file = tmp_path / "secrets.yml"
    creds_file.write_text(content)
    creds_file.chmod(mode)
    return str(creds_file)


def test_file_source_success(tmp_path: object) -> None:
    path = _write_creds_file(
        tmp_path,
        textwrap.dedent("""\
        MY_TOKEN: file-secret-value
        OTHER_KEY: other-value
    """),
    )
    result = resolve_credentials("file", ["MY_TOKEN"], file_path=path)
    assert result == {"MY_TOKEN": "file-secret-value"}


def test_file_source_missing_key(tmp_path: object) -> None:
    path = _write_creds_file(tmp_path, "OTHER_KEY: value\n")
    with pytest.raises(CredentialError, match="MY_TOKEN"):
        resolve_credentials("file", ["MY_TOKEN"], file_path=path)


def test_file_source_file_not_found() -> None:
    with pytest.raises(CredentialError, match="not found"):
        resolve_credentials("file", ["MY_TOKEN"], file_path="/nonexistent/path/secrets.yml")


def test_file_source_requires_path() -> None:
    with pytest.raises(CredentialError, match="path"):
        resolve_credentials("file", ["MY_TOKEN"])


def test_file_source_invalid_yaml(tmp_path: object) -> None:
    path = _write_creds_file(tmp_path, ": invalid: yaml: :\n")
    with pytest.raises(CredentialError):
        resolve_credentials("file", ["MY_TOKEN"], file_path=path)


# ── M6: secrets file permission / ownership check ────────────────────────────


def test_file_source_rejects_world_readable(tmp_path: object) -> None:
    path = _write_creds_file(tmp_path, "MY_TOKEN: v\n", mode=0o644)
    with pytest.raises(CredentialError, match="insecure permissions"):
        resolve_credentials("file", ["MY_TOKEN"], file_path=path)


def test_file_source_rejects_group_readable(tmp_path: object) -> None:
    path = _write_creds_file(tmp_path, "MY_TOKEN: v\n", mode=0o640)
    with pytest.raises(CredentialError, match="insecure permissions"):
        resolve_credentials("file", ["MY_TOKEN"], file_path=path)


def test_file_source_rejects_other_readable_only(tmp_path: object) -> None:
    """0o604: other-readable with no group bit, so a group-only mask would miss it
    (vikunja#1219)."""
    path = _write_creds_file(tmp_path, "MY_TOKEN: v\n", mode=0o604)
    with pytest.raises(CredentialError, match="group/other-accessible"):
        resolve_credentials("file", ["MY_TOKEN"], file_path=path)


def test_file_source_rejects_foreign_owner(
    tmp_path: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A 0600 file owned by another uid is refused under strict_permissions."""
    import os

    path = _write_creds_file(tmp_path, "MY_TOKEN: v\n", mode=0o600)
    owner = os.stat(path).st_uid
    monkeypatch.setattr(os, "getuid", lambda: owner + 1)
    with pytest.raises(CredentialError, match=f"owned by uid {owner}"):
        resolve_credentials("file", ["MY_TOKEN"], file_path=path)


def test_file_source_strict_permissions_false_warns(
    tmp_path: object, caplog: pytest.LogCaptureFixture
) -> None:
    import logging

    path = _write_creds_file(tmp_path, "MY_TOKEN: v\n", mode=0o644)
    with caplog.at_level(logging.WARNING, logger="scoped_mcp.credentials"):
        result = resolve_credentials("file", ["MY_TOKEN"], file_path=path, strict_permissions=False)
    assert result == {"MY_TOKEN": "v"}
    assert any("insecure permissions" in r.getMessage() for r in caplog.records)


def test_file_source_0600_passes(tmp_path: object) -> None:
    path = _write_creds_file(tmp_path, "MY_TOKEN: v\n", mode=0o600)
    assert resolve_credentials("file", ["MY_TOKEN"], file_path=path) == {"MY_TOKEN": "v"}


# ── unknown source ────────────────────────────────────────────────────────────


def test_unknown_source_raises() -> None:
    with pytest.raises(CredentialError, match="Unknown credential source"):
        resolve_credentials("magic", ["MY_TOKEN"])  # type: ignore[arg-type]


def test_vault_source_raises_descriptive_error() -> None:
    with pytest.raises(CredentialError, match="VaultCredentialSource"):
        resolve_credentials("vault", ["MY_TOKEN"])  # type: ignore[arg-type]


# ── L2: optional_keys ─────────────────────────────────────────────────────────


def test_env_optional_key_present(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REQUIRED_KEY", "a")
    monkeypatch.setenv("OPTIONAL_KEY", "b")
    result = resolve_credentials("env", ["REQUIRED_KEY"], optional_keys=["OPTIONAL_KEY"])
    assert result == {"REQUIRED_KEY": "a", "OPTIONAL_KEY": "b"}


def test_env_optional_key_absent_does_not_raise(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REQUIRED_KEY", "a")
    monkeypatch.delenv("OPTIONAL_KEY", raising=False)
    result = resolve_credentials("env", ["REQUIRED_KEY"], optional_keys=["OPTIONAL_KEY"])
    assert result == {"REQUIRED_KEY": "a"}


def test_env_required_missing_still_raises_when_optional_present(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("REQUIRED_KEY", raising=False)
    monkeypatch.setenv("OPTIONAL_KEY", "b")
    with pytest.raises(CredentialError, match="REQUIRED_KEY"):
        resolve_credentials("env", ["REQUIRED_KEY"], optional_keys=["OPTIONAL_KEY"])


def test_file_optional_key_present(tmp_path: object) -> None:
    path = _write_creds_file(tmp_path, "REQUIRED_KEY: a\nOPTIONAL_KEY: b\n")
    result = resolve_credentials(
        "file", ["REQUIRED_KEY"], file_path=path, optional_keys=["OPTIONAL_KEY"]
    )
    assert result == {"REQUIRED_KEY": "a", "OPTIONAL_KEY": "b"}


def test_file_optional_key_absent_does_not_raise(tmp_path: object) -> None:
    path = _write_creds_file(tmp_path, "REQUIRED_KEY: a\n")
    result = resolve_credentials(
        "file", ["REQUIRED_KEY"], file_path=path, optional_keys=["OPTIONAL_KEY"]
    )
    assert result == {"REQUIRED_KEY": "a"}


# ── Secrets-file parsing keeps every value off the error (#1892 (id 1975)) ──────────
# 1782faa1547bc521: a tagged scalar (!!int/!!float/!!bool) raised a ValueError or KeyError
# quoting the value, and the parse error's Mark kept the whole file reachable from the
# raised CredentialError. b43e9d8a337baac2: YAML 1.1 typing changed the operator's string.
# 017ba97acd662c67: nothing pinned that the parser's exception stays off the chain.

_SECRET = "s3cr3t-Opaque-Value-9137"


def _assert_nothing_reachable(err: BaseException, secret: str = _SECRET) -> None:
    """The secret is in no part of the error a reporter could render."""
    import traceback

    assert secret not in str(err)
    assert err.__cause__ is None
    assert err.__context__ is None, repr(err.__context__)
    for frame, _lineno in traceback.walk_tb(err.__traceback__):
        for name, value in frame.f_locals.items():
            assert secret not in repr(value), f"frame local {name!r} holds the secret"
            # A Mark's repr shows no buffer, and neither does a list of Marks' (F-05).
            members = value if isinstance(value, list | tuple) else ()
            for held in (value, *members):
                buffer = getattr(held, "buffer", None)
                assert secret not in str(buffer or ""), f"frame local {name!r} holds the file"


@pytest.mark.parametrize("tag", ["!!int", "!!float", "!!bool"])
def test_file_tagged_scalar_is_the_string_written(tmp_path: object, tag: str) -> None:
    path = _write_creds_file(tmp_path, f"MY_TOKEN: {tag} {_SECRET}\n")
    assert resolve_credentials("file", ["MY_TOKEN"], file_path=path) == {"MY_TOKEN": _SECRET}


def test_file_parse_error_names_class_and_position_only(tmp_path: object) -> None:
    path = _write_creds_file(tmp_path, f'MY_TOKEN: {_SECRET}\nBROKEN: "unterminated\n')
    with pytest.raises(CredentialError) as info:
        resolve_credentials("file", ["MY_TOKEN"], file_path=path)
    assert "ScannerError at line" in str(info.value)
    _assert_nothing_reachable(info.value)


def test_file_loader_exception_of_any_class_is_reduced(
    tmp_path: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    import yaml

    def _quoting_load(*args: object, **kwargs: object) -> object:
        raise ValueError(f"invalid literal for int() with base 10: '{_SECRET}'")

    monkeypatch.setattr(yaml, "load", _quoting_load)
    path = _write_creds_file(tmp_path, f"MY_TOKEN: {_SECRET}\n")
    with pytest.raises(CredentialError, match=r"ValueError$") as info:
        resolve_credentials("file", ["MY_TOKEN"], file_path=path)
    _assert_nothing_reachable(info.value)


def test_file_undecodable_bytes_are_a_credential_error(tmp_path: object) -> None:
    from pathlib import Path

    assert isinstance(tmp_path, Path)
    creds_file = tmp_path / "secrets.yml"
    creds_file.write_bytes(f"MY_TOKEN: {_SECRET}\xff\n".encode("latin-1"))
    creds_file.chmod(0o600)
    with pytest.raises(CredentialError, match="UnicodeDecodeError") as info:
        resolve_credentials("file", ["MY_TOKEN"], file_path=str(creds_file))
    _assert_nothing_reachable(info.value)


def test_file_missing_key_error_holds_no_other_value(tmp_path: object) -> None:
    path = _write_creds_file(tmp_path, f"PRESENT_KEY: {_SECRET}\n")
    with pytest.raises(CredentialError, match="MISSING_KEY") as info:
        resolve_credentials("file", ["PRESENT_KEY", "MISSING_KEY"], file_path=path)
    _assert_nothing_reachable(info.value)


def test_file_non_mapping_error_holds_no_value(tmp_path: object) -> None:
    path = _write_creds_file(tmp_path, f"{_SECRET}\n")
    with pytest.raises(CredentialError, match="mapping") as info:
        resolve_credentials("file", ["MY_TOKEN"], file_path=path)
    _assert_nothing_reachable(info.value)


@pytest.mark.parametrize(
    "written",
    ["01234567", "0x1F", "1:30", "yes", "true", "1e3", "2026-12-28", "2026-12-28 10:00:00"],
)
def test_file_value_keeps_the_text_written(tmp_path: object, written: str) -> None:
    path = _write_creds_file(tmp_path, f"MY_TOKEN: {written}\n")
    assert resolve_credentials("file", ["MY_TOKEN"], file_path=path) == {"MY_TOKEN": written}


@pytest.mark.parametrize("written", ["", "~", "null", "Null", "NULL", '""'])
def test_file_empty_or_null_required_value_is_missing(tmp_path: object, written: str) -> None:
    path = _write_creds_file(tmp_path, f"MY_TOKEN: {written}\n")
    with pytest.raises(CredentialError, match=r"Missing credential key.*MY_TOKEN"):
        resolve_credentials("file", ["MY_TOKEN"], file_path=path)


@pytest.mark.parametrize("written", ["", "~", "null"])
def test_file_empty_or_null_optional_value_is_omitted(tmp_path: object, written: str) -> None:
    path = _write_creds_file(tmp_path, f"REQUIRED_KEY: a\nOPTIONAL_KEY: {written}\n")
    result = resolve_credentials(
        "file", ["REQUIRED_KEY"], file_path=path, optional_keys=["OPTIONAL_KEY"]
    )
    assert result == {"REQUIRED_KEY": "a"}


def test_file_quoted_null_is_a_value(tmp_path: object) -> None:
    path = _write_creds_file(tmp_path, 'MY_TOKEN: "null"\n')
    assert resolve_credentials("file", ["MY_TOKEN"], file_path=path) == {"MY_TOKEN": "null"}


# ── a YAML merge key is refused, not read as a literal key (F-02, CR-01) ─────────────
# The loader doesn't flatten `<<`, so the merged keys were absent: a required one was
# reported missing (naming a key the operator wrote), an optional one dropped silently.


@pytest.mark.parametrize("optional", [False, True])
def test_file_merge_key_is_refused(tmp_path: object, optional: bool) -> None:
    path = _write_creds_file(tmp_path, f"defaults: &d\n  API_TOKEN: {_SECRET}\n<<: *d\n")
    required, extra = ([], ["API_TOKEN"]) if optional else (["API_TOKEN"], [])
    with pytest.raises(CredentialError, match=r"merge key \(<<\), which is not supported") as info:
        resolve_credentials("file", required, file_path=path, optional_keys=extra)
    _assert_nothing_reachable(info.value)


def test_file_anchor_without_merge_is_read(tmp_path: object) -> None:
    path = _write_creds_file(tmp_path, f"A_TOKEN: &t {_SECRET}\nB_TOKEN: *t\n")
    assert resolve_credentials("file", ["A_TOKEN", "B_TOKEN"], file_path=path) == {
        "A_TOKEN": _SECRET,
        "B_TOKEN": _SECRET,
    }
