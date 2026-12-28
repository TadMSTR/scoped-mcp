"""Credential provider — reads secrets from env vars or a YAML secrets file.

Credential values are injected into module contexts at startup. They are
never logged, never returned in tool responses, and never exposed in error
messages (only the key name is referenced in errors, never the value).

Security model (2026-04-16 audit, finding M6):
When reading from a YAML secrets file, the module refuses by default to
load a file that is group- or other-readable, or one not owned by the
running user. Operators can opt out by passing ``strict_permissions=False``
(mapped from the manifest), which downgrades the check to a logged warning.
"""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path
from typing import Any

import yaml

from .exceptions import CredentialError

_log = logging.getLogger(__name__)


def resolve_credentials(
    source: str,
    required_keys: list[str],
    file_path: str | None = None,
    strict_permissions: bool = True,
    optional_keys: list[str] | None = None,
) -> dict[str, str]:
    """Resolve a list of credential keys from the configured source.

    Args:
        source: "env" to read from environment variables, "file" to read
                from a YAML secrets file.
        required_keys: credential keys the module cannot start without — a
                missing required key raises ``CredentialError``.
        file_path: path to the YAML secrets file (required when source="file").
        strict_permissions: when True (default), require a secrets file to
                be mode 0600 (no group/other access) and owned by the running
                user. Only applies when source="file".
        optional_keys: credential keys that are loaded if present but do not
                raise if absent. Absent optional keys are simply omitted from
                the returned dict.

    Returns:
        Dict mapping key names to their resolved values. Contains every
        required key; contains optional keys only when the source provided
        a value.

    Raises:
        CredentialError: if a required key is missing or the source is misconfigured.
    """
    opts = list(optional_keys or [])
    if source == "env":
        return _from_env(required_keys, opts)
    elif source == "file":
        if not file_path:
            raise CredentialError("Credential source is 'file' but no path was provided")
        return _from_file(
            required_keys, file_path, strict_permissions=strict_permissions, optional_keys=opts
        )
    elif source == "vault":
        raise CredentialError(
            "Vault credentials must be fetched via VaultCredentialSource before calling "
            "resolve_credentials(). Use filter_vault_credentials() to extract module keys "
            "from the pre-fetched bundle."
        )
    else:
        raise CredentialError(
            f"Unknown credential source: '{source}'. Expected 'env', 'file', or 'vault'"
        )


def _from_env(required_keys: list[str], optional_keys: list[str]) -> dict[str, str]:
    result: dict[str, str] = {}
    missing: list[str] = []

    for key in required_keys:
        value = os.environ.get(key)
        if value is None:
            missing.append(key)
        else:
            result[key] = value

    if missing:
        raise CredentialError(f"Missing required environment variable(s): {', '.join(missing)}")

    for key in optional_keys:
        value = os.environ.get(key)
        if value is not None:
            result[key] = value

    return result


def _from_file(
    required_keys: list[str],
    file_path: str,
    strict_permissions: bool = True,
    optional_keys: list[str] | None = None,
) -> dict[str, str]:
    path = Path(file_path)
    if not path.exists():
        raise CredentialError(f"Secrets file not found: {file_path}")

    _check_secrets_file_permissions(path, strict_permissions=strict_permissions)

    raw = _load_secrets_file(path, file_path)

    if not isinstance(raw, dict):
        del raw  # the whole file, if it is a bare scalar: keep it off the traceback
        raise CredentialError(f"Secrets file '{file_path}' must be a YAML mapping at the top level")

    if "<<" in raw:
        # The loader doesn't flatten YAML merge keys, so the keys `<<: *anchor` would bring
        # in are absent: a required one would be reported missing, an optional one dropped
        # without a word.
        del raw
        raise CredentialError(
            f"Secrets file '{file_path}' uses a YAML merge key (<<), which is not supported: "
            "write each key out"
        )

    result: dict[str, str] = {}
    missing: list[str] = []

    for key in required_keys:
        value = _value_text(raw.get(key))
        if value is None:
            missing.append(key)
        else:
            result[key] = value

    for key in optional_keys or []:
        value = _value_text(raw.get(key))
        if value is not None:
            result[key] = value

    if missing:
        # Every value read so far would sit in this frame's locals, which the raised
        # error's traceback references. Drop them before raising.
        del raw, result, value
        raise CredentialError(f"Missing credential key(s) in '{file_path}': {', '.join(missing)}")

    return result


class _SecretsLoader(yaml.BaseLoader):
    """Every value is the string the operator wrote, or None for an empty or null one.

    SafeLoader's YAML 1.1 typing rewrote secrets (``01234567`` read as octal, ``yes`` as
    True, ``0x1F`` as 31) and turned an empty value into the credential "None", and a
    tagged scalar (``!!int <secret>``) raised a ValueError or KeyError quoting the value
    (#1892 (id 1975)). BaseLoader resolves no tag: an explicit one falls back to the plain
    string. Only null is resolved, so ``KEY:`` and ``KEY: ~`` read as missing, while
    ``KEY: "null"`` is the string. Merge keys (``<<``) are not flattened either: _from_file
    refuses a file that has one.
    """


_SecretsLoader.add_implicit_resolver(
    "tag:yaml.org,2002:null",
    re.compile(r"^(?:~|null|Null|NULL|)$"),
    ["~", "n", "N", ""],
)
_SecretsLoader.add_constructor("tag:yaml.org,2002:null", lambda loader, node: None)


def _value_text(value: Any) -> str | None:
    """The credential text, or None when the key is absent, empty or null."""
    if value is None:
        return None
    text = value if isinstance(value, str) else str(value)
    return text or None


def _load_secrets_file(path: Path, file_path: str) -> Any:
    """Parse the secrets file, reducing any failure to its class and position.

    Never the exception's text: PyYAML's quotes the offending line, and a constructor or
    decode error can quote the value. This message reaches the ops log and
    scoped_mcp_status before any secrets-file value is in the redaction set. Nothing
    raised here can reach the file either: the error is raised outside the handler, so
    it has no ``__context__``, and no local of this frame holds the text or a Mark (whose
    ``buffer`` is the whole document).
    """
    failure: str | None = None
    try:
        return yaml.load(path.read_text(), Loader=_SecretsLoader)
    except Exception as e:
        failure = _parse_failure(e)
    raise CredentialError(f"Failed to parse secrets file '{file_path}': {failure}")


def _parse_failure(exc: BaseException) -> str:
    mark = getattr(exc, "problem_mark", None) or getattr(exc, "context_mark", None)
    line = getattr(mark, "line", None)
    column = getattr(mark, "column", None)
    if isinstance(line, int) and isinstance(column, int):
        return f"{type(exc).__name__} at line {line + 1}, column {column + 1}"
    return type(exc).__name__


def _check_secrets_file_permissions(path: Path, strict_permissions: bool) -> None:
    """Enforce (or warn on) mode 0600 + matching owner for a secrets file.

    Windows has no POSIX uid/mode — the check is skipped there.
    """
    if os.name != "posix":
        return

    st = path.stat()
    mode_bits = st.st_mode & 0o077
    uid_mismatch = st.st_uid != os.getuid()

    problems: list[str] = []
    if mode_bits != 0:
        problems.append(
            f"mode {oct(st.st_mode & 0o777)} is group/other-accessible; run: chmod 600 {path}"
        )
    if uid_mismatch:
        problems.append(f"file is owned by uid {st.st_uid}, not the running user ({os.getuid()})")

    if not problems:
        return

    msg = f"Secrets file '{path}' has insecure permissions: {'; '.join(problems)}"
    if strict_permissions:
        raise CredentialError(
            msg + ". Set strict_permissions=False in the manifest to downgrade this to a warning."
        )
    _log.warning("%s (strict_permissions=False)", msg)


def filter_vault_credentials(
    vault_bundle: dict[str, str],
    required_keys: list[str],
    optional_keys: list[str] | None = None,
) -> dict[str, str]:
    """Extract module-specific keys from a pre-fetched Vault credential bundle.

    Args:
        vault_bundle: the full dict returned by VaultCredentialSource.fetch().
        required_keys: keys the module cannot start without.
        optional_keys: keys that are included if present but not required.

    Returns:
        Dict containing all required keys and any present optional keys.

    Raises:
        CredentialError: if any required key is absent from the bundle.
    """
    missing = [k for k in required_keys if k not in vault_bundle]
    if missing:
        raise CredentialError(
            f"Vault bundle is missing required credential key(s): {', '.join(missing)}"
        )

    result = {k: vault_bundle[k] for k in required_keys}
    for k in optional_keys or []:
        if k in vault_bundle:
            result[k] = vault_bundle[k]
    return result
