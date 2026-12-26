"""Duplicate manifest keys are refused, and ManifestError text carries no field values."""

from __future__ import annotations

import argparse
import textwrap
from pathlib import Path

import pytest

from scoped_mcp.exceptions import ManifestError
from scoped_mcp.manifest import load_manifest
from scoped_mcp.server import _run_validate

_BASE = """\
agent_type: research
modules:
  filesystem:
    mode: read
    config:
      base_path: /tmp/agents
"""


def _write(tmp_path: Path, content: str) -> str:
    f = tmp_path / "manifest.yml"
    f.write_text(textwrap.dedent(content))
    return str(f)


_DUPLICATES = {
    "top-level hitl": (
        _BASE
        + "hitl:\n  approval_required: [filesystem_read_file]\n"
        + "description: x\n"
        + "hitl: {}\n",
        "hitl",
        (7, 10),
    ),
    "module key": (
        "agent_type: research\n"
        "modules:\n"
        "  filesystem:\n"
        "    mode: read\n"
        "    config: {base_path: /tmp/a}\n"
        "  filesystem:\n"
        "    mode: write\n"
        "    config: {base_path: /}\n",
        "filesystem",
        (3, 6),
    ),
    "nested config key": (
        "agent_type: research\n"
        "modules:\n"
        "  filesystem:\n"
        "    mode: read\n"
        "    config:\n"
        "      base_path: /tmp/a\n"
        "      base_path: /\n",
        "base_path",
        (6, 7),
    ),
    "flow mapping": (
        "agent_type: research\nmodules: {filesystem: {mode: read, mode: write, config: {}}}\n",
        "mode",
        (2, 2),
    ),
    "json": (
        '{"agent_type": "research", "agent_type": "admin", "modules": {}}',
        "agent_type",
        (1, 1),
    ),
}


@pytest.mark.parametrize("case", sorted(_DUPLICATES))
def test_duplicate_key_is_refused_at_load(tmp_path: Path, case: str) -> None:
    text, key, (first, second) = _DUPLICATES[case]
    path = tmp_path / "manifest.yml"
    path.write_text(text)
    with pytest.raises(ManifestError) as exc:
        load_manifest(str(path))
    message = str(exc.value)
    assert repr(key) in message
    assert f"lines {first} and {second}" in message


@pytest.mark.parametrize("case", sorted(_DUPLICATES))
def test_duplicate_key_is_refused_by_validate(tmp_path: Path, case: str, capsys) -> None:
    text, key, _ = _DUPLICATES[case]
    path = tmp_path / "manifest.yml"
    path.write_text(text)
    with pytest.raises(SystemExit) as exc:
        _run_validate(argparse.Namespace(manifest=str(path)))
    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert "INVALID:" in err
    assert repr(key) in err


def test_yaml_merge_key_override_is_not_a_duplicate(tmp_path: Path) -> None:
    """``<<: *anchor`` then an explicit key is YAML's override, not a repeated key."""
    path = _write(
        tmp_path,
        """\
        agent_type: research
        x-defaults: &fs
          mode: read
          config: {base_path: /tmp/a}
        modules:
          filesystem:
            <<: *fs
            mode: write
        """,
    )
    with pytest.raises(ManifestError) as exc:
        load_manifest(path)
    # Refused for the unknown top-level field, not for a duplicate.
    assert "duplicate" not in str(exc.value)
    assert "failed validation" in str(exc.value)


def test_same_key_in_sibling_mappings_is_fine(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        """\
        agent_type: research
        modules:
          filesystem:
            mode: read
            config: {base_path: /tmp/a}
          filesystem_2:
            type: filesystem
            mode: read
            config: {base_path: /tmp/b}
        """,
    )
    load_manifest(path)


def test_expanded_duplicate_key_does_not_print_the_expanded_value(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = "hunter2-very-secret-value"
    monkeypatch.setenv("SECRET_KEY_NAME", secret)
    path = _write(
        tmp_path,
        """\
        agent_type: research
        modules: {}
        ${SECRET_KEY_NAME}: 1
        ${SECRET_KEY_NAME}: 2
        """,
    )
    with pytest.raises(ManifestError) as exc:
        load_manifest(path)
    assert secret not in str(exc.value)
    assert "lines 3 and 4" in str(exc.value)


# ── ManifestError text carries no field values ────────────

_SECRET = "s3cr3t-T0KEN-value-9f8e7d"


def test_validation_error_text_omits_the_expanded_value(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A ${TOKEN} expanded into a field that fails pydantic validation."""
    monkeypatch.setenv("PROBE_TOKEN", _SECRET)
    path = _write(
        tmp_path,
        """\
        agent_type: research
        modules: {}
        hitl:
          approval_required: [x]
          notify:
            url: "${PROBE_TOKEN}"
        """,
    )
    with pytest.raises(ManifestError) as exc:
        load_manifest(path)
    assert "failed validation" in str(exc.value)
    assert _SECRET not in str(exc.value)
    assert _SECRET not in repr(exc.value)


def test_yaml_error_text_omits_the_expanded_value(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unquoted ${TOKEN} whose value breaks the YAML structure."""
    monkeypatch.setenv("PROBE_TOKEN", _SECRET + ": [unclosed")
    path = _write(
        tmp_path,
        """\
        agent_type: research
        modules: {}
        description: ${PROBE_TOKEN}
        """,
    )
    with pytest.raises(ManifestError) as exc:
        load_manifest(path)
    assert "YAML syntax error" in str(exc.value)
    assert _SECRET not in str(exc.value)


# ── inline merge values are checked; a key overlapping a ${VAR} value is not shown ──


@pytest.mark.parametrize(
    "doc",
    [
        "agent_type: research\nmodules: {}\nx: {<<: {hitl: {a: 1}, hitl: {}}}\n",
        "agent_type: research\nmodules: {}\nx: {<<: [{k: 1}, {k: 1, k: 3}]}\n",
        "agent_type: research\nmodules: {}\nx: {<<: {<<: {k: 1, k: 2}}}\n",
    ],
    ids=["inline-merge", "merge-sequence", "nested-merge"],
)
def test_duplicate_inside_an_inline_merge_value_is_refused(tmp_path: Path, doc: str) -> None:
    with pytest.raises(ManifestError, match="repeats key"):
        load_manifest(_write(tmp_path, doc))


def test_anchored_merge_used_twice_is_not_a_duplicate(tmp_path: Path) -> None:
    doc = "agent_type: research\nmodules: {}\na: &a {k: 1}\nx: {<<: [*a, *a], j: 2}\n"
    with pytest.raises(ManifestError) as exc:
        load_manifest(_write(tmp_path, doc))
    assert "repeats key" not in str(exc.value)


@pytest.mark.parametrize(
    "doc",
    [
        # The anchor merges a key and overrides it, and is then merged again: PyYAML has
        # already flattened it in place, so its node holds the key twice.
        "agent_type: research\nmodules: {}\n"
        "b: &b {k: 1, j: 1}\nm: &m {<<: *b, k: 2}\nx: {<<: *m}\n",
        # The same, flattened by an inline merge before it is ever constructed.
        "agent_type: research\nmodules: {}\n"
        "b: &b {k: 1}\nx: {<<: &m {<<: *b, k: 2}}\ny: {<<: *m}\n",
    ],
    ids=["constructed-anchor", "inline-anchor"],
)
def test_merging_an_anchor_that_overrides_a_merged_key_is_not_a_duplicate(
    tmp_path: Path, doc: str
) -> None:
    with pytest.raises(ManifestError) as exc:
        load_manifest(_write(tmp_path, doc))
    assert "repeats key" not in str(exc.value)


def test_merged_anchors_load_as_safe_load_does() -> None:
    import yaml

    from scoped_mcp.manifest import _StrictSafeLoader

    doc = (
        "b: &b {k: 1, j: 1}\nm: &m {<<: *b, k: 2}\nx: {<<: *m}\n"
        "y: {<<: &n {<<: *b, k: 3}}\nz: {<<: *n}\n"
    )
    # The strict loader only refuses; what it loads is exactly what safe_load gives.
    assert yaml.load(doc, Loader=_StrictSafeLoader) == yaml.safe_load(doc)


def test_duplicate_in_an_anchor_is_refused_even_when_merged_later(tmp_path: Path) -> None:
    doc = "agent_type: research\nmodules: {}\nb: &b {k: 1, k: 2}\nx: {<<: *b}\n"
    with pytest.raises(ManifestError, match="repeats key"):
        load_manifest(_write(tmp_path, doc))


def test_key_equal_to_a_substituted_value_is_not_shown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The value is a substring of the placeholder's own name, so "key in source" holds.
    monkeypatch.setenv("PROBE_TOKEN", "TOKEN")
    path = _write(
        tmp_path, "agent_type: research\nmodules: {}\n${PROBE_TOKEN}: 1\n${PROBE_TOKEN}: 2\n"
    )
    with pytest.raises(ManifestError) as exc:
        load_manifest(path)
    assert "<key not shown>" in str(exc.value)
    assert "'TOKEN'" not in str(exc.value)


def test_key_containing_a_substituted_value_is_not_shown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The key is longer than the substituted value and contains it, and appears literally
    # in the source: only the "value inside key" check holds it back.
    monkeypatch.setenv("PROBE_SEED", "sekritval")
    doc = (
        "agent_type: research\nmodules: {}\n"
        "note: sekritvalx\n"
        "m:\n  ${PROBE_SEED}x: 1\n  sekritvalx: 2\n"
    )
    with pytest.raises(ManifestError) as exc:
        load_manifest(_write(tmp_path, doc))
    assert "<key not shown>" in str(exc.value)
    assert "sekritval" not in str(exc.value)


def test_key_straddling_literal_text_and_a_substituted_value_is_not_shown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The duplicate key `prefix` is literal `pre` plus the first part of a substituted
    # value. The value check misses it (the key neither contains nor is contained in the
    # whole value), so only "key in source" holds it back: `prefix` is not in the source.
    monkeypatch.setenv("PROBE_SPLIT", "fix: 1\nz")
    path = _write(
        tmp_path, "agent_type: research\nmodules: {}\npre${PROBE_SPLIT}: 2\npre${PROBE_SPLIT}: 3\n"
    )
    with pytest.raises(ManifestError) as exc:
        load_manifest(path)
    assert "<key not shown>" in str(exc.value)
    assert "'prefix'" not in str(exc.value)


@pytest.mark.parametrize("key", ["k" * 65, "two words", "a:b"])
def test_key_that_is_not_a_plain_name_is_not_shown(tmp_path: Path, key: str) -> None:
    # In the source, and no ${VAR} in play: only the plain-name check holds it back.
    quoted = f"'{key}'"
    path = _write(tmp_path, f"agent_type: research\nmodules: {{}}\n{quoted}: 1\n{quoted}: 2\n")
    with pytest.raises(ManifestError) as exc:
        load_manifest(path)
    assert "<key not shown>" in str(exc.value)
    assert key not in str(exc.value)


def test_plain_name_of_64_characters_is_shown(tmp_path: Path) -> None:
    key = "k" * 64
    path = _write(tmp_path, f"agent_type: research\nmodules: {{}}\n{key}: 1\n{key}: 2\n")
    with pytest.raises(ManifestError, match=f"repeats key '{key}'"):
        load_manifest(path)


_LIMITS_BASE = "agent_type: research\nmodules:\n  ntfy: {}\nrate_limits: "


def test_global_alone_loads(tmp_path: Path) -> None:
    m = load_manifest(_write(tmp_path, _LIMITS_BASE + "{global: 10/minute}\n"))
    assert m.rate_limits is not None
    assert m.rate_limits.global_limit == "10/minute"


@pytest.mark.parametrize(
    "limits",
    [
        "{global: 10/minute, global_limit: 99/minute}",
        "{global_limit: 99/minute, global: 10/minute}",
    ],
)
def test_global_and_global_limit_together_are_refused(tmp_path: Path, limits: str) -> None:
    # Two names for one field: one would silently replace the other.
    with pytest.raises(ManifestError, match="failed validation"):
        load_manifest(_write(tmp_path, _LIMITS_BASE + limits + "\n"))
