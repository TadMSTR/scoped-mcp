"""Validators, constants, and helpers for the InfluxDB module.

Extracted from influxdb.py to keep that file under 300 LOC. These are
private (_-prefixed) — do not re-export from __init__.py.
"""

from __future__ import annotations

import csv
import io
import re
from typing import Any

_FLUX_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_MEASUREMENT_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")
# [0-9], not \d: on str patterns \d matches every Unicode digit, and these reach Flux.
_RFC3339 = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$"
)
_DURATION = re.compile(r"^-?[0-9]+(ns|us|µs|ms|s|m|h|d|w|mo|y)$")

# No =~ / !~: Flux needs a regexp operand there, and a string literal never was one, so
# those ops only ever produced invalid Flux. A regex renderer would be new injection
# surface on the query path; they stay out until something needs them.
_ALLOWED_OPS: frozenset[str] = frozenset({"==", "!=", "<", "<=", ">", ">="})
_LOGICAL_OPS: frozenset[str] = frozenset({"and", "or"})


def _validate_measurement(value: str) -> str:
    if not isinstance(value, str) or not _MEASUREMENT_PATTERN.fullmatch(value):
        raise ValueError(
            f"Invalid measurement name: {value!r}. Must match {_MEASUREMENT_PATTERN.pattern}"
        )
    return value


def _validate_identifier(value: str, kind: str = "identifier") -> str:
    if not isinstance(value, str) or not _FLUX_IDENT.fullmatch(value):
        raise ValueError(f"Invalid {kind}: {value!r}. Must match {_FLUX_IDENT.pattern}")
    return value


def _validate_time(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"Invalid time value: {value!r}")
    v = value.strip()
    if v == "now()":
        return v
    if _RFC3339.fullmatch(v) or _DURATION.fullmatch(v):
        return v
    raise ValueError(
        f"Invalid time value: {value!r}. Expected RFC3339, a duration like -1h, or now()."
    )


_FLUX_ESCAPES = {"\\": "\\\\", '"': '\\"', "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _flux_string(value: str) -> str:
    """Render ``value`` as a Flux string literal that evaluates to exactly ``value``.

    Flux spec, "String literals" (https://docs.influxdata.com/flux/v0/spec/lexical-elements/):
    the escapes are ``\\n \\r \\t \\" \\\\ \\${`` plus ``\\xHH`` bytes. json.dumps is a
    JSON escaper, not a Flux one (code review e8b8299c9a60530a), and it emitted ``\\u``
    escapes, which Flux does not have (d628d9846440e453). One pass, character by
    character, so an escape never gets re-escaped. Other control characters become
    ``\\xHH``; non-ASCII stays as UTF-8.
    """
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("Flux string values must be valid UTF-8 (lone surrogate)") from None
    out = ['"']
    i = 0
    while i < len(value):
        c = value[i]
        if c == "$" and value.startswith("{", i + 1):
            out.append("\\${")
            i += 2
            continue
        if c in _FLUX_ESCAPES:
            out.append(_FLUX_ESCAPES[c])
        elif c < " " or c == "\x7f":
            out.append(f"\\x{ord(c):02x}")
        else:
            out.append(c)
        i += 1
    out.append('"')
    return "".join(out)


def _render_filter_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return repr(value)
    if isinstance(value, str):
        return _flux_string(value)
    raise ValueError(f"Unsupported filter value type: {type(value).__name__}")


def _render_filter(f: dict[str, Any]) -> str:
    if not isinstance(f, dict):
        raise ValueError(f"Each filter must be a dict, got {type(f).__name__}")
    field = f.get("field")
    op = f.get("op")
    value = f.get("value")
    if field is None or op is None or "value" not in f:
        raise ValueError(f"Filter missing required keys (field, op, value): {f!r}")
    _validate_identifier(field, kind="filter field")
    if op not in _ALLOWED_OPS:
        raise ValueError(f"Filter op {op!r} not allowed. Allowed: {sorted(_ALLOWED_OPS)}")
    return f"r.{field} {op} {_render_filter_value(value)}"


# Line-protocol escaping per
# https://docs.influxdata.com/influxdb/v2/reference/syntax/line-protocol/
def _escape_tag(value: str, kind: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"Line-protocol {kind} must be a string, got {type(value).__name__}")
    if "\n" in value or "\r" in value:
        raise ValueError(f"Line-protocol {kind} must not contain newline/carriage return")
    return value.replace("\\", "\\\\").replace(",", "\\,").replace("=", "\\=").replace(" ", "\\ ")


def _render_field_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return f"{value}i"
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, str):
        if "\n" in value or "\r" in value:
            raise ValueError("Field string value must not contain newline/carriage return")
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'
    raise ValueError(f"Unsupported field value type: {type(value).__name__}")


class FluxQueryError(Exception):
    """InfluxDB answered 200 with an in-band error table instead of results."""


_FLUX_ERROR_HEADER = ["", "error", "reference"]


def _parse_flux_csv(csv_text: str) -> list[dict[str, Any]]:
    """Parse annotated CSV returned by the InfluxDB v2 query API.

    Annotated CSV is a sequence of tables. Each starts after a blank line, or with
    its own ``#datatype``/``#group``/``#default`` annotation rows, and has its own
    header row, so a header is read again at each of those boundaries. Fields are
    read with the csv module, so a quoted value holding a comma or newline stays one
    field. The leading annotation column (empty name) is dropped from each row.

    Rows are split only at CR and LF (``newline=""``), the only line breaks InfluxDB's
    CSV writer quotes. ``str.splitlines`` also splits at U+2028, U+0085, ``\x1c`` and
    others, which InfluxDB leaves unquoted inside a value, so a stored value holding one
    could cut its row in two and forge a second row.

    Raises FluxQueryError when a table is Flux's in-band error table, whose header is
    exactly ``,error,reference``: that is a failed query, not data. A data table that
    merely has ``error`` and ``reference`` among its columns is data.
    """
    rows: list[dict[str, Any]] = []
    headers: list[str] | None = None
    in_annotations = False

    for record in csv.reader(io.StringIO(csv_text, newline="")):
        if not record or all(cell == "" for cell in record):
            headers = None  # blank line: the next table brings its own header
            in_annotations = False
            continue
        if record[0].startswith("#"):
            if not in_annotations:
                headers = None  # an annotation group opens a new table
            in_annotations = True
            continue
        in_annotations = False
        if headers is None:
            headers = record
            continue
        row = {h: v for h, v in zip(headers, record, strict=False) if h != ""}
        if headers == _FLUX_ERROR_HEADER:
            message = str(row.get("error", ""))[:500]
            raise FluxQueryError(f"InfluxDB query failed: {message}")
        rows.append(row)

    return rows
