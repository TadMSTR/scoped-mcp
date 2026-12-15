"""Decode candidates for the argument and response filters.

A rule with ``decode: [...]`` matches its pattern against the raw value and against every
decoding of it. Earlier versions decoded only the whole value, strictly, in list order,
and skipped a step that failed. So base64 inside prose or JSON text, line-wrapped,
unpadded or prefixed base64, and ``decode: [base64, url]`` over URL-encoded base64 were
never decoded, and an oversized decode was dropped without a word.

Here:

- a base64 step decodes the whole value (whitespace removed, repadded) and every
  base64-alphabet run in it of at least ``MIN_RUN`` characters; line-wrapped base64 is
  joined first, at every alignment, so a prose word glued to its first line cannot shift
  the decode;
- one round runs per listed step, and each round applies every distinct step to every
  candidate from the round before, so their order in the list does not matter;
- the total decoded output for one value is bounded by ``MAX_DECODED_BYTES``: a base64
  or url decoding counts its decoded bytes, not its text. Past it the value cannot be
  fully scanned and ``Unscannable`` is raised: each filter fails closed on it (the rule's
  action applies), never open.

Work is linear in the value: every pass is a regex scan with possessive runs, and each
round's output is bounded by the cap.
"""

from __future__ import annotations

import base64
import binascii
import re
import urllib.parse
from collections.abc import Iterable

#: Upper bound on decoded text produced for one value, all candidates together. Matches
#: the response filter's text-blob limit. Measured 2026-12-14 over 7 days of forge tool
#: results (5,853 results): the largest total of base64-shaped runs in one result decoded
#: to about 4.8 KB, the largest single run to 61 bytes.
MAX_DECODED_BYTES = 4 * 1024 * 1024

#: Shortest embedded run that is decoded. 8 characters decode to 6 bytes.
MIN_RUN = 8

_RUN = {
    "base64": re.compile(rf"[A-Za-z0-9+/]{{{MIN_RUN},}}+=*+"),
    # Also "+" and "/": urlsafe_b64decode always accepted standard-alphabet input too.
    "urlsafe_base64": re.compile(rf"[A-Za-z0-9_+/-]{{{MIN_RUN},}}+=*+"),
}
_ALPHABET = {
    "base64": re.compile(r"[A-Za-z0-9+/]*+=*+"),
    "urlsafe_base64": re.compile(r"[A-Za-z0-9_+/-]*+=*+"),
}
_WHITESPACE = re.compile(r"\s++")
# A line break with the horizontal whitespace around it: wrapped base64 continues across it.
# Starts only where a run of blanks starts, so a long blank run without a line break is
# scanned once, not again from each of its positions.
_LINE_BREAK = re.compile(r"(?<![ \t])[ \t]*+(?:\r\n|\r|\n)[ \t]*+")


_URLSAFE_TO_STANDARD = str.maketrans("-_", "+/")


class Unscannable(Exception):
    """The value's decodings exceed ``MAX_DECODED_BYTES``: it cannot be fully scanned."""


def _decode_run(run: str, step: str) -> tuple[str, int] | None:
    """Decode one base64 run, tolerating missing or extra padding. None if it is not base64.

    Returns the text and the decoded byte count. The count is what the cap is charged: the
    text replaces each invalid byte with U+FFFD, 3 bytes in UTF-8, so measuring the text
    would charge binary or prose decodings about twice their size.
    """
    body = run.rstrip("=")
    if len(body) % 4 == 1:
        body = body[:-1]  # one stray character cannot be the end of a quantum
    if not body:
        return None
    padded = body + "=" * (-len(body) % 4)
    try:
        if step == "urlsafe_base64":
            raw = base64.b64decode(padded.translate(_URLSAFE_TO_STANDARD), validate=True)
        else:
            raw = base64.b64decode(padded, validate=True)
    except (ValueError, binascii.Error):
        return None
    return raw.decode("utf-8", errors="replace"), len(raw)


def _joined(decoded: list[tuple[str, int]]) -> tuple[str, int]:
    return "\n".join(d for d, _ in decoded), sum(n for _, n in decoded) + len(decoded) - 1


def _base64_outputs(value: str, step: str) -> Iterable[tuple[str, int]]:
    run_re = _RUN[step]
    # The whole value, whitespace removed: the strict decode this filter always did, made
    # tolerant of wrapping and padding, and kept for values shorter than MIN_RUN.
    compact = _WHITESPACE.sub("", value)
    if compact and _ALPHABET[step].fullmatch(compact):
        whole = _decode_run(compact, step)
        if whole is not None:
            yield whole
    # Every run in the value as it stands: base64 after a prefix, inside prose or JSON.
    decoded = [d for m in run_re.finditer(value) if (d := _decode_run(m.group(), step))]
    if decoded:
        yield _joined(decoded)
    # Line-wrapped base64, its lines joined. Joining can glue the end of a prose line to
    # the first base64 line, which shifts the alignment, so every offset is tried.
    joined = _LINE_BREAK.sub("", value)
    if joined != value:
        for offset in range(4):
            decoded = [
                d
                for m in run_re.finditer(joined)
                if len(m.group()) > offset and (d := _decode_run(m.group()[offset:], step))
            ]
            if decoded:
                yield _joined(decoded)


def _step_outputs(value: str, step: str) -> Iterable[tuple[str, int]]:
    """Each decoding of ``value`` under ``step``, with the bytes it is charged to the cap."""
    if step == "url":
        if "%" in value:
            # Charged its decoded bytes, as base64 is: unquote also replaces invalid UTF-8
            # with U+FFFD. surrogatepass: a raw value can carry lone surrogates.
            raw = urllib.parse.unquote_to_bytes(value.encode("utf-8", "surrogatepass"))
            yield urllib.parse.unquote(value), len(raw)
        return
    yield from _base64_outputs(value, step)


def decode_candidates(value: str, steps: Iterable[str]) -> list[str]:
    """``[value, *every decoding of it]`` under ``steps``, in any order.

    One round runs per listed step, and each round applies every distinct step to every
    decoding from the round before. So ``[base64, url]`` and ``[url, base64]`` are
    equivalent, and listing a step twice (``[base64, base64]``) adds a round, which
    reaches base64 nested in base64.

    Raises ``Unscannable`` when the decodings together exceed ``MAX_DECODED_BYTES``.
    """
    steps = list(steps)
    distinct = list(dict.fromkeys(steps))
    candidates = [value]
    if not distinct:
        return candidates
    seen = {value}
    frontier = [value]
    total = 0
    for _ in range(len(steps)):
        produced: list[str] = []
        for candidate in frontier:
            for step in distinct:
                for out, size in _step_outputs(candidate, step):
                    if out in seen:
                        continue
                    total += size
                    if total > MAX_DECODED_BYTES:
                        raise Unscannable
                    seen.add(out)
                    produced.append(out)
        if not produced:
            break
        candidates.extend(produced)
        frontier = produced
    return candidates
