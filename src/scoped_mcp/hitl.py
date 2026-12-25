"""Human-in-the-loop approval middleware (v1.1 — reject-then-wait).

When an agent calls a tool whose name matches an ``approval_required`` glob
pattern, the proxy rejects the call immediately, writes a payload to the
shared state backend, and sends a notification to the configured operator
channel. The agent receives a ``HitlRejectedError`` containing the approval
ID and retry instructions.

The operator approves via the CLI (``scoped-mcp hitl approve <id>``), which
writes a one-time pre-approval token to state. On the agent's next call to
the same tool, the middleware finds the token, consumes it (deletes it), and
forwards the call upstream.

With ``hitl.signing.mode: enforce`` the token's *value* must be an Ed25519
statement signed by the approver key (``hitl_signing``), written by
``scoped-mcp-approve`` (``hitl_approver``). Every unsigned writer — the CLI
approve, ``POST /hitl/approve`` and ``scoped_mcp_hitl_confirm`` — is then
refused or not registered, and a token that fails verification counts as no
approval at all. ``observe`` verifies and logs but still accepts; ``off``
(default) is the behaviour described above.

This replaces the v1.0 suspend-and-wait design, which blocked the MCP
connection while waiting for a pub/sub decision. In a Claude session, the
blocked tool call prevented any other tools from running — including the
CLI approval command — causing a session deadlock.

When the tool name matches a ``shadow`` pattern, the call is logged with a
sanitised argument summary and returns a synthetic empty-success response
without ever reaching the underlying module — useful for observing what an
agent would do before enabling a tool.

Approval ID format: ``"{agent_id}.{uuid_hex_12}"``. Encoding the agent_id
into the user-visible ID lets the operator CLI find the agent's prefix in
Dragonfly without a separate lookup key. The UUID portion makes the ID
unguessable.

State keys (under the agent-scoped prefix in DragonflyBackend):
- ``hitl:{approval_id}`` — JSON payload, TTL = ``timeout_seconds``
- ``hitl:preapproved:{tool_name}:{args_hash}`` — one-time approval token,
  TTL = ``PREAPPROVAL_TTL_SECONDS``

Security invariants:
- Argument values pass through ``audit._sanitize_value`` before notification
  or storage. Operators see redacted summaries, never raw values.
- The agent-facing rejection message is generic — it does not reveal which
  pattern matched or any operator-side reasoning beyond the approval ID.
- HITL fails closed: backend errors during ``set_with_ttl`` bubble up to the
  agent as a ``HitlRejectedError`` rather than silently forwarding the call.
- Pre-approval tokens are one-time-use: consumed on first matching retry.
- Under signing, a signed approval_id is accepted at most once per process
  for its lifetime, even if its bytes are written back to state (replay).
"""

from __future__ import annotations

import contextlib
import fnmatch
import hashlib
import json
import secrets
import time
import uuid
from collections.abc import Callable
from typing import Any

import structlog

from . import hitl_events
from .audit import _sanitize_value
from .exceptions import HitlRejectedError
from .hitl_notify import Notifier
from .hitl_signing import REASON_REPLAYED, ConsumedSet, verify_statement
from .state import StateBackend

_log = structlog.get_logger("audit")

# Length of the random portion of the approval ID — short enough to be
# easily quoted in a notification, long enough (48 bits) to be unguessable
# under the lifetime of a single approval window.
_APPROVAL_ID_HEX_LEN = 12

# TTL for the pre-approval token written by the CLI on approve. Must be long
# enough for the agent to retry after receiving the approval notification,
# but short enough that stale tokens don't accumulate.
# Set to 300 s (matching the default hitl.timeout_seconds) so the agent has
# the full approval window to retry — 60 s was too short for a Claude session
# where the agent may do several reasoning steps before retrying.
PREAPPROVAL_TTL_SECONDS = 300

# Synthetic response returned for shadow-mode calls.
_SHADOW_RESPONSE: dict[str, Any] = {
    "shadow": True,
    "message": "tool call shadowed — no upstream invocation",
}


def _build_arguments_summary(kwargs: dict[str, Any]) -> dict[str, Any]:
    """Apply audit redaction to every argument value for operator-facing display.

    Reuses the structlog sanitiser to honour the same redaction rules as the
    rest of the audit pipeline (sensitive keys redacted, long strings
    truncated, JWT/bearer/vault tokens stripped from free text).
    """
    return {k: _sanitize_value(v, k) for k, v in kwargs.items()}


def _generate_approval_id(agent_id: str) -> str:
    suffix = uuid.uuid4().hex[:_APPROVAL_ID_HEX_LEN]
    return f"{agent_id}.{suffix}"


_UNHASHABLE = "unhashable"


def _canonical_args_digest(kwargs: dict[str, Any]) -> str:
    """Full SHA-256 (64 hex chars) of the canonical JSON of tool call arguments.

    This is the one hash function; ``_canonical_args_hash`` is its prefix. The full
    digest is what a signed approval binds to: the requesting agent chooses both the
    arguments it shows and the ones it runs, so a truncated hash would let it search
    for two argument sets that collide (a birthday search on 64 bits is ~2^32 work).

    Uses sorted keys for stability and ``default=str`` to handle non-JSON-serializable
    values deterministically. Fails to "unhashable" on serialisation error — callers
    treat this as a cache miss and re-trigger approval.
    """
    try:
        canonical = json.dumps(kwargs, sort_keys=True, default=str)
        return hashlib.sha256(canonical.encode()).hexdigest()
    except Exception:
        return _UNHASHABLE


def _short_args_hash(digest: str) -> str:
    return digest if digest == _UNHASHABLE else digest[:16]


def _canonical_args_hash(kwargs: dict[str, Any]) -> str:
    """Stable 16-char hex hash of tool call arguments for pre-approval binding.

    Binds the pre-approval token to the exact arguments the operator saw, so
    approving ``run_command(command="ls")`` cannot authorize a later call with
    different arguments during the 60-second TTL window (H-01).

    Only a state-key selector. It is NOT collision-resistant against an agent that
    chooses both argument sets; anything cryptographic binds the full
    ``_canonical_args_digest`` instead.
    """
    return _short_args_hash(_canonical_args_digest(kwargs))


def _canonical_arguments(kwargs: dict[str, Any]) -> Any:
    """The arguments exactly as ``_canonical_args_hash`` serialises them.

    Round-tripping through the same ``json.dumps`` call means that hashing the
    returned value again yields the same ``args_hash``, so an approver holding
    only the stored record can verify the binding. ``None`` when the arguments
    are unhashable; the approver then refuses rather than guessing.
    """
    try:
        return json.loads(json.dumps(kwargs, sort_keys=True, default=str))
    except Exception:
        return None


def _preapproval_key(tool_name: str, args_hash: str) -> str:
    """State key for a one-time pre-approval token bound to (tool, args)."""
    return f"hitl:preapproved:{tool_name}:{args_hash}"


# Entropy for the one-time approval token (OTP). token_urlsafe(32) is 256 bits,
# well above the 128-bit floor in the plan, and URL-safe so a courier can paste
# it into CloudCLI without escaping (Phase 2).
_OTP_BYTES = 32


def _otp_key(approval_id: str) -> str:
    """State key for the one-time approval token bound to an approval_id.

    The plaintext OTP lives ONLY here (Dragonfly, agent-scoped, short TTL). It is
    never placed in the operator notification, because the requesting agent can
    read its own notify room — the single most important invariant of the design.
    Only its hash is persisted to the Postgres audit row.
    """
    return f"hitl:otp:{approval_id}"


def _issued_key(approval_id: str) -> str:
    """State key remembering that this agent issued ``approval_id``, and when it lapses.

    The pending record vanishes the same way whether it expired or was decided, so on its
    own a missing record cannot tell an expired id from a wrong one (vikunja#628 option
    E). This marker outlives the pending record by ``ISSUED_MARKER_GRACE_SECONDS`` and
    holds either ``{"expires_at": <epoch>}`` or, once anyone decides the request,
    ``{"decided": true}``. It authorises nothing: the worst a forged one does is change
    which failure status an approve of a missing record reports.
    """
    return f"hitl:issued:{approval_id}"


# How long the issued marker outlives the request's timeout. Past this, an expired id
# reads as not_found again; an hour covers any conversation that lost track of one.
ISSUED_MARKER_GRACE_SECONDS = 3600

# Value written over the issued marker by every path that decides a request.
ISSUED_MARKER_DECIDED = json.dumps({"decided": True})

# Keys that share the ``hitl:`` namespace with pending records but are not pending records.
# Anything that scans ``hitl:*.*`` for pending approvals must skip them: their values are
# not approval records (the deny tombstone's is the bare string "1").
SIDE_KEY_MARKERS = (":preapproved:", ":otp:", ":denied:", ":issued:")


def is_side_key(key: str) -> bool:
    return any(m in key for m in SIDE_KEY_MARKERS)


def _generate_otp() -> str:
    return secrets.token_urlsafe(_OTP_BYTES)


class HitlMiddleware:
    """Tool-call middleware enforcing approval and shadow-mode policy."""

    def __init__(
        self,
        state: StateBackend,
        agent_id: str,
        agent_type: str,
        approval_required: list[str],
        shadow: list[str],
        timeout_seconds: int,
        notifier: Notifier,
        signing_mode: str = "off",
        public_key: Any = None,
        approve_hint: str | None = None,
        reconciler: hitl_events.HitlReconciler | None = None,
    ) -> None:
        if signing_mode not in ("off", "observe", "enforce"):
            raise ValueError(f"unknown signing_mode {signing_mode!r}")
        if signing_mode != "off" and public_key is None:
            raise ValueError(f"signing_mode {signing_mode!r} requires a public key")
        self._state = state
        self._agent_id = agent_id
        self._agent_type = agent_type
        self._approval_patterns = list(approval_required)
        self._shadow_patterns = list(shadow)
        self._timeout = timeout_seconds
        self._notifier = notifier
        self._signing_mode = signing_mode
        self._public_key = public_key
        self._approve_hint = approve_hint
        # One per process. The middleware is the only consumer of approvals, so
        # this covers every entry point — see hitl_signing.ConsumedSet.
        self._consumed = ConsumedSet()
        # Present only when HITL events are on. Started lazily on the first call,
        # because that is the first moment this object is on a running event loop.
        self._reconciler = reconciler

    @staticmethod
    def _matches(tool_name: str, patterns: list[str]) -> bool:
        return any(fnmatch.fnmatch(tool_name, p) for p in patterns)

    async def __call__(
        self,
        agent_ctx: Any,
        tool_name: str,
        kwargs: dict[str, Any],
        call_next: Callable[[], Any],
    ) -> Any:
        if self._reconciler is not None:
            self._reconciler.ensure_started()
        # Shadow takes precedence — if a tool is shadowed AND in approval_required,
        # we never want to forward the call regardless of the operator decision.
        if self._matches(tool_name, self._shadow_patterns):
            return await self._handle_shadow(tool_name, kwargs)

        if self._matches(tool_name, self._approval_patterns):
            return await self._handle_approval(tool_name, kwargs, call_next)

        return await call_next()

    async def _handle_shadow(self, tool_name: str, kwargs: dict[str, Any]) -> Any:
        summary = _build_arguments_summary(kwargs)
        _log.warning(
            "hitl_shadowed",
            agent_id=self._agent_id,
            tool=tool_name,
            arguments_summary=summary,
        )
        return _SHADOW_RESPONSE

    def _accept_preapproval(
        self, tool_name: str, args_sha256: str, raw: str
    ) -> tuple[bool, str | None, str | None]:
        """Decide whether a claimed pre-approval token authorises this call.

        Returns ``(accepted, signed_approval_id, refusal_reason)``.
        ``signed_approval_id`` is set only when a valid signed statement was
        presented and has now been consumed. ``refusal_reason`` is the
        hitl_signing reason constant when verification failed (even under
        ``observe``, where the token is still accepted), else None. Rejections
        log a reason class and never the values compared.
        """
        if self._signing_mode == "off":
            return True, None, None

        result = verify_statement(
            raw,
            public_key=self._public_key,
            agent_id=self._agent_id,
            tool=tool_name,
            args_sha256=args_sha256,
        )
        reason = result.reason
        if result.ok and result.approval_id is not None:
            if self._consumed.contains(result.approval_id):
                reason = REASON_REPLAYED
            else:
                assert result.expires_at is not None
                self._consumed.add(result.approval_id, result.expires_at)
                _log.warning(
                    "hitl_signature_ok",
                    agent_id=self._agent_id,
                    tool=tool_name,
                    approval_id=result.approval_id,
                    signing_mode=self._signing_mode,
                )
                return True, result.approval_id, None

        accepted = self._signing_mode == "observe"
        _log.warning(
            "hitl_signature_rejected",
            agent_id=self._agent_id,
            tool=tool_name,
            reason=reason,
            signing_mode=self._signing_mode,
            accepted=accepted,
        )
        return accepted, None, reason

    async def _handle_approval(
        self,
        tool_name: str,
        kwargs: dict[str, Any],
        call_next: Callable[[], Any],
    ) -> Any:
        # Check for a pre-approval token written by the operator CLI after
        # approving a previous rejected call for this tool.
        # The token is bound to (tool_name, args_hash) so approving one call
        # cannot authorize a different call with different arguments (H-01).
        args_digest = _canonical_args_digest(kwargs)
        args_hash = _short_args_hash(args_digest)
        pre_key = _preapproval_key(tool_name, args_hash)
        # Claim atomically (GETDEL) — one-time use, and no window in which a
        # concurrent retry can read the same token before it is deleted.
        preapproved = await self._state.get_delete(pre_key)
        accepted, signed_approval_id, refusal = (
            self._accept_preapproval(tool_name, args_digest, preapproved)
            if preapproved is not None
            else (False, None, None)
        )
        if refusal is not None:
            await hitl_events.refused(
                agent_id=self._agent_id,
                tool=tool_name,
                reason=refusal,
                accepted=accepted,
                signing_mode=self._signing_mode,
            )
        if accepted:
            assert preapproved is not None
            _log.warning(
                "hitl_preapproved",
                agent_id=self._agent_id,
                tool=tool_name,
            )

            # Best-effort: mark the audit row "consumed" now that the one-time
            # token has actually been used, so a later reconcile pass doesn't
            # see a stale "approved" row and re-nudge an already-resolved
            # session (SMCP-39). Fail-open on a missing/malformed approval_id
            # (e.g. a pre-JSON-format legacy token still live from before an
            # upgrade) — that must never block the call from proceeding, only
            # skip the audit update.
            #
            # A signed approval never passed through "approved": the approver has
            # no database access, so its row goes straight from pending to
            # consumed, and the channel is recorded here instead.
            approval_id, signed = signed_approval_id, signed_approval_id is not None
            if not signed:
                with contextlib.suppress(json.JSONDecodeError, AttributeError, TypeError):
                    approval_id = json.loads(preapproved).get("approval_id")
                # The unsigned token's id is whatever its writer put there. Only this
                # agent's own requests may be resolved from it (round 2 R2-04), as the
                # endpoint's _belongs_to_agent check does: another agent's row is never
                # touched, and a malformed id resolves nothing.
                if not (
                    isinstance(approval_id, str)
                    and "." in approval_id
                    and approval_id.rsplit(".", 1)[0] == self._agent_id
                ):
                    approval_id = None
            if approval_id:
                try:
                    from .registry_db import get_registry

                    registry = await get_registry()
                    if signed:
                        await registry.resolve_hitl_approval(
                            approval_id,
                            "consumed",
                            expected_state="pending",
                            resolved_via="signed_approver",
                        )
                    # The endpoint moves the row to "approved" first. The operator CLI
                    # (`scoped-mcp hitl approve`) never touches the registry, so its row is
                    # still "pending" here; without the fallback it stayed pending and the
                    # reconcile later closed it as expired (audit F-06).
                    elif not await registry.resolve_hitl_approval(
                        approval_id, "consumed", expected_state="approved"
                    ):
                        await registry.resolve_hitl_approval(
                            approval_id,
                            "consumed",
                            expected_state="pending",
                            resolved_via="unsigned_token",
                        )
                except Exception as e:  # fail-open — audit must never block the call
                    _log.warning(
                        "hitl_consumed_resolve_failed",
                        approval_id=approval_id,
                        error=type(e).__name__,
                    )

            # The approval is being used: this is the moment it took effect. A signed
            # approval that is never redeemed is not "approved" in this sense; it
            # becomes hitl.closed{expired} once the reconcile sees its row time out.
            await hitl_events.approved(
                approval_id=approval_id if isinstance(approval_id, str) else None,
                agent_id=self._agent_id,
                tool=tool_name,
                signing_mode=self._signing_mode,
            )
            return await call_next()

        # No pre-approval found — register the request and reject immediately.
        approval_id = _generate_approval_id(self._agent_id)
        approval_key = f"hitl:{approval_id}"
        summary = _build_arguments_summary(kwargs)

        record: dict[str, Any] = {
            "tool": tool_name,
            "agent_id": self._agent_id,
            "agent_type": self._agent_type,
            "arguments_summary": summary,
            "args_hash": args_hash,
            "approval_id": approval_id,
            "timestamp": time.time(),
            "timeout_seconds": self._timeout,
        }
        if self._signing_mode != "off":
            # The approver must be able to check what it signs. The agent can
            # write this record too, so a summary beside a hash would let it pair
            # a harmless summary with the hash of harmful arguments. The approver
            # recomputes the digest from these canonical arguments, refuses on a
            # mismatch, and displays what it actually hashed. The values are
            # already in the calling agent's context, so storing them exposes
            # nothing new to that agent. Only stored when signing is on, so
            # deployments with signing off keep today's record exactly.
            record["arguments"] = _canonical_arguments(kwargs)
            record["args_sha256"] = args_digest
        payload = json.dumps(record)

        # Mint the one-time approval token (OTP). It is written to the SAME
        # backend, inside the same fail-closed try, so a backend outage denies the
        # call rather than leaving an approvable request with no token. The OTP is
        # stored server-side only; it is NEVER sent to the notification channel.
        otp = _generate_otp()
        otp_key = _otp_key(approval_id)

        try:
            await self._state.set_with_ttl(approval_key, payload, self._timeout)
            await self._state.set_with_ttl(otp_key, otp, self._timeout)
        except Exception as e:
            _log.error(
                "hitl_state_write_failed",
                approval_id=approval_id,
                error=type(e).__name__,
            )
            # Don't chain via ``from e`` — the underlying exception type is an
            # operational fingerprint we should not surface to the agent.
            raise HitlRejectedError("approval rejected: state backend unavailable") from None

        # Best-effort, and outside the fail-closed write above: the marker only lets a later
        # approve of a lapsed id say `expired` instead of `not_found`. Losing it changes a
        # status message, never the gate.
        try:
            await self._state.set_with_ttl(
                _issued_key(approval_id),
                json.dumps({"expires_at": record["timestamp"] + self._timeout}),
                self._timeout + ISSUED_MARKER_GRACE_SECONDS,
            )
        except Exception as e:
            _log.warning(
                "hitl_issued_marker_write_failed",
                approval_id=approval_id,
                error=type(e).__name__,
            )

        # Best-effort audit row (fail-open): only the OTP *hash* is persisted, so
        # the audit table can never be used to replay an approval. A DB outage must
        # not turn a correct reject into an error — the security decision is already
        # enforced by the Dragonfly OTP above.
        try:
            from .registry_db import get_registry, hash_otp
            from .session import attribute_current_call

            # Attribute the approval to the run that launched this agent. Returns
            # None — and the column is then correctly NULL — for an interactive
            # session with no launcher-minted id, for a disabled registry, or for
            # a failed session upsert. It returns an id only once the matching
            # ``sessions`` row exists, which is what the foreign key requires.
            session_id = await attribute_current_call(self._agent_id, self._agent_type)

            registry = await get_registry()
            await registry.insert_hitl_approval(
                approval_id=approval_id,
                agent_id=self._agent_id,
                tool_name=tool_name,
                state="pending",
                token_hash=hash_otp(otp),
                ttl_seconds=self._timeout,
                session_id=session_id,
            )
        except Exception as e:  # fail-open — audit must never block the reject
            _log.warning("hitl_audit_write_failed", approval_id=approval_id, error=type(e).__name__)

        _log.warning(
            "hitl_approval_pending",
            approval_id=approval_id,
            agent_id=self._agent_id,
            tool=tool_name,
            arguments_summary=summary,
            timeout_seconds=self._timeout,
        )
        # Fixed fields only: never summary, record or kwargs (see hitl_events).
        await hitl_events.requested(
            approval_id=approval_id,
            agent_id=self._agent_id,
            agent_type=self._agent_type,
            tool=tool_name,
            args_sha256=args_digest,
            timeout_seconds=self._timeout,
            signing_mode=self._signing_mode,
        )

        # Notify the operator. A buggy or third-party notifier that raises must
        # not propagate out of the middleware — log and continue to the rejection.
        try:
            await self._notifier.notify(
                approval_id=approval_id,
                tool_name=tool_name,
                agent_id=self._agent_id,
                agent_type=self._agent_type,
                arguments_summary=summary,
                timeout_seconds=self._timeout,
            )
        except Exception as e:
            _log.error(
                "hitl_notifier_failed",
                approval_id=approval_id,
                error=type(e).__name__,
            )

        # Reject immediately — do not block the MCP connection waiting for
        # a pub/sub decision. The agent should surface the approval_id to the
        # operator, wait for the approval notification, then retry the call.
        raise HitlRejectedError(self._rejection_message(tool_name, approval_id))

    def _rejection_message(self, tool_name: str, approval_id: str) -> str:
        head = (
            f"Tool call to {tool_name!r} requires operator approval (approval ID: {approval_id}). "
        )
        if self._signing_mode != "off":
            # The agent cannot approve this itself, and must not try. Under enforce
            # every unsigned route is refused; under observe one still works, which is
            # why the agent must not be pointed at it. Tell it exactly what to ask the
            # operator to run, so it stops and asks instead of hunting for a workaround.
            cmd = self._approve_hint or "scoped-mcp-approve"
            return (
                head + "Only the operator can approve it, by running in a terminal: "
                f"{cmd} {approval_id} — then retry this exact tool call with the same "
                "arguments within 2 minutes. Do not try to approve it yourself."
            )
        return head + f"Run: scoped-mcp hitl approve {approval_id} — then retry this tool call."


def build_hitl_middleware(
    hitl_cfg: Any,
    state: StateBackend,
    agent_id: str,
    agent_type: str,
) -> HitlMiddleware:
    """Construct a HitlMiddleware from manifest config + runtime context.

    hitl_cfg is the validated HitlConfig pydantic model.
    """
    from .hitl_notify import build_notifier

    signing = hitl_cfg.signing
    public_key = None
    if signing.mode != "off":
        # Loaded once at startup. A missing or wrong key is a startup failure, never
        # a silent fall back to accepting unsigned tokens.
        from .exceptions import ConfigError
        from .hitl_signing import SigningKeyError, load_public_key

        try:
            public_key = load_public_key(signing.public_key_path)
        except SigningKeyError as e:
            raise ConfigError(f"hitl.signing: {e}") from None

    return HitlMiddleware(
        state=state,
        agent_id=agent_id,
        agent_type=agent_type,
        approval_required=hitl_cfg.approval_required,
        shadow=hitl_cfg.shadow,
        timeout_seconds=hitl_cfg.timeout_seconds,
        notifier=build_notifier(hitl_cfg.notify),
        signing_mode=signing.mode,
        public_key=public_key,
        approve_hint=signing.approve_command,
        reconciler=(
            hitl_events.HitlReconciler(
                state=state,
                agent_id=agent_id,
                # Unsigned tokens (off/observe) live PREAPPROVAL_TTL_SECONDS, not the
                # signed 120 s, so a request is not "expired" while one may be redeemed.
                grace_seconds=(
                    hitl_events.EXPIRY_GRACE_SECONDS
                    if signing.mode == "enforce"
                    else max(hitl_events.EXPIRY_GRACE_SECONDS, PREAPPROVAL_TTL_SECONDS)
                ),
            )
            if hitl_events.is_enabled()
            else None
        ),
    )
