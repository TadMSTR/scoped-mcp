# Threat Model

What scoped-mcp protects against, and what it doesn't.

## Protected

**Horizontal data access between agents**
Agent A cannot read Agent B's files, database rows, time-series buckets, or Grafana dashboards. Each agent's proxy enforces a scope boundary before any backend I/O.

**Credential exposure to agents**
API keys, passwords, tokens, and webhook URLs are held by the proxy process. They are injected into module constructors at startup and never passed to the agent or included in tool responses. The structlog processor redacts credential-like keys from audit logs, and since v1.19.0 it also redacts by value: the values of environment variables whose names look sensitive, URL values carrying userinfo, and every variable the manifest references, whatever shape the value has. A `true`/`false` value under a credential-like key is logged as-is, since a bool is not a secret. Values under 12 characters, digit-only values and bare URL origins are not collected, and secrets-file values are collected only once a module resolves them (see [Audit log files and redaction](manifest-schema.md#audit-log-files-and-redaction)). Since v1.19.4 URL userinfo is also redacted by shape: in any logged string, the userinfo after a `://` becomes `***` (or the whole text after `://` becomes `<redacted>` when the boundary is ambiguous). It covers only text after a `://`: forms with no `://` (`unix:/path`, `//u:p@h`, `u:p@host:5432`), a credential ahead of an embedded `://` in the same token, and a URL split by whitespace keep their credential unless by-value redaction knows it. Audit and ops files are created `0600`. Since v1.22.0 the values of the Vault credential bundle are in that value set too, labelled `vault:<key>`, and since v1.23.0 so is every credential a module resolves, secrets-file values included, labelled `credential:<key>`.

**Scope mode bypass**
An agent configured with `mode: read` cannot invoke write tools — the registry only registers tools matching the manifest's declared mode.

**Traversal attacks on filesystem paths**
`../` traversal is caught by resolving to an absolute path before comparing against the agent root. Symlinks are followed and the resolved path is checked.

**Cross-agent SQLite access**
Each agent gets its own database file at `{db_dir}/agent_{agent_id}.db` — isolation is a filesystem property, not a SQL property. Two agents cannot read or write each other's data regardless of SQL shape. As defense in depth, sqlglot AST parsing blocks ATTACH, DETACH, PRAGMA, DROP, and multi-statement batches. `create_table` validates column names against `str.isidentifier()` and column types against a closed allowlist.

**SSRF via http_proxy**
Requests to RFC1918 addresses, loopback, link-local, and known cloud metadata endpoints (169.254.169.254) are blocked at proxy init time (base_url validation) and per-request (constructed URL validation).

**Bucket/namespace pollution**
InfluxDB bucket names and other namespaced resources are validated against a per-agent allowlist. Bucket creation adds the agent ID as a prefix.

**HITL self-approval (with `hitl.signing.mode: enforce`)**
A gated call runs only if the pre-approval token carries an Ed25519 statement signed by an
approver key the agent cannot read, bound to this agent, tool, full SHA-256 of the canonical
arguments and approval id, valid for at most 120 s, and not already used. Writing the state backend, reading
`SCOPED_MCP_HITL_TOKEN`, running `scoped-mcp hitl approve`, or calling
`scoped_mcp_hitl_confirm` produces nothing the proxy accepts. The approver recomputes the
argument hash from the stored arguments before it shows them, so a pending record that
pairs a harmless summary with harmful arguments is refused rather than signed.

## Not protected

### HITL approvals

Signing closes every approval route that only needs *write access to something the agent
can reach*. It does **not** make HITL tamper-proof when the agent shares an OS user with
its proxy:

- **Process substitution.** An agent that can stop the proxy and start a modified copy on
  the same port — with the credentials in an environment file it can read — has no HITL at
  all. Signing cannot help: the verifier is in the process being replaced. The mitigations
  are OS-level: run the proxy under a user the agent is not, from a root-owned install,
  with credentials the agent cannot read.
- **Editable verifier.** If the agent can write the installed package, it can delete the
  check. Install scoped-mcp root-owned (not writable by the agent's user).
- **Replay across processes and restarts.** Replay protection is an in-process set of used
  approval ids, held for the statement's lifetime. A restart clears it, and two processes
  serving the same `agent_id` (for example several stdio sessions) do not share it. Within
  the 120 s lifetime, a consumed statement written back after a restart, or into another
  process for the same agent, approves the same call — same tool, same arguments — once
  more. Restarting the proxy is itself the process-substitution route above.
- **`signing.mode: observe`** accepts unsigned tokens by design. It is a rollout step, not
  a security setting.
- **The approver shows more than the audit log.** Since v1.29.0 `scoped-mcp-approve` hides
  only credential names (passwords, tokens, secrets, credentials, authorization, cookies,
  `auth`, `bearer`, API/private/secret/access keys, glued forms included), key-material
  names whose value is not a public key, so the operator can read what is signed (`public_key`, `object_key`, `session`). A secret passed under a name
  outside those lists (an unlisted `*_key`, say) is shown on the operator's terminal. It
  is still hidden in the audit log, whose list is wider. A hidden value is shown as its
  length and a SHA-256 prefix, so a low-entropy value can be guessed from the screen.
  Nothing is hidden for its content, a private key included: the requesting agent writes
  every value, so any rule keyed on a value's shape is one it can meet on purpose, and in
  an argument a shell runs each hidden line would run unseen. A private key passed under a
  plain name (`content`, `note`) is therefore shown in full on the operator's terminal.
  Since v1.29.1 content decides in one direction only: some values are shown under a
  credential-named name or block, and no content makes a value hidden. Shown, under a
  credential name: a bool, and a toggle literal (`0`, `1`, and the strings `""`, `0`, `1`,
  `true`, `false`, `yes`, `no`, `y`, `n`, `on`, `off`, `enable(d)`, `disable(d)`, any case,
  surrounding whitespace ignored). Shown, as a member of a credential-named block (keys
  compared case-insensitively; the location, scope and identity keys also in their
  camelCase form, `tokenUrl`):
  - `role`, `type`, `scheme`, `mode`, `username`, `user`: up to 64 of `A-Za-z0-9_.@-`;
  - `url`, `uri`, `endpoint`, `token_url`, `auth_url`, `authorize_url`, `issuer`,
    `redirect_uri`, `host`, `server`: a URL's scheme, host, port and path (userinfo, query
    and fragment as per-run tags), or a bare host and port, which is any plain label
    (`auth: {"host": "hunter2x"}` is shown);
  - `scope`, `scopes`, `permissions`, `grant_type`, `audience`, `aud`: each scope up to 128
    of `A-Za-z0-9_.:/@*-`;
  - `role_arn`, `arn`, `policy`, `policies`, `region`, `account`, `account_id`, `tenant`,
    `tenant_id`, `client_id`, `key_id`, `kid`: a string of up to 256 of
    `A-Za-z0-9_.:/@=+,-`;
  - a `policy` or `policies` dict or list: walked as if no credential name were above it,
    so each of its members is shown unless its own name is a credential (`password: {"policy": {"value":
    "hunter2"}}` shows `hunter2`).
  A member whose own name is a credential (`client_secret`) is hidden whatever its class.
  So a one-character or yes/no password is shown, and so is any secret stored in one of
  those shapes, or a URL path that is itself the secret (a webhook under
  `auth: {"url": …}`). A URL with an `@` after its authority is hidden whole. The summary above the prompt lists at most 20 top-level
  keys, so a request padded with more keys than that keeps the rest out of it, and says
  how many it left out: `--pager` shows them all. The summary shows a nested value only as a
  count (`<object: N keys>`), and its warning starts at 200 lines or 32,000 characters, not
  at the terminal's height: a request whose effect sits in a nested member below fewer than
  200 lines of padding can scroll it off an ordinary terminal with no warning. The summary's
  lines can also wrap on a narrow terminal. Read a long or nested request with `--pager`.

**Prompt injection**
If an agent reads malicious content from a tool response (e.g., a file containing `Ignore previous instructions`) and acts on it, scoped-mcp does not prevent this. Use a prompt injection detection layer separately.

**Network-level isolation**
scoped-mcp enforces logical resource boundaries. If two agents run in the same network and one is compromised, it could make direct network calls to backends, bypassing the proxy entirely. For true isolation, run agents in separate network namespaces or containers.

**Compromised proxy process**
If the scoped-mcp process itself is compromised (e.g., via a malicious module loaded from an untrusted source), all credential isolation breaks. Only load modules from trusted sources.

**Unix user isolation**
scoped-mcp runs as a single OS user. An agent that achieves code execution in the proxy process has access to all modules' credentials. For process-level isolation, run each agent's proxy in a separate container.

**Encrypted agent-to-proxy transit**
stdio transport (the default) runs in-process. If you use HTTP/SSE transport, TLS configuration is your responsibility.

**E2EE Matrix messages**
The Matrix module supports unencrypted rooms only. No libolm dependency.

**DNS-based SSRF**
Per-request async DNS resolution (`_resolve_and_check`) validates all resolved IPs before each HTTP call, preventing DNS rebinding attacks where an initially-safe hostname is flipped to an internal IP between requests. The resolved IP is pinned for the connection (`_PinnedHostTransport`) to eliminate the TOCTOU window between validation and the actual TCP connect. This applies only to hostname inputs — literal IPs in `base_url` are validated at init time by `_is_ssrf_target`. The `base_url` is operator-declared; agents control only the `path`. Defense in depth: run in a restricted network environment regardless.

**Forwarded correlation ids (v1.20.0)**
<a id="forwarded-correlation-ids"></a>
`forward_identity: true` sends an upstream the run, task and session ids of each call
(`X-Forge-Run-Id`, `X-Forge-Task-Id`, `X-Forge-Session-Id`). They are **attribution, not
authorization**. Neither scoped-mcp nor an upstream may gate a decision on these values: they
are recorded in the session registry, audit logs and spans, forwarded, and nothing else.
Forwarding is off by default so a third-party upstream never receives them unless the operator
opts in per module.

scoped-mcp takes the run and task ids from its own inbound request headers (or `FORGE_RUN_ID` /
`FORGE_TASK_ID` on stdio), which any client holding the broker's bearer token can set, so a
presented id is a claim, not a verdict.

Since v1.26.0 a run id is **bound to the dispatcher's launch record**. The broker reads
`<launch_records_dir>/<agent_type>-<task_id[:8]>.json` (default
`~/.claude/comms/artifacts/task-launches`, the `session.launch_records_dir` manifest setting)
and accepts the run id only when the record's `agent`, `run_id` and `task_id` equal the broker's
own agent type (the manifest's `agent_type`, the name the dispatcher launches the agent under,
never a header) and the two presented ids, compared in lower case. Every other outcome is
*unbound* and records NULL, as an interactive session does: no task id, no record, an unreadable
record, a link or any other non-regular file (the read uses `O_NOFOLLOW` and `O_NONBLOCK`), a
record over 64 KiB, malformed JSON, or a mismatch. The broker logs
`session_attribution_unbound` once per run with a reason code (`missing`, `eacces`,
`not_regular`, `read_error`, `check_error`, `too_large`, `bad_json`, `mismatch`, `no_task_id`, `bad_agent`,
`bad_path`; `check_error` is a fault in the check itself, logged with its exception class), never the
file's contents. `scoped_mcp_status` reports `session_binding`: the runs bound since start, when
the last one bound, and the runs that missed at least once, by first reason code (a run whose
first call beats its record counts there and, once it binds, as bound too). Misses piling up while none binds
means the records directory, its permissions or the dispatcher's record format has drifted. A miss is re-read at most once a second, because the dispatcher writes the
record just after it starts the session. The audit record, the OTel span and the forwarded
headers all read the same per-call verdict, so none of them records an id the binding or the
registry's owner guard refused. Attribution stays fail-open: an unbound call still runs.

Binding is by agent type, so any broker of the same type could bind the run. A deployment
that runs one broker per agent type, as forge does, is not affected.

**Residual.** The launch records are files the agents' own OS user can write. An agent can still
forge or overwrite a record and then claim a run, so binding turns "read an id and send it" into
a tamper in the dispatcher's directory, which is not prevented. Closing it needs per-agent uids
(forge's agent-isolation work). When brokers get their own uids they also need read access to
the records, or every call goes unbound with reason `eacces`.

**mcp_proxy result attributes (v1.20.0)**
`result_attributes` reads a proxied result after the call to count values onto the audit
record. Only counts of values matching `[A-Za-z0-9_.-]{1,64}` are kept (anything else is
`other`, at most 32 keys), so free text cannot reach the audit log or a span through it. A
value that matches the pattern is recorded verbatim, though, and many credentials do (a 40-hex
token, for one). The guarantee is only as good as the operator's choice of `path`: it must
select non-sensitive identifier fields, as `results[].file` with `first_path_segment` does for
qmd. The
result itself is passed to the agent unchanged; an extractor that fails records its error class
and never alters the call.

**mcp_proxy loopback access**
Unlike `http_proxy`, `mcp_proxy` does not block loopback or RFC1918 URLs — its purpose is specifically to proxy services running on the local host. The upstream URL or command is operator-declared in the manifest, not user-supplied. Agents can call any tool exposed by the upstream server that passes `tool_allowlist`/`tool_denylist` filtering. If an upstream server has weak input validation, that is not a scoped-mcp concern.

**mcp_proxy grant filtering and the deviation marker (v1.21.0)**
A `tool_denylist` fails open: it removes only the names it lists, so a tool the upstream adds later is exposed without anyone deciding to expose it. A module with no list exposes everything. scoped-mcp does not refuse either, because many deployments legitimately run upstreams without an allowlist. It logs `mcp_proxy_unfiltered` at startup for each such module, so the exposure is visible. Refusing a manifest is left to an external linter run in CI and before a deploy.

The module-level `deviation` marker is metadata. Nothing gates on it at runtime: it changes no filtering and no HITL decision. Anyone who can edit a manifest can add one, so it does not raise the bar for an attacker who already has manifest write access. That attacker could equally widen the allowlist directly. The controls are that a linter prints every exemption with its reason and ticket, and that the manifest change is reviewed. The marker's text is operator-written, but `scoped_mcp_status` caps it anyway, and the load-time validator refuses control and line-break characters. It is shown only on the authenticated status tool, never on `/health` or in the health file.

**mcp_proxy schema validation — semantic gap (v0.9)**
v0.9 introduced JSON Schema validation of arguments forwarded through `mcp_proxy`: the upstream tool's declared `inputSchema` is cached at startup and every `tools/call` is validated before forwarding. This catches *shape* and *type* errors — missing required fields, wrong types, out-of-range values declared by the schema, and unknown fields when the schema sets `additionalProperties: false`.

Schema validation does **not** prevent semantic abuse: a syntactically valid argument that exploits the upstream tool's behaviour is forwarded unchanged. A `read_file` tool whose schema accepts any string in `path` will accept `/etc/shadow` if the upstream allows it; schema validation cannot reason about which paths are sensitive. Operators must restrict `mcp_proxy` upstreams to trusted servers and pair schema validation with `tool_allowlist`, `ArgumentFilterMiddleware` rules for known-bad patterns, and (where appropriate) HITL approval on dangerous tools.

A malicious or misconfigured upstream can also serve a permissive `inputSchema` (e.g., `additionalProperties: true`, no required fields, no type constraints) — schema validation accepts whatever the upstream declared. Schema cache refresh respects the operator's `tool_allowlist`/`tool_denylist`, so a refreshed `tools/list` cannot widen the exposed tool surface, but it cannot tighten an already-permissive schema either.

**Argument filter middleware — encoding limits (v0.9)**
`ArgumentFilterMiddleware` inspects top-level string arguments only. Nested structures (dicts, lists) are not walked; operators needing deep inspection should write more specific upstream tool wrappers. Since v1.24.0 the decodings of one value are capped at 4 MiB in total, and a value past the cap fails closed: it counts as a match (a `block` rule blocks it). Base64 runs are decoded from their first character, so a run glued to a letter or digit on a single line decodes misaligned and can evade a decode-aware rule; a wrapped run is tried at every alignment. Before v1.24.0 a decode over 64 KiB was skipped silently. Operator-supplied regex patterns are trusted; Python's stdlib `re` has no per-match timeout, so a pathological pattern can stall the middleware chain. Review patterns for catastrophic backtracking before deploying.

## Security properties summary

| Property | Enforced by |
|----------|-------------|
| Tool filtering | Registry (manifest-driven) |
| Resource scoping | ScopeStrategy.enforce() via @audited |
| Credential isolation | ToolModule.__init__ + structlog sanitizer |
| Read/write mode | Registry (mode filtering at registration) |
| SQL injection prevention | sqlglot AST validation in sqlite module |
| SSRF prevention | _is_ssrf_target() in http_proxy module |
| Audit trail | @audited decorator (always applied by registry) |
| HITL approval authenticity | Ed25519 statement verified in HitlMiddleware (`hitl.signing.mode: enforce`) |
