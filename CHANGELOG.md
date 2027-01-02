# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.29.1] — 2027-01-01

The HITL approver shows the values that decide what a request does and are not secrets,
and ends with a bounded summary right above the prompt. The test gaps listed under *Tests*
are closed.

### Changed
- **The approver shows a toggle literal under any credential name** (2280a4f2319db890). `0`, `1`, and the strings `""`, `0`, `1`, `true`, `false`, `yes`,
  `no`, `y`, `n`, `on`, `off`, `enable(d)` and `disable(d)` (any case, surrounding
  whitespace ignored) are shown, as a bool already was.
  `MARIADB_ALLOW_EMPTY_ROOT_PASSWORD="1"`, `skip_auth="true"`, `require_auth=0` and
  `DB_PASSWORD=""` now read as what they are, and `'0'` and `'1'` no longer look alike.
  Any other value under those names is hidden as before.
- **The approver shows the non-secret members of a credential-named block.** Under
  `auth`, `token`, `credentials` and the like, a location member is shown as `scheme://host[:port]/path`, with userinfo, query and
  fragment each replaced by a tag keyed per run (no length, so a short password in it can't
  be guessed from the screen); a URL with a space, control character,
  backslash, percent-encoded host or anything `urlsplit` would rebuild differently stays
  hidden whole, and so does one with an `@` after its authority (a `/`, `?` or `#` inside
  userinfo would have moved the credential into the host or path). Scope and identity
  members are shown when their value matches a fixed character set and length, and a
  `policy` document is shown member by member. A member whose own name is a credential
  (`client_secret`, `access_token`) stays hidden. The member keys and value patterns are
  listed in `docs/manifest-schema.md` (*signing*) and `docs/threat-model.md`.
- **A bool inside a scope list under a credential block is shown** (`auth: {"permissions":
  [true, false]}`), as 1.29.0 showed it; this release's scope-list rule had fingerprinted it.
- **`Approve? [y/N]` discards input typed before the prompt appeared**, so a `y` typed while
  a long request printed is not read as the answer. The discard is best-effort: if the
  terminal refuses the flush, the prompt runs without it, and only `y` or `yes` still
  approves.

### Added
- **A summary after the arguments, right above `Approve? [y/N]`** (994261aba3a0e4ee): the
  tool, the arguments' line count, top-level key count and SHA-256 prefix, and up to 20
  top-level keys with their values (nested keys never appear there), each line cut at 160
  columns. Above 200 lines or 32,000 characters it opens with a warning. The arguments above it are still shown
  whole.
- **`scoped-mcp-approve --pager`** shows the whole rendering in `less` before the prompt,
  with `LESSSECURE=1` (no shell escape, editor or log file) and a fixed environment. If
  `less` can't run or exits non-zero, the approver says so and prints the whole request
  before the prompt.

### Tests
- The audit log's plain separated-suffix rule (`ssh_KeY`, `db_PaSS`, `x_AuTh`) is decided
  by its own rows (8dcc5d09f0d21d63).
- influxdb `delete_points`: the request's `org`/`bucket` params and exact JSON body,
  `_measurement` predicate included (531f04ce8feab077).
- `build_server` logs `argument_filter_field_matches_no_parameter` for a filter field no
  tool has (a1af01f4c5644e50), and stamps a cleanly started module with its manifest key,
  end to end through an `mcp_proxy` before-hook (87de313d063730da); the hook's rewrite is
  pinned under its own key.
- The approver's identity value pattern, the summary's exact 160-column cut and `main
  --pager` wiring each have a test that fails when the guard is removed.

## [1.29.0] — 2026-12-28

Fixes left open when the 1.23.0-1.28.0 hardening series closed: the secrets-file parse
error, more secret-name spellings, the HITL approver hiding what the operator signs, and
a module whose startup fails staying live.

### Changed
- **Secrets-file values are read as the text written** (#1892 (id 1975)). The file is
  parsed with no YAML typing: `01234567`, `0x1F`, `yes` and `true` reach the module as
  those strings (1.28.0 passed `342391`, `31`, `True` and `True`), and an explicit tag
  such as `!!int` is ignored. **An empty or null value (`KEY:`, `KEY: ~`, `KEY: null`) now
  counts as missing:** a required key left blank is refused at startup instead of
  loading as the credential `"None"`, and an optional one is omitted. Write `KEY: "null"`
  for the literal string. **A YAML merge key (`<<: *anchor`) is refused** at startup with
  an error saying so: the keys it would bring in are not read, so write each key out.
- **The HITL approver has its own, narrower list of names it hides.** It hides credential
  names only (passwords, tokens, secrets, credentials, authorization, cookies, `auth`,
  `bearer`, and API, private, secret and access keys, bare `access_key` and glued forms
  included). Names the
  audit log hides but that say what is being signed are now shown: `public_key`,
  `object_key`, `cache_key`, `session`, `accessor`, `lease_id`, `role_id`. A key-material
  name (`ssh_key`, `deploy_key`, `signing_key`, …, glued forms such as `sshkey` included)
  is shown only when its value is a public key. Nothing is hidden for its content: a
  private key under a name outside those lists (`content`, `note`) is shown on the
  operator's terminal, and private-key marker text cannot hide any part of a command. The
  audit log and the stored HITL summary are unchanged apart from the names below.

### Fixed
- **A secrets file with a tagged value (`!!int`, `!!float`, `!!bool`) put the value in
  the error.** The constructor raised a plain `ValueError` or `KeyError` quoting it, and it
  reached the ops log, `module_health` and `scoped_mcp_status` before the value was in the
  redaction set. Any parse or decode failure is now a `CredentialError` naming the error
  class and position only. The error carries no `__context__`, and no frame on its
  traceback holds the file text, a YAML Mark (whose buffer is the whole file) or a parsed
  value; the missing-key and non-mapping errors drop the parsed values before raising.
- **All-lowercase glued names were not treated as secrets** (#1759 (id 1842)):
  `authtoken` (ngrok's config key), `accesstoken`, `apitoken`, `clientsecret`,
  `secretkey`, `privatekey` and `accesskey`, in any case and after a prefix
  (`NGROK_AUTHTOKEN`). The glued-suffix rule now covers `TOKEN`, `SECRET`, `APIKEY`,
  `SECRETKEY`, `PRIVATEKEY` and `ACCESSKEY`, and glued key-material names (`sshkey`,
  `signingkey`, `hmackey`, `encryptionkey`, …) are hidden in the audit log as their
  separated forms are. Environment variables with such names join the by-value redaction
  set.
- **A module whose `startup()` failed kept a live instance.** Its tools stayed
  registered, so an agent call could bring a stdio upstream back on the failed instance,
  and the self-healer then started a second one; the first was never shut down. The
  instance is now shut down at once and its tools are unregistered until the healer
  registers the recovered instance. A removal that fails for any reason but the tool
  already being gone is logged as `module_unregister_failed`, not as success.
- **`module_startup_failed` wrote the exception text to the ops log unscreened.** It now
  records the screened form `scoped_mcp_status` shows, and `module_shutdown_error` at exit
  records the error class only.

### Tests
- The DNS-rebinding pin in `http_proxy` is tested on the wire: a request goes to the
  validated IP with the original `Host` header and `sni_hostname`.
- The acronym boundary of the key-name split is pinned on its own (`AWSKey`,
  `HTTPCookie`, `DBPass`, `HTTPAuth`).

### Docs
- `docs/manifest-schema.md` and `docs/threat-model.md` said secrets-file values never
  reach the by-value redaction set. Since 1.23.0 every credential a module resolves is
  collected, as `credential:<key>`.

## [1.28.0] — 2026-12-26

Fixes in the built-in modules: credentials, outbound text, resource limits and scope
checks, plus tests that pin module tool modes and scoping on the outgoing request. From a
code review of the modules and of 1.27.0.

### Changed
- **`http_proxy` resolves each service's `credential_key` at startup.** The key is read
  from the manifest's credential source (env, secrets file or Vault) like any required
  credential, and its value joins the by-value redaction set (except the values that set
  skips everywhere: short ones, digit-only ones and bare URL origins; see
  `docs/module-authoring.md`). Before, the key was never
  loaded, so requests went out without their `Authorization` header. **A manifest whose
  key is not set now fails that module at startup** with a `CredentialError` naming the key,
  and **so does a `credential_key` on a service whose `base_url` isn't `https://`**, so the
  token is never sent in cleartext.
  Module authors can declare config-derived keys with the new `credential_keys(config)`
  classmethod on `ToolModule`; the default returns the class lists, so existing modules are
  unchanged.
- **`filesystem` has a size limit and reads and writes regular files only.**
  `max_file_bytes` (default 10 MiB, bytes on disk) bounds `read_file` and `write_file`. A
  FIFO, socket or device node under the agent root is refused without blocking. **A file
  `write_file` creates is now mode `0o600`** (owner only, whatever the umask); before, it
  was `0o666` less the umask, usually `0o644`. An existing file keeps its mode.
- **`sqlite` queries are bounded.** `query` returns at most `max_rows` rows (default 1000)
  and `max_result_bytes` of data (default 10 MiB), and now returns
  `{"rows": [...], "truncated": bool}` instead of a bare list. Any `query` or `execute`
  statement still running after `max_query_seconds` (default 10) is aborted, and a wait for
  another connection's lock ends after the same time. `max_result_bytes` above
  1,000,000,000 is refused. SQL parsing runs off the event loop.
- **`influxdb` no longer accepts the `=~` and `!~` filter ops.** They never produced valid
  Flux. The `query` description no longer says strings are JSON-escaped.
- **`grafana` `create_alert_rule` applies `allowed_datasources`.** Every query in a rule's
  `data` must name an allowed datasource or a server-side expression. With no allowlist,
  only expression-only rules are accepted, the same as `query_datasource`.

### Fixed
- **`ntfy` sends non-ASCII titles and tags.** It publishes as JSON to the server root
  (ntfy's "Publish as JSON"), so a title such as `Backup done — 3 errors` is delivered
  instead of failing as an ASCII header value.
- **`influxdb` parses annotated CSV per table, with quoting.** A quoted value holding a
  comma stays one field, rows break only at CR and LF (not at U+2028 or other Unicode line
  separators inside a value), each table's own header is used, and Flux's in-band error
  table (header exactly `,error,reference`) is raised as an error instead of being returned
  as data. Rows no longer carry the empty-named
  annotation column.

### Security
- **`slack_webhook` and `discord_webhook` agent text notifies no one.** Slack text has `&`,
  `<` and `>` escaped, so no mention or masked link (`<url|label>`) can be formed (Slack
  still links a bare URL); Discord posts carry `allowed_mentions: {"parse": []}`.
- **`grafana` `create_alert_rule` refuses a case variant of a key it checks**
  (`DatasourceUID`, `Model`, `UID`, …). Grafana matches JSON keys case-insensitively, so a
  variant could otherwise name the datasource Grafana uses while the allowlist read another.
- **`ecosystem.config.js` sets `filter_env: [""]` on every app**, so `pm2 start` passes
  each broker only its own `env` block, not the starting shell's environment. (`true` does
  not filter anything in PM2 6.)

## [1.27.0] — 2026-12-26

Wider audit redaction for credential names and free-text credential shapes, validation of
`mcp_proxy` header names and values, tool descriptions restored under middleware, and
tests that pin wiring a code review found unpinned. From a code review of 1.25.0 and 1.26.0.

### Changed
- **More argument names are redacted in the audit record and the HITL views.** Names
  ending `_AUTH_HEADER`, `_COOKIES` or `_CREDENTIAL`, an exact `auth_header` (so
  `authHeader`), and `MASTERAUTH` glued on (`REDIS_MASTERAUTH`, `redisMasterauth`). The
  same names select environment values for by-value redaction.
- **Plural names for a collection of secrets are redacted:** `secrets`, `tokens`,
  `passwords`, `api_keys` and names ending `_SECRETS`, `_TOKENS`, `_PASSWORDS` or
  `_API_KEYS`. They hide text, bytes, mappings and lists. A number or null under such a
  name is kept, since it is a count (`max_tokens`); a number under a singular secret name
  is still hidden. The HITL approver now shows a bool under such a name, as the audit
  record already did, and hides every member of a list the name hides, with the same two
  exceptions as elsewhere: a bool, and a short plain value under `role`, `type`, `scheme`,
  `mode`, `user` or `username` in a mapping inside it.
- **More credential shapes are redacted inside free text** (a command line, an exception
  message, a header dump): fine-grained GitHub tokens (`github_pat_…`), Anthropic API keys
  (`sk-ant-…`), and the credential after `Authorization:` or `Proxy-Authorization:` whatever
  its scheme (`Basic`, `token` or none), including JSON-escaped quotes. A word is read as
  the scheme only when it is a known auth scheme; otherwise the first word goes, and so does
  a second word on the same line, so a credential after an unknown scheme goes too. A
  scheme word with nothing after it, and a variable reference (`Bearer $TOKEN`), are left
  alone.
- **`mcp_proxy` header names and values are validated.** A name must be a non-empty HTTP
  token; a value must be an ASCII string with no CR, LF, NUL or other control characters
  (a tab between words is allowed, as HTTP allows it) and no leading or trailing
  whitespace (for example a `${VAR}` secret read with its trailing newline). `scoped-mcp validate` and module startup refuse these, where they used
  to fail later inside the HTTP client with an error that quoted the value. Messages name
  the header (when its name is a valid token), never its value. **A manifest that loaded
  before can be refused now.**

### Fixed
- **Tool descriptions are served again.** The middleware wrapper did not copy the tool's
  docstring, so every module tool registered behind middleware (all of them, since session
  attribution is always installed) was listed with no description and no parameter
  documentation.
- **Requested tracing that cannot load is logged.** With `OTEL_EXPORTER_OTLP_ENDPOINT` set
  and the OpenTelemetry import failing, the broker now logs one `otel_unavailable` ops
  warning with the exception type. Startup continues without tracing, as before.

## [1.26.0] — 2026-12-25

Session attribution bound to the dispatcher's launch record, two operational fixes in
startup and Vault renewal, and tests for self-heal, error screening, the Vault re-auth
gate and ops-alert delivery. From a code review of 1.25.0.

### Changed
- **A forwarded run id is attributed only when the launch record binds it.** The broker
  reads `<launch_records_dir>/<agent_type>-<task_id[:8]>.json` and accepts the presented
  `X-Forge-Run-Id`/`X-Forge-Task-Id` only when the record's `agent`, `run_id` and
  `task_id` match the broker's agent type and both ids. A call that isn't bound (no task id, no record, an
  unreadable, non-regular, oversized or malformed record, a mismatch, or a fault in the
  check itself) is attributed to
  nothing, as an interactive session is, and the broker logs `session_attribution_unbound`
  once per run with a reason code. `scoped_mcp_status` reports `session_binding`, the runs
  bound since start, when the last one bound, and the runs that missed at least once, by
  first reason, so a broker
  that binds nothing is visible. A missing record is re-read at most once a second, since
  the dispatcher writes it just after starting the session. Attribution stays fail-open.
- **New optional manifest setting `session.launch_records_dir`**, default
  `~/.claude/comms/artifacts/task-launches`. It must be an absolute or `~` path.
- **The audit record, the OTel span and the forwarded identity headers share one verdict.**
  Each used to read the request headers itself, so they recorded a run id that the session
  registry had refused for the same call. They now carry `run_id`/`task_id` only when the
  call was bound, and, with the registry enabled, only when its owner check accepted the
  id. A run id without its task id is no longer recorded anywhere.
- **Run ids are compared and stored in lower case.**
- **Vault renewal retries after a failure.** A failed renewal used to wait another 2/3 of
  the lease, so one transient failure let the token expire. It now retries after 30 s,
  doubling to 300 s and never sleeping past half the time the token has left. The normal
  renewal keeps its 2/3-lease interval with a 60 s floor, and never sleeps past the
  estimated expiry. A token past its estimated expiry reads `token_healthy: false`,
  whatever the failure count. The health-change callback fires on that edge when a renewal
  attempt completes past it.

### Fixed
- **A malformed loopback URL no longer stops the broker.** An out-of-range or non-numeric
  port, or a host label too long for IDNA, in one module's `url` raised from the startup
  dependency gate, outside the per-module error handling, so the whole broker failed to
  start. Such a URL now reads as "not ready", that module is `failed_init`, and the rest
  load. The URL-redaction helper for the gate's log lines no longer raises on the same
  input, and logs a placeholder instead of a partial URL when the port does not parse or an
  `@` follows the authority, since either can mean a password was split.

### Tests
- The binding's accepted and refused cases, including links, FIFOs, oversized and
  malformed records, a record written after the first call, case changes, and one agent
  presenting another agent's run id first; the shared verdict through the real middleware
  order; and the run and task ids read from real HTTP request headers.
- Self-heal: retry backoff growth and the permanent-failure jump, and `close()` cancelling
  the retry task (and the Vault renewal task) rather than only clearing its reference.
- Module `startup()` errors, on first start and on a self-heal retry, are screened before
  they reach `scoped_mcp_status`; a recovered instance carries its manifest key.
- The Vault re-auth opt-in: no login when it is off, one login when it is on.
- Ops alerts: a 401, 403 or 500 from Matrix falls back to ntfy, and from ntfy reports the
  alert as not delivered.
- `scoped-mcp-approve`'s plain-value check rejects a value with a trailing newline.

## [1.25.0] — 2026-12-19

Tests for the HITL path and the server and registry wiring, where a one-line regression
in an approval, authentication or redaction control would have passed the whole suite,
plus two redaction and filter fixes. From a code review of 1.24.0.

### Changed
- **Response blobs are scanned unless their type is known binary.** An embedded resource
  blob was scanned only when its type was text, JSON or XML, so a YAML, TOML, shell, PEM,
  SQL, NDJSON or form-encoded blob went to the agent unscanned, even under a `redact`
  rule. Now only `image/*`, `audio/*`, `video/*`, `font/*`, `application/zip`,
  `application/pdf` and `application/gzip` skip the scan. `application/octet-stream` is
  scanned too: it means "unknown", and it is the type a `.env`, key or credentials file is
  usually given. A `+json` or `+xml` type (such as `image/svg+xml`) is text, and a blob
  with no type is scanned as before. A matching blob blocks the response, as a
  `text/plain` one already did, and the 4 MiB decoded cap still fails closed. A blob of
  exactly 4 MiB is now scanned; the size pre-check overestimated a padded blob by up to
  2 bytes and refused it.

### Security
- **More credential key names are redacted.** Header-style names ending `Authorization`
  or `Cookie` (`Proxy-Authorization`, `Set-Cookie`) and the bare keys `auth`, `cookies`,
  `credential` and `credentials` were logged verbatim in tool arguments, in the HITL
  approval summary and on stderr. The same names now also select environment values for
  by-value redaction.
- **`scoped-mcp-approve` shows the structure under a secret-looking key.** A dict or list
  under such a key used to be hidden whole, so `auth: {"role": "admin", ...}` showed
  only a digest of what was about to be signed. Its structure is now shown, and every
  scalar inside it stays hidden, except `true`/`false`, unless its own key is `role`,
  `type`, `scheme`, `mode`, `username` or `user` (in any case) and its value is a string
  of at most 64 letters, digits or `_.@-`. So `password: {"value": ...}`,
  `auth: {"basic": ...}` and `auth: {"scheme": "Basic <b64>"}` are still hidden.

### Tests
- The HTTP transport's bearer verifier reaching the server, checked end to end, and the
  values behind a manifest's `${VAR}` names joining the redaction set at startup.
- HITL: the shadow-only configuration, the field mapping from the manifest, the
  arguments binding of a pre-approval under signing `off`, the summary the notifier and
  log lines receive, the approver's terminal confirmation, `hitl reject` through the CLI,
  and `signing.mode: enforce` reaching the HTTP approve route.
- The registry: per-module Vault keys, the Vault renewal and health callback in the
  module lifespan, and module credentials joining the redaction set rather than
  replacing it.
- The OTel tracer provider installed with span redaction, rate-limit and argument-filter
  config reaching their middleware, tool parameter types surviving the middleware wrapper,
  and the Dragonfly backend's single-use read.
- Two argument-filter log tests that could not fail now read structlog's output.

## [1.24.0] — 2026-12-14

Hardening of redaction, manifest loading, the argument,
response and rate-limit filters and `mcp_proxy` schema validation errors, from a code
review of 1.23.0.

### Changed
- **A manifest that repeats a key is refused.** A mapping with the same key twice, at any
  depth (two `hitl:` blocks, a module listed twice), is refused at load and by
  `scoped-mcp validate`, naming the key and both lines. YAML kept the last one silently.
  Merge-key overrides (`<<: *anchor`) are not affected; a mapping written inline as a
  merge value is checked like any other. The error names the key only when it is a plain
  name that is not contained in, and does not contain, a substituted `${VAR}` value.
  `rate_limits` with both `global` and `global_limit` (the same field) is refused too.
- **`per_tool` rate limits use the most specific pattern.** An exact tool name beats any
  glob, and among globs the one with the most literal characters wins; manifest order only
  breaks a tie. Before, the first matching pattern applied, so a broad glob listed first
  replaced a tighter limit on one tool. A shadowed pattern is logged at startup
  (`rate_limit_pattern_shadowed`).
- **Filter `decode` steps decode more, and fail closed.** One decoder now serves
  `argument_filters` and `response_filters`. A base64 step also decodes base64 after a
  prefix, inside prose or JSON text, unpadded or line-wrapped; one round runs per listed
  step and applies every step to every earlier decoding, so the order of `decode` entries
  no longer matters (a repeated step still adds a round). `urlsafe_base64` accepts `+` and
  `/` as before. A value whose
  decodings exceed 4 MiB (decoded bytes) counts as a match (logged as `unscannable`) where an oversized
  decode used to be skipped. The 64 KiB decode cap is gone.
- **mcp_proxy: an invalid `inputSchema` is refused at discovery.** A tool whose schema
  fails JSON Schema's own check is logged as `mcp_proxy_tool_refused` instead of failing
  every call. Validators are built once per schema.

### Security
- **Log redaction could stall a broker.** One token-shaped redaction pattern took time
  quadratic in its input on some run shapes, and it runs on whole argument values and
  every log record. Every pattern pass is now linear.
- **An audit record could stop being valid JSON.** A second redaction pass over the
  rendered line could alter its structure. Lines rendered by scoped-mcp are now redacted
  value by value before rendering and left alone afterwards; event text still gets the
  pattern and value passes.
- **Key-based redaction missed camelCase and header-style names.** Names are normalised
  first (camelCase split, `-` and `.` read as `_`), and `PASSPHRASE`, `PASSWD` and `APIKEY`
  suffixes are added, as are glued `PASSWORD`/`PASSWD`/`REQUIREPASS` endings
  (`PGPASSWORD`, `REDIS_REQUIREPASS`) and the exact keys `pass`, `requirepass` and
  `masterauth`. This applies to audited arguments, the broker environment values
  collected for redaction, and the values the HITL approver hides. Names ending in `Key`
  (`sortKey`, say) are now redacted as `*_KEY` names already were. A `true`/`false` value
  is never hidden, so the HITL approver still shows a toggle such as `skipAuth: true`.
- **The startup error printed to stderr was not redacted.** It now gets the same redaction
  as the ops log line.
- **mcp_proxy: schema text reached the agent unfiltered.** A failed argument validation
  quoted the upstream schema (`enum`, `const`, `pattern`, `not`) in the agent's error. The
  error now names only the failing keyword and an identifier-only path, and goes through
  `response_filters` like other upstream-derived text. So does a client `TimeoutError` that
  `call_timeout` did not raise. The `mcp_proxy_schema_validation_failed` log line records
  the keyword and path too, not the validator's message, which quoted the argument value.
- **mcp_proxy: schema work was quadratic in embedded `$id` refs.** The remote-ref check at
  discovery and the per-call validation are linear.
- **Filter decode gaps.** See **Changed**: encoded text the filters skipped is decoded,
  and a value too large to scan is no longer passed.
- **Argument filter fields missed renamed `mcp_proxy` parameters.** A rule's `fields` now
  match a parameter by its upstream name (`file-path`) as well as the name scoped-mcp
  exposes (`file_path`). A field that names no registered parameter is logged at startup
  (`argument_filter_field_matches_no_parameter`).

### Fixed
- **A response value with a raw and an encoded match** had only the raw match redacted
  under a `redact` rule with `decode`. The whole value is now replaced.

## [1.23.0] — 2026-12-13

Hardening of the `mcp_proxy` request path from a code review of
1.22.2, plus one new config key (`call_timeout`).

### Added
- **mcp_proxy: `call_timeout`.** Seconds one proxied call may take, the stdio reconnect and
  retry included (vikunja#1679). Over it the agent gets a tool error naming the tool and the
  limit, the ops log gets `mcp_proxy_call_timeout`, and a stdio module replaces its
  persistent client on the next call. Another call in flight on that client when it is
  replaced has already reached the upstream, so it is not retried: it fails with an error
  saying it may have run (`mcp_proxy_call_outcome_unknown`). The value must be a finite
  number above 0. Unset by default, which keeps the old behaviour.

### Security
- **mcp_proxy: upstream schemas could make the broker retrieve a document.** Argument
  validation now uses a reference registry that never retrieves anything. A tool whose
  `inputSchema` needs an external `$ref` is not registered: it is logged as
  `mcp_proxy_tool_refused` and counted in `tool_inventory` (`refused_count`, and
  `refused_tools` in `scoped_mcp_status`). `referencing` is now a direct dependency.
- **`scoped_mcp_status` returned module error text unscreened.** A module's startup,
  discovery or self-heal error is now stored only after the agent-facing screening: the
  response filter, known secret values, URL userinfo and URL query strings. Each
  credential handed to a module (from a secrets file, the environment or Vault) is added to
  the known values, so tool errors and log lines redact it too. As for the other known
  values, values under 12 characters, digit-only values and bare URL origins are not
  redacted. A secrets-file parse error
  now names only the parser's error class and the line and column, never the line itself,
  in the ops log as well. The ops log keeps the rest of the text, and the health file and
  alerts keep the class only, as before. A tool-name collision now names the
  normalized tool, not the upstream's raw names.
- **mcp_proxy: some client exceptions skipped `response_filters`.** Only JSON-RPC errors and
  `isError` results were routed through the filter. Any other exception from the upstream
  call, except transport errors and httpx errors, is now an `UpstreamToolError`, so its
  text is screened like any other upstream output. Text that cannot be rendered becomes the
  exception's class name.
- **Exported spans carried raw error text.** `OtelMiddleware` no longer lets the SDK record
  the exception and overwrite the span status, and its own exception event and status are
  screened and bounded. Spans from other code, including fastmcp's client span for proxied
  calls (vikunja#1677), are screened on export: scoped-mcp's OTLP pipeline now passes every
  span through `RedactingSpanExporter`. If another SDK tracer provider is already installed,
  scoped-mcp logs `otel_span_redaction_unavailable` and leaves it alone. A screened span
  keeps its dropped attribute, event and link counts.
- **mcp_proxy: list and mapping keys were not type-checked.** `tool_allowlist`,
  `tool_denylist` and `args` must be lists of strings, including when the key is present
  with no value, and `env` a mapping of strings, at load and in `scoped-mcp validate`. The check runs before the module logs or uses any of them.

### Fixed
- **A cancelled tool call left no audit record.** `@audited` now writes `tool_cancelled`
  (tool, agent, duration, arguments as for `tool_call`) and emits `tool.called` with outcome
  `cancelled`, then lets the cancellation through.
- **mcp_proxy: a failed stdio reconnect.** A caller waiting behind it got an `AttributeError`,
  and every later call spawned its own subprocess. Callers waiting on a failed reconnect now
  get `UpstreamUnavailable`, the next call reconnects once, and the persistent client stays
  the only client.

- **Screening that fails closed now says so.** A response filter that raises or returns a
  non-string, and a span that cannot be screened, still withhold their text, and now log
  `response_filter_failed` or `otel_span_screen_failed` (the error class, at most once a
  minute).
- **mcp_proxy: `$dynamicRef` refused tools in older schema dialects.** It is looked up only
  where the dialect defines it (2020-12); elsewhere the validator ignores it.

### Tests
- The pre-call hook (the agent-bus signing hook) and the un-renaming of upstream parameter
  names such as `from` are exercised through the real proxy call path.
- The matrix `send` test checks the Authorization header, the JSON body and the encoded room
  id.
- OTel redaction is tested against the real SDK with an in-memory exporter, not a MagicMock
  span.
- The test suite no longer sends real ops alerts. An autouse fixture in `tests/conftest.py`
  clears every `SCOPED_MCP_ALERT_*` variable before each test, so a run in an environment
  that exports them (an agent session, an operator shell) reaches no Matrix or ntfy sink.
  Before this, a full run sent 11 alerts (vikunja#1685).
- The same fixture clears `AGENT_REGISTRY_DSN`, `OTEL_EXPORTER_OTLP_*`, `MATRIX_HOMESERVER`,
  `MATRIX_ACCESS_TOKEN`, `VAULT_ROLE_ID` and `VAULT_SECRET_ID`, and resets the
  process-wide registry pool, so the HITL tests no longer open a pool to (and write approval
  rows into) a live agent registry, and the suite exports no spans to a live collector.

## [1.22.2] — 2026-12-10

Security release. Fixes from a code review of 1.22.1. Two of them change what agents see:
proxied upstream errors now go through `response_filters`, and HTTP errors no longer carry
the request URL.

### Security
- **filesystem: `write_file` could write outside the agent root.** The scope check for a
  path that does not exist yet did not normalise it the way the kernel later does.
  `PrefixScope` now checks `os.path.realpath` of the whole path and returns the path it
  checked (`resolve_checked`), and every filesystem verb acts on that path. `delete_file`
  on a symlink inside the root removes the link, as in 1.22.1, not the link's target, and a
  `..` after a symlink into a deeper directory resolves against the link's target, as the
  kernel does.
- **mcp_proxy: upstream error results skipped `response_filters`.** The proxy left fastmcp's
  `raise_on_error=True`, so an upstream `isError` result became an exception before
  `@audited` ran the response filter, and the agent got the upstream text as it was. Every
  upstream call now uses `raise_on_error=False`; the error text goes through the same rules
  as a success result (redact, block or warn) and still reaches the agent as a tool error.
  A JSON-RPC error response to the call (invalid params, unknown tool, a protocol error
  from a server on another SDK), which the client raises rather than returns, takes the same
  path. The audit record is still `tool_error` with the class name only, now
  `UpstreamToolError`.
- **Webhook URLs in HTTP error text.** `httpx.HTTPStatusError`'s message carries the request
  URL, which is the credential for `discord_webhook` and `slack_webhook`, and holds the topic
  for `ntfy`. `@audited` now reduces httpx errors to the method and status
  (`upstream POST returned HTTP 400 Bad Request`), or the transport error's class, for every
  module. Any other tool error has known secret values and URL userinfo redacted, by the
  same passes the log sinks use. `mask_error_details` stays off, so validation and scope
  errors still read as before.
- **influxdb: filter values were not escaped for Flux string interpolation.** String values
  were rendered with `json.dumps`, a JSON escaper, not a Flux one. Strings, bucket and
  measurement names are now rendered as Flux string literals per the Flux spec (`\xHH` for
  control characters, UTF-8 instead of `\u` escapes, which Flux rejected).

### Tests
- A test now pins that `_run_serve` passes the middleware stack it built, HITL included, to
  `build_server`. Dropping that argument used to leave the suite green.
- First non-2xx tests for `discord_webhook`, `slack_webhook` and `ntfy`.
- Upstream JSON-RPC errors are driven through the broker on every transport, with the
  response filter on and off.

### Dependencies
- Merged Dependabot updates: pydantic 2.14.4 (PR #148), pyyaml 6.0.4 (PR #149), sqlglot 30.33.0
  (PR #147), the opentelemetry group 1.46.1 / 0.67b1 (PR #151; the 0.67 breaking changes are in
  the Logs API, which scoped-mcp does not use), pytest 9.2.0, pytest-asyncio 1.5.0 and ruff
  0.17.5 (PR #131), and the setup-uv (PR #150), scorecard-action (PR #146) and codeql-action (PR #139)
  workflow pins.

## [1.22.1] — 2026-11-15

Dependency release. No new verb, module or manifest change, and no application code changed.

### Security
- **dnspython 2.9.2** (CVE-2026-128089). A new core floor, `dnspython>=2.9.2,<3.0`. scoped-mcp
  does not import it; fastmcp pulls it in through `pydantic[email]` and `email-validator`.
  `uv.lock` pins 2.9.2 (was 2.9.0).
- **opentelemetry-api 1.45.2** (CVE-2026-126360). The `otel` extra now floors
  `opentelemetry-api>=1.45.2,<2.0` (was `>=1.20`), and `uv.lock` pins 1.45.2 (was 1.45.1).

### Changed
- `uv.lock` was re-locked for those two packages only. Everything that moved:
  dnspython 2.9.0 → 2.9.2, opentelemetry-api 1.45.1 → 1.45.2, opentelemetry-sdk
  1.45.1 → 1.45.2 and opentelemetry-semantic-conventions 0.66b1 → 0.66b2. The SDK pins the
  API at the exact version, and semantic-conventions moves with the SDK.

## [1.22.0] — 2026-11-09

Hygiene. The CI and release tools are pinned, and the dependency set CI tests now includes
the locked one forge installs. Vault-sourced secrets are redacted by value. An expired HITL
approval says so. agent-bus events carry replay-checkable signatures.

### Added
- **v2 agent-bus signatures** (vikunja#434). The signing hook adds `sig_v: 2`, `sig_ts` (UTC
  ISO 8601) and `sig_nonce` (uuid4) to the event metadata before signing, so the signature
  covers them, and agent-bus's replay check applies: a valid signature, a nonce seen at most
  once per agent-bus process, signed within agent-bus's window (120 s by default from agent-bus
  0.7.1). Values a caller puts in those keys are overwritten. In agent-bus `warn` mode, the
  default, a replay is logged and accepted; only `enforce` rejects it.
- **`expired` approval status** (vikunja#628 option E). Approving or denying an id this agent
  issued that timed out undecided returns `expired` (HTTP `410` on `/hitl/approve`), with a
  `detail` saying to re-issue the original call. An approved or denied id returns
  `already_decided`. An unknown id, and any other agent's id, still return `not_found`; the
  ownership check runs first. A short-lived marker (`hitl:issued:<id>`, the request's timeout
  plus one hour) records this; every decision path, `scoped-mcp-approve` and the `scoped-mcp
  hitl` CLI included, marks it decided. `scoped_mcp_hitl_confirm` returns the same statuses.
- CI job **`test-locked`**: the full suite on `uv sync --frozen --all-extras`, Python 3.13
  (vikunja#745). It fails if installing the test-only tools moves a locked package. The
  fresh-resolve 3.11-3.14 matrix stays; a comment in `ci.yml` says which job covers which set.

### Changed
- **By-value log redaction includes the Vault credential bundle** (vikunja#1168). With
  `credentials.source: vault`, every bundle value passing the usual filters is replaced with
  `<redacted-value:vault:<key>>`, alongside the env and manifest values.
  `configure_value_redaction` takes `extra_values`. `value_redaction_configured` is logged
  again after the bundle is read, as a count only.
- CI and release pin their tools (vikunja#1301): uv 0.11.18 through setup-uv's `version:`,
  pip-audit 2.10.1, and both workflows build with `uv build` from that uv rather than an
  unpinned `pip install build`.
- Every `actions/checkout` in `ci.yml`, `release.yml` and `codeql.yml` sets
  `persist-credentials: false`: no job pushes, so none keeps the job token in `.git/config`.
- `joserfc>=1.8.0,<2.0` is a direct dependency, as a floor for the version fastmcp pulls in
  through authlib (vikunja#1409 F-05). No locked version changed.
- `.gitignore` ignores core dumps as `core.[0-9]*`, so a file called `core.py` is no longer
  ignored (vikunja#1301).

### Fixed
- `GET /hitl/pending` returned `503`, and `scoped-mcp hitl list` crashed, for an hour after any
  deny made through `scoped-mcp-approve --deny` or the CLI: the deny tombstone shares the
  `hitl:` namespace and its value is not an approval record. Both listings now skip every
  side key (pre-approval and OTP tokens, deny tombstones, issued markers) and any value that
  is not a record.
- `scoped-mcp hitl decide` ended in a traceback when the decided-marker write failed, after the
  decision had been applied, so a retry read as a lost decision. The write is best-effort, as at
  the other writers: it prints a warning and the verb, and exits 0. `scoped-mcp-approve` no
  longer swallows the same failure silently; it prints a one-line warning to stderr.
- CI's `test-locked` comparison runs with `pipefail` and fails on an empty locked set, so a
  failed `uv pip freeze` can no longer pass as "the locked set did not move".

### Tests
- A malformed session id (newline, over-length, wrong shape) is left out of the forwarded
  identity headers, while the run and task ids still go (vikunja#1434 F-14).
- The `KNOWN_CONFIG_KEYS` closed-world guard also sees `self.config` / `self._config`, local
  aliases of the config dict, `"key" in config`, and `pop`/`setdefault`, with one control per
  shape (vikunja#1434 F-14). It scans `mcp_proxy_config.py` too, and fails when the config
  dict is handed whole to a function it does not scan.
- Signing is checked against agent-bus's own verifier (CI pins agent-bus at 0.7.1).

## [1.21.0] — 2026-11-08

Grant model. A manifest can record why a module's grant
differs from the platform's grant rules, and the broker says at startup which proxies have no
allowlist. Neither changes which tools are served.

### Added
- **`deviation`**, an optional module-level key (vikunja#520). A strict model: `rules` (a non-empty,
  repeat-free list from `allowlist_required`, `hitl_required`, `consistent_mode`), `reason`
  (1-500 chars, one line), `decided_by` (1-64 chars, one line), `decided` (ISO date) and
  `ticket` (any tracker reference, 1-64 chars, one line). Every field is required, and an extra key is refused. A
  malformed marker fails the manifest at load, with the field named. Metadata only:
  scoped-mcp enforces nothing from it. An external grant linter reads it.
- `scoped_mcp_status` shows a module's `deviation` under that module's entry in `modules`,
  with the text fields capped. It is not added to the shared health map, so `/health` and the
  health file are unchanged.
- **`mcp_proxy_unfiltered`** startup warning (vikunja#947): one per `mcp_proxy` module with no
  `tool_allowlist`, carrying `module`, `tool_count`, `denylisted` and `has_deviation`. Counts
  and booleans only, never tool names. It fires again when the self-healer recovers such a
  module. It warns and never refuses.

### Docs
- README: "Deviation marker", and allowlist guidance in the `mcp_proxy` section.
- Threat model: grant filtering and the deviation marker.

## [1.20.0] — 2026-11-08

Attribution and telemetry. scoped-mcp already read
`X-Forge-Run-Id` / `X-Forge-Task-Id` on every call, but used them only for HITL attribution.
They now reach an upstream that asks for them, scoped-mcp's own audit records and spans, and
rate-limit refusals say when to retry.

### Added
- **`forward_identity`** (`mcp_proxy`, HTTP only, default off). With `true`, every proxied
  call adds `X-Forge-Run-Id` and `X-Forge-Task-Id` (each only when it validated as a UUID,
  never sent empty) and `X-Forge-Session-Id` (this broker's per-client session id). The
  transport is built per call, merged over the static `headers`. `scoped-mcp validate` refuses
  a block whose static `headers` name one of the three while it is on. On stdio it is ignored
  with one `mcp_proxy_forward_identity_ignored` warning. **Attribution, not authorization**:
  nothing may gate on these ids (docs/threat-model.md).
- **`run_id` and `task_id` on `tool_call`, `tool_error` and `scope_violation` records**, null
  when absent, and **`forge.run_id` / `forge.task_id` on the OTel span**, so a trace can be
  found by task id.
- **`result_attributes`** (`mcp_proxy`): up to 8 `{tool, path, transform, name}` extractors.
  After a successful call the values at `path` (`results[].file`) are transformed
  (`first_path_segment`, the only transform) and counted onto the audit record
  (`result_attrs`) and span (`scoped_mcp.result.<name>`). Values must match
  `[A-Za-z0-9_.-]{1,64}` (else `other`); at most 32 keys. A parse failure or missing path
  records `result_attrs_error` and never fails or alters the call. Generic, for vikunja#1201
  (qmd collections).
- **`retry_after_seconds` on rate-limit refusals** (vikunja#1288), with `limit_type` and
  the limit as written in the manifest, in both the refusal message and the
  `rate_limit_exceeded` line. It is the oldest counted call's time plus the window, minus
  now, rounded up, never below 1. New `IncrementResult` and `increment_detailed()` on
  `InProcessBackend` and `DragonflyBackend`; `increment()` keeps its `(allowed, count)`
  shape, and a custom backend with only `increment()` still works (no `retry_after_seconds`
  in its refusals). The Dragonfly script now returns the oldest entry's score with a
  refusal, which also drops the extra `ZCARD` round trip.
- **`mcp_proxy_unknown_config_key`**: an `mcp_proxy` config key the module does not read is
  logged once at startup by name. Warned, not refused, so a manifest carrying a key an older
  release tolerated does not stop a broker. A test fails when `mcp_proxy.py` reads a key that
  is not in `KNOWN_CONFIG_KEYS`.

### Changed
- The rate-limit refusal message is reworded to carry the new fields:
  `Rate limit exceeded for agent 'a': global limit 120/minute (120/60s), current=120,
  limit_type=global, retry_after_seconds=14`.

### Fixed (security audit, round 1)

- `mcp_proxy` config validation reports a non-mapping `headers` (`headers: 5`, a list)
  as a problem instead of raising `TypeError` from `scoped-mcp validate` and module init.
- The threat model, manifest schema and `mcp_proxy` docstrings now state what
  `result_attributes` really records: a value matching `[A-Za-z0-9_.-]{1,64}` is kept
  verbatim, so `path` must select non-sensitive identifier fields.

## [1.19.4] — 2026-11-06

Patch release: URL-userinfo log redaction, a HITL message fix, a dependency bump, and four
small correctness fixes.

### Security
- URL userinfo is now redacted by shape in log lines: `scheme://user:pass@host`, or a bare
  token as the user, becomes `scheme://***@host`. A URL is found by its `://`, whatever
  precedes it (`pip -i<url>`, `curl -x<url>` are covered). Before this, a credential URL in
  a tool argument reached the `tool_call` audit line (`log_args` defaults to on) and the
  MCP client's DEBUG trace on stderr verbatim. The boundary is decided on the whole text
  after `://` (to the next whitespace): userinfo ends at its last `@`, so a password
  containing `@` is fully covered. When the text before that `@` holds a `/`, `?` or `#` (an
  unencoded delimiter inside a password, or an `@` that is really in a path, query or
  fragment), the boundary is ambiguous and everything after `://` is replaced with
  `<redacted>`. This deliberately over-redacts URLs such as `https://host/@scope/pkg`. The
  scan is linear in input length. Only text after a `://` is redacted, so these are not
  covered: forms with no `://` (`unix:/path`, scheme-relative `//u:p@h`, scheme-less
  `u:p@host:5432`), a credential ahead of an embedded `://` in the same token, and a URL
  broken by whitespace. By-value redaction still covers a known secret in any of them.
  (vikunja#1227)
- The HITL rejection message under `hitl.signing.mode: observe` pointed at the wrong
  approval route. Every signing mode other than `off` now names only the operator's
  `approve_command`. (vikunja#982)
- `joserfc` (a transitive dependency, via authlib) is bumped from 1.7.1 to 1.8.0 in `uv.lock`,
  clearing GHSA-9pg5-8c7x-5hfx and GHSA-jpxq-7h8p-2q76.

### Fixed
- The `httpx` and `httpcore` loggers are set to WARNING. The root logger stays at DEBUG
  for scoped-mcp's own loggers, but successful-request and connection trace no longer
  fills stderr (about 70% of a long-running broker's error log). (vikunja#554)
- The rate-limit spec and the InfluxDB RFC3339/duration validators accept only ASCII
  digits. `\d` on a `str` pattern matches any Unicode digit. (vikunja#1221)
- The HITL endpoint's clone-suffix normalisation of an agent id (`sysadmin-01` → `sysadmin`)
  strips only ASCII digits at the very end of the string, with the same `\d` / `$` reasoning.
- The `VaultCredentialSource` docstring example gave a KV v2 path that included the
  `secret/data/` prefix, which hvac adds itself. It now shows the mount-relative path.

## [1.19.3] — 2026-10-28

Comment-only follow-up to 1.19.2's security audit. No behaviour change.

### Security
- Two source comments carried an internal tracker database id next to the public
  `vikunja#N` reference: `ecosystem.config.js` (added in 1.19.2) and
  `modules/mcp_proxy.py` (since 1.17.2). Both now cite `vikunja#N` only, and the
  `mcp_proxy.py` comment no longer names the maintainer's host. Already-published sdists and
  wheels for 1.17.2–1.19.2 keep the old text.
- Correction to 1.19.2's notes: the pypa/gh-action-pypi-publish 1.14.3 bump (#123) is a
  security fix upstream (GHSA-5xjx-3w67-w9x9, plus hash-checking of the action's own runtime
  dependencies). 1.19.2 was the first release published with it.

## [1.19.2] — 2026-10-28

Dependency-security release: clears the 8 advisories that turned the Dependency audit red,
and lands the open dependency and deploy-config PRs. No change to scoped-mcp's own code.
Build plan `scoped-mcp-open-prs-2026-10`, vikunja#1297.

### Fixed
- `ecosystem.config.js` gives every broker `exp_backoff_restart_delay: 1000`. Against a sealed
  OpenBao the broker exits in ~0.64 s, and with no delay PM2 parked all of them `errored`
  within seconds of a reboot, so none recovered after the unseal. They now retry every
  <= 15 s until the store unseals (vikunja#1268). Deploy-side only: the file is not in the
  wheel, and it takes effect only when a broker is deleted and started again from it.

### Security
- **Lock bump for 8 advisories in two transitive dependencies** (lock only; pyproject ranges
  unchanged). This turned the Dependency audit red on every run from 2026-10-27.
  - authlib 1.7.2 → 1.9.1 (via fastmcp-slim): CVE-2026-96760 / GHSA-6v38-4h7w-rj9h,
    CVE-2026-114618 / GHSA-fch4-3c6x-j4gc, CVE-2026-114615 / GHSA-7vr2-2fgp-9w7p,
    CVE-2026-114617 / GHSA-c5mf-xmp2-59rc, CVE-2026-114620 / GHSA-x4rv-c3wx-4cr8,
    CVE-2026-114614 / GHSA-jj7h-c3hg-m23x, CVE-2026-114616 / GHSA-8m4g-j4wp-wgcg.
  - dnspython 2.8.0 → 2.9.0 (via email-validator): CVE-2026-114605 / GHSA-45c3-73f7-pv4m.
  - Not reachable in scoped-mcp's configuration. HTTP auth is the static per-agent
    `BearerTokenVerifier`, nothing in `src/` uses authlib, email-validator or dnspython, and
    importing the server loads neither package (fastmcp imports its authlib-based providers
    lazily).

### Dependencies
- sqlglot 30.21.0 → 30.24.0 in the lock (#125). It is the parser behind the sqlite module's
  statement checks. The read-only and blocked-statement pins all pass on it, none skipped.
- ruff 0.17.0 → 0.17.2 (dev tooling, #117). It flags nothing new.
- CI actions: astral-sh/setup-uv 10.3.2 (#124), pypa/gh-action-pypi-publish 1.14.3 (#123), and
  the codeql-action group 4.39.1 with init, analyze and upload-sarif kept on one sha (#120).

### Docs
- OpenBao is documented as a supported Vault credential source (same API, hvac client and
  `VAULT_ADDR`; no code change). `examples/vault/setup.sh` takes `VAULT_CLI=bao`.
- The Vault example path is now relative to the KV v2 mount (`agents/{agent_type}`). The old
  `secret/data/...` form was read as `secret/data/secret/data/...` and could never succeed.
- The example policy grants one exact per-agent read path, no wildcard.
- README notes the restart policy needed when the store is sealed at startup.

## [1.19.1] — 2026-10-24

Tests that fail when a security control is removed, and one identity-validation fix. Build
plan `scoped-mcp-isolation-test-hardening-2026-10`, vikunja#1219.

Sixteen single-line edits that each removed a control left all 1,147 tests passing,
including dropping the HITL/rate-limit/argument-filter middleware for every tool, sqlite's
read-only enforcement and the audit log's `agent_id`. Each of the sixteen now fails the suite.

### Security
- **Anchored validators reject a trailing newline.** `re.match` with a pattern ending in `$`
  accepts `"dev\n"`, because `$` also matches before a final newline. The bearer token's
  `agent_id` claim was checked that way (F-01 guard), and the claim is not stripped. It is not
  reachable today, since the only issuer stamps the validated `AGENT_ID`. Every `^…$` validator in
  `src/` now uses `fullmatch`: agent id and type, manifest `agent_type`, rate limits, ntfy topic
  and Matrix room, Grafana UID and datasource name, InfluxDB measurement and identifier.
- **Dependencies:** fastmcp 3.4.8 → 3.4.11 (GHSA-7xgj-8392-5q4r) and certifi 2026.5.20 →
  2026.10.23 (PYSEC-2026-4320), in the lockfile (#122). The FastMCP advisory skips
  component-level authorization after a transform. scoped-mcp sets no component auth policy,
  so it is not reachable here.

### Changed
- `server.py`: the HTTP pre-flight checks (bearer token present, loopback bind and port) are
  extracted into `_build_http_auth` and `_check_http_bind` so they can be tested. Behaviour
  and order are unchanged.

### Tests
- **Out-of-band isolation and audit identity** (`tests/test_isolation_out_of_band.py`),
  suggested by @bhooshanvarma in GitHub #83. Two agents share an `agent_type` and differ
  only in `agent_id`.
  - Each agent's sqlite file and filesystem root is opened directly with `sqlite3` /
    `pathlib`, not through the module, to check the agent wrote only its own backend.
  - Tool calls go through a real `build_server`, and the `agent_id` in the audit file is
    checked against the backend the call changed.
  - `query()` and `execute()` refusals are verified on the public tools, with the schema
    re-read independently.
  - Every filesystem tool, `list_dir` included, refuses an absolute path, `../<other agent>`
    and the other agent's root.
- Registry wiring: middleware runs, and a `mode: read` module does not register write tools.
  Both are tested at startup and on the self-heal re-registration path.
- M8: the dangling-symlink ancestor case, which only the ancestor walk catches. The existing
  test's `match="symlink"` was satisfied by pytest's tmp directory name, not the error.
- Constant-time compares are pinned structurally, since a behavioural test cannot see timing:
  - every function that compares a secret (the HTTP bearer, the HITL endpoint bearer, the
    Phase 2 OTP) must still call `hmac.compare_digest`;
  - a new `compare_digest` call site, whether written `hmac.compare_digest` or as a bare
    imported name, fails the suite until it is registered;
  - no `==`, `!=`, `in` or `not in` in `src/` may have a secret-named operand. Name matching
    is heuristic. Presence checks against `None` or `""` are allowed, as are three reviewed
    non-secret compares, each listed in the test with its reason.
- Secrets file at `0o604` and a foreign owner, both under `strict_permissions`.
- Redaction tests:
  - lowercase sensitive keys (`api_token`, `db_password`), as arguments and as top-level
    log fields through a configured logger;
  - `https://<token>@host` with no password.
- A field-scoped argument-filter rule still blocks when a non-matching field comes first.
- HTTP refusals: no bearer token, a non-loopback host, no port. A separate test pins today's
  equality between the token's `agent_id` claim and the env identity.

## [1.19.0] — 2026-10-19

A cap on forwarded binary blocks, private audit logs and by-value redaction. Build plan
`obs-followups-2026-10-p2-scoped-mcp-fixes`.

### Added
- **`content_limits.max_binary_bytes`** (manifest, default 10 MiB; `0` disables it), with a
  per-module `config.max_binary_bytes` override on `mcp_proxy`. An image or audio block, or
  an embedded blob, whose **decoded** size is over the cap is replaced with a text stub
  naming its kind, MIME type and size. The other blocks are kept. The drop is logged to ops
  as `mcp_proxy_binary_dropped`, without the payload. The size is measured on the string as
  sent (padding and whitespace included) plus any extra fields, `_meta` or annotations, so
  neither can carry a payload past the cap. Non-ASCII `data` (not base64) is counted at its
  full UTF-8 size. The cap is per block. `scoped-mcp validate` rejects a
  negative, boolean or non-integer cap. Closes vikunja#1071 (audit
  2026-10-11/scoped-mcp-proxy-content-1070 F-04).

### Security
- **Audit and ops files are `0600`** whatever the umask, including rotated ones, and an
  existing one the process owns is tightened on open. The agent-bus session JSONL is created
  `0600` when scoped-mcp creates it; one another writer made keeps its mode. A missing log
  directory is created `0700`; an existing one is not re-moded. Under PM2 (umask 022) these
  files were `0644`, so any local UID could read tool arguments. vikunja#1075 item 3.
- **By-value redaction.** Pattern redaction let a secret with no recognisable shape through
  (a Dockhand API token, an ntfy topic URL). At startup the proxy now collects the values of
  the sensitive-named variables in its environment (the existing suffixes plus `_SECRET_ID`,
  `_ROLE_ID`, `_DSN`, `_BEARER`, `_PAT`, `_WEBHOOK[_URL]`), every URL value carrying
  userinfo, `SCOPED_MCP_ALERT_NTFY_URL`, and every `${VAR}` the manifest references, and replaces them in every log string with
  `<redacted-value:NAME>`, longest value first and before the pattern pass. It covers the
  stdlib records on stderr too, tracebacks and stack info included. That runs in a
  `LogRecord` factory, so it also reaches FastMCP's own `fastmcp.*` loggers, which do not
  propagate to root. Tuples, sets, dict keys and object `repr()`s are scanned on the file
  sinks, and each value's `repr`- and JSON-escaped forms are matched as well. Values under 12 characters, digit-only values and bare URL
  origins are skipped. Only a count of values is logged. vikunja#1075 item 3 (audit
  2026-10-12/observability-refresh-2026-10-p4-secrets-access F-02).

## [1.18.0] — 2026-10-16

HITL lifecycle events. Build plan `operator-panel-2026-09-p3-lifecycle-events`, Phase 4.

### Added
- **`audit.agent_bus_hitl_emit`** (default `false`, requires `audit.agent_bus_comms_dir`).
  When on, the proxy writes `hitl.requested`, `hitl.approved`, `hitl.refused` and
  `hitl.closed` as files in `<agent_bus_comms_dir>/outbox/scoped-mcp/`, in agent-bus's
  producer-outbox format. agent-bus drains them into its chained log. These events go to
  the outbox, not to `audit.py`'s session-log append, which is unlocked and unchained.
  **No event carries a tool-argument value.** A sentinel test covers request, approve,
  consume, deny, expire and refuse under signing `off`, `observe` and `enforce`. A failed
  emit never changes the gate's decision.
- **The HITL reconcile.** Until now, an expired request or one denied through
  `scoped-mcp-approve --deny` left its `hitl_approvals` row `pending` for ever. With
  events on, each process closes its own agent's stale rows every 30 s: `denied` when the
  approver's tombstone is present, otherwise `expired` once the timeout plus the 120 s
  signed-token lifetime has passed. The update is guarded on `state = 'pending'`, and only
  the process that changed the row emits `hitl.closed`.
- `scoped-mcp-approve --deny` writes a `hitl:denied:<approval_id>` tombstone (TTL 1 h) after
  it claims the request. The tombstone authorises nothing.
- `RegistryDB.list_pending_hitl()`. `RegistryDB.resolve_hitl_approval()` now returns whether
  it updated a row; existing callers ignore the value.

### Security
- Fixes from the security audit and CodeRabbit review of this release:
  - **Unreadable tombstone (CodeRabbit CR-01 on #115):** a state-backend error reading
    the deny tombstone leaves the row pending. Before, it was taken as "no tombstone".
  - **Unsigned path (audit F-06):** the reconcile's grace is 300 s when unsigned tokens
    are accepted. `scoped-mcp hitl reject` writes the deny tombstone. An unsigned consume
    of a CLI-approved row (still `pending`) records it `consumed`. Before, such rows read
    as `expired`.
  - **Hung filesystem (audit F-08):** each emit is bounded at 2 s, so a hung filesystem
    cannot stall a gated call.
  - **Scoped `approval_id` (re-check round 2, R2-04):** an unsigned token's
    `approval_id` must belong to this agent before it resolves any registry row. The
    endpoint writes the `approved` row before the token, and moves the row to
    `expired` if the token write fails.

### Changed
- `HitlMiddleware._accept_preapproval` returns `(accepted, signed_approval_id,
  refusal_reason)`.

## [1.17.2] — 2026-10-11

### Fixed
- **`mcp_proxy` no longer drops image, audio and resource blocks from a result that also
  has text** (vikunja#1070). It joined the text blocks and returned only that string, so
  everything else in the result was discarded, with no log line or error. grafana-mcp's
  `get_panel_image` returns `[image, text deeplink]`, and agents only ever got the deeplink.
  If a result holds any non-text block, the proxy now returns the content blocks unchanged
  and FastMCP forwards each one. Results with only text are still returned as one joined
  string. When an upstream returns structured data *and* a non-text block, the content
  blocks win. The proxied tool declares no output schema, so the structured data would
  reach the agent as JSON text anyway, and upstreams that follow the spec put that JSON in
  a text block.

### Security
- **`response_filters` scan every string on an MCP content block.** The filter only walked
  `str`, `dict` and `list`, so a content list from the fix above would have carried text past
  every `block`/`redact` rule. Each block (text, image, audio, resource link, embedded
  resource) is now dumped, filtered as a dict, and re-validated into its type. That covers
  `text`, `_meta`, extra fields, URIs and resource-link `name`/`title`/`description`.
  Image/audio `data` and resource `blob`s are taken out of the string pass, so a pattern
  can never rewrite base64. If redaction leaves a block the model rejects (for example a
  URI redacted whole), the response is blocked rather than forwarded unfiltered (audit
  F-01).
- **Text-typed blobs are decoded and scanned.** An embedded `BlobResourceContents` whose
  `mimeType` is `text/*`, JSON, XML, `+json`/`+xml` or absent is base64-decoded and checked
  with each rule's `decode` steps. A `block` or `redact` match blocks the response, since
  redacting inside base64 means nothing. Text blobs have their own 4 MiB decode cap, not
  the 64 KiB cap used for nested decode candidates. A text blob over that cap, or one that
  is not valid base64, is blocked rather than forwarded unscanned (audit F-02, R2-02).
  "Valid" means strict, padded, standard-alphabet base64. Line-wrapped, unpadded and url-safe
  blobs are blocked as `text-blob-unscannable`. So is a binary blob that has no `mimeType`
  and uses one of those forms. Read such a block as a format mismatch, not a detected leak
  (audit R3-02). A resource that carries both `blob` and `text` (not valid MCP: `mcp.types`
  parses it as a text resource with `blob` as an extra field) gets the same blob treatment
  at any size (audit R3-01). Blobs labelled as binary (`application/octet-stream`,
  `image/*`, ...) are still not scanned, even if they hold text.
- **`redact` with `decode` now redacts.** When only a decoded candidate matched (for
  example a base64-encoded credential), the substitution ran on the raw string, which did
  not contain the match. The value went out unchanged and `response_filter_redacted` was
  still logged. This has been the case since `decode` was added. Such a value is now
  replaced whole with `[REDACTED]` (audit R2-01).
- **Structured output from model-typed upstream tools is filtered.** The FastMCP client
  hydrates such output into a generated class, which the filter returned unscanned and
  without logging. So for those tools the credential rule did nothing. This was the case
  before this release too. The proxy now converts `result.data` to plain JSON types first
  (audit F-03).
- Deferred: no size cap on forwarded binary blocks (vikunja#1071). Accepted: images are a
  prompt-injection channel that text filters cannot screen. Both are marked in
  `_unwrap_result`. Also accepted: dict keys and extra-field names are not scanned, only
  values (audit R2-03).

## [1.17.1] — 2026-10-06

Dependency release. No application code changed.

### Changed
- **sqlglot 30.19.0 → 30.21.0** (#102). sqlglot is the parser behind the `sqlite` module's
  read-only and single-statement guards, so the bump went in only after
  the guard's behaviour was pinned (#104). The new tests cover writes behind a
  read-looking CTE, `INSERT OR REPLACE`, `DELETE … RETURNING`, and `;` hidden after a
  comment or string. They pass on both versions, and two mutants confirm they can fail. A
  30-statement differential parse is byte-identical across the two versions.
- **cryptography 50.0.1 → 50.0.2** (#103), a core dependency: it verifies the Ed25519
  signature on every HITL approval (`hitl_signing.py`).
- **OpenTelemetry 1.44.0 → 1.45.0** (semantic-conventions 0.65b0 → 0.66b0), one group PR
  (#100). ruff 0.16.8 → 0.16.10 (dev only).
- **Dependabot `uv`: `opentelemetry` and `dev-tools` groups.** Every per-package OTel PR
  already moved the whole family in `uv.lock`, so they were one change filed several times.
  `dev-dependencies` never caught the tools because `dev` is an optional-dependencies extra,
  not a `[dependency-groups]` table, so ruff arrived on its own. Both groups sit above
  `dev-dependencies`, since a dependency joins the first group it matches (vikunja#1031).

### Security
- **pyjwt 2.13.0 → 2.15.1 and urllib3 2.7.0 → 2.8.0 in `uv.lock`** (PYSEC-2026-4140..4152,
  CVE-2026-102275; PYSEC-2026-4175/4176/4177). Both are transitive (via `mcp` and `redis`, and
  via `requests`), so no Dependabot PR touched them, and every PR failed `Dependency audit` on
  what it inherited from `main`. pyjwt is not reached by scoped-mcp's own code: the bearer
  check is a static constant-time compare, and the only `jwt.decode` in the tree is redis's
  `JWToken`, which nothing constructs (vikunja#1017).

## [1.17.0] — 2026-09-27

### Security

- **Signed HITL approvals (`hitl.signing`).** Until now a HITL approval was a
  pre-approval key that *existed*: `HitlMiddleware` forwarded a gated call if
  `hitl:preapproved:{tool}:{args_hash}` was present and never read its value. Four
  routes wrote that key — `POST /hitl/approve`, `scoped-mcp hitl approve`,
  `scoped_mcp_hitl_confirm`, and a direct state-backend write — and wherever the agent
  shares an OS user with its proxy it can reach every one. With
  `hitl.signing.mode: enforce` the value must be an Ed25519 statement
  `{v, agent_id, approval_id, tool, args_sha256, issued_at, expires_at}`, where
  `args_sha256` is the full SHA-256 of the canonical arguments (the 16-hex `args_hash`
  only names the key). It must be signed by an approver key, verified against `hitl.signing.public_key_path`, valid for at most
  120 s and used at most once per process. Every failure is logged as
  `hitl_signature_rejected` with a reason class and treated as no approval. `observe`
  verifies and logs but accepts, for rollout. **Default `off`: no behaviour change.**
- Under `enforce`: `scoped_mcp_hitl_confirm` and `POST /hitl/approve` are not
  registered, `hitl.mode: interactive` is a manifest validation error, and
  `scoped-mcp hitl approve` exits 4 naming the configured approve command. The
  rejection message tells the agent that only the operator can approve, and how.

### Added

- **`scoped-mcp-approve`** console script: the signer. It accepts only an approval id of
  the exact generated shape. It reads the pending record, recomputes the argument digest
  from the canonical arguments now stored there (only when signing is on) and refuses on
  a mismatch, so a record pairing a harmless summary with harmful arguments cannot be
  signed. It shows the arguments untruncated and without
  pattern redaction (values under secret-looking keys become length + digest), with
  control and non-ASCII characters escaped, reads `y/N` from `/dev/tty`, and
  refuses without a terminal. Its config and private key must be owner-only (`stat`-checked).
- `docs/threat-model.md` documents what signing does not stop: process substitution
  and an editable install when the agent shares the proxy's OS user, and replay across
  a restart or across processes within a statement's lifetime.

### Changed

- `cryptography` is now a core dependency (it was in the `vault` extra); the verifier
  cannot be optional.
- A consumed pre-approval token is claimed with `GETDEL` instead of `GET` then `DELETE`.
- `scoped-mcp hitl approve` no longer writes the legacy tool-name-only key for a pending
  record without `args_hash`. The middleware never read that key, so it approved nothing.

### Fixed

- `anyio` 4.13.0 → 4.14.2 in `uv.lock` (two advisories). codeql-action subpaths grouped
  in Dependabot for both version and security updates, so they cannot split again.
- Two `hitl` CLI tests passed on a manifest that failed validation rather than for the
  reason they named. They now load a valid manifest first.

### Maintenance

Also in this release, merged since 1.16.0 as their own PRs: `.coderabbit.yaml` with
`inheritance: true` (#84), sqlglot 30.19.0 (#90), astral-sh/setup-uv 10.2.0 (#92), and ruff
0.16.8, which widens the dev bound to `<0.17` with no lint changes needed (#85).

## [1.16.0] — 2026-09-08

Schema and config fidelity in `mcp_proxy`. The headline is that the proxy stopped
publishing a narrower schema than its upstreams declared — a defect that had made 25
parameters across 2 upstreams unusable for every agent, invisibly, since they were
introduced.

### Fixed

- **`mcp_proxy` silently narrowed union-typed parameters in the schema it published.**
  `_signature_from_schema.py_type` took the first non-null branch of a union, for both the
  `anyOf: [...]` and `type: [...]` spellings. FastMCP derives the advertised `inputSchema`
  from that annotation, so the narrowing did not stay inside the proxy — it reached every
  client, which then validated against it. It was also branch-order dependent:
  `anyOf:[integer,string]` published `"type": "integer"` and `anyOf:[string,integer]`
  published `"type": "string"`, so which values an agent could pass depended on the order
  the upstream happened to emit its union rather than on anything either side declared.

  The defect was invisible from the caller side, which is why it survived. `_validate_arguments`
  re-validates against the full un-narrowed upstream schema, so the proxy itself would have
  accepted the value — it simply never arrived, because the client rejected it first against
  the narrower schema it had been given.

  Measured across the developer manifest's 14 proxied upstreams (229 tools, 717 parameters):
  25 parameters were affected in 2 upstreams — `vikunja-mcp` (22 params over 20 tools:
  `task_id` ×20, `other_task_id` ×2) and `searxng-mcp` (`site: string | array` ×3). The
  `vikunja-mcp` half means `#N` ticket references, shipped in v0.5.0 and widened in v0.11.0,
  had never been usable through any proxy by any agent. The `searxng-mcp` half was not
  previously reported: passing a list of sites was equally impossible.

  Exactly one non-null branch remains `Optional[T]` and annotates `T`, unchanged. Two or more
  now annotate a real union. An `anyOf` branch that is itself a `type: [...]` list — the two
  union spellings nested — is flattened into that union. A branch that cannot be expressed as
  a Python annotation at all widens the whole property to `Any` rather than letting a lone
  typed sibling narrow it: never narrower than upstream, with the call path still checked
  against the true schema. No parameter in the live fleet takes that path today.

  No schema shape raises out of `_signature_from_schema`. That matters more than any single
  narrowing, because `_discover_tools` has no per-tool `try`/`except` — one malformed schema
  would abort discovery for the whole module and deny every tool from that upstream.
  (vikunja#755)

- **`tests/test_ops_alert.py` read alert config from the ambient environment**, so the suite
  passed or failed depending on the operator's shell. `SCOPED_MCP_ALERT_NTFY_URL` is exported
  by 7 of the agent `.env` files, and sourcing one turned two passing tests red on unmodified
  code. CI never saw it — the runner's environment is clean — so it always presented as
  "green in CI, red locally". Now isolated by an autouse fixture whose variable roster is
  derived from `ops_alert`'s own name constants rather than restated, so a sixth alert
  variable cannot escape isolation the same way. (vikunja#604)

### Added

- **`mcp_proxy` warns when `env` is set on an HTTP module**, mirroring the existing
  headers-on-stdio warning. It was previously accepted in silence, so the block looked
  applied while doing nothing. Key names only, never values.

### Documentation

- **The `env` config key is now documented** (vikunja#738), including the two properties that
  matter and that nothing stated before: a spawned stdio child does **not** inherit
  scoped-mcp's environment — it gets the MCP SDK's minimal safe base (`HOME`, `LOGNAME`,
  `PATH`, `SHELL`, `USER`) and nothing more — and `env` **extends** that base rather than
  replacing it. Both are now asserted against a real spawned child; the existing tests
  asserted only that `env` reached the transport spec, which cannot observe either.

  This also corrects vikunja#436's diagnosis. Forwarding has worked since `be7971b`
  (2026-06-18), two months before that ticket was filed. `agent-bus`'s child lacked its NATS
  credential because no manifest declares an `env:` block for it — a manifest change, not a
  code one.

- **`${VAR}` substitution is described accurately.** It was documented as a feature of
  `headers`; in fact `manifest.py` expands the whole manifest as text before YAML parsing, so
  it applies to every field including `env`, only in the braced form, and an undefined
  variable fails agent startup rather than yielding an empty string.

- **Both `_signature_from_schema` docstrings rewritten.** The old text argued a lossy type
  mapping was safe *because* `_validate_arguments` re-checks the call. That is true of the
  call path and false of the advertise path, and it is the reasoning that let vikunja#755
  through.


## [1.15.0] — 2026-09-08

Promotion to the **Flagship** repo tier. No runtime behaviour changes — the whole of this
release is supply chain, dependency and gate work, plus the dependency-range tightening
that comes with it.

### Security

- **`uv.lock` was stale by nearly three months and carried four known-vulnerable pins.**
  The lock was last regenerated 2026-06-14 against a `pyproject.toml` last changed
  2026-08-31; it recorded this project at v1.3.4, and `asyncpg` — declared in two extras —
  was absent from it entirely. Regenerating it and auditing the result surfaced advisories
  in `aiosmtplib` (CVE-2026-55558), `cryptography` (PYSEC-2026-3552), `mcp`
  (PYSEC-2026-3483) and `pydantic-settings` (GHSA-4xgf-cpjx-pc3j). All four are upstream
  advisories with published fixes and all four are now updated past them.

  These were invisible because the audit gate was not reading the lock — see below.

- **Dependency floors raised past two of those advisories.** `aiosmtplib` to `>=5.1.2` and
  `cryptography` to `>=50.0`, so the published ranges cannot resolve to a version with a
  known advisory even though a resolver would normally pick something newer.

- **Three test fixtures carried an operator workstation's real LAN address.** Replaced with
  RFC 5737 documentation addresses. Found by this release's own secret-scanning config.

### Added

- **`.github/ci/verify-dist.sh`** — artefact verification, called from both `ci.yml` and
  `release.yml`. Asserts wheel layout and contents, version agreement between the wheel, the
  sdist, `pyproject.toml` and the release tag, absence of secret-shaped filenames in either
  artefact, presence of the package and its entry point, a clean-venv install, validation of
  every manifest in `examples/` from the installed wheel, and that the installed wheel
  enforces the scoping contract in both directions.
- **`release.yml` now verifies before it publishes.** A `verify` job sits between `build` and
  `publish-pypi`. Previously nothing between the build and the upload asserted anything about
  what was being pushed to PyPI, and PyPI does not allow re-uploading a filename.
- **CodeQL** (`python` and `actions`, `security-and-quality`) and **OSSF Scorecard**
  (`publish_results: true`) workflows.
- **`.github/dependabot.yml`** — ecosystems `uv` and `github-actions`, majors ignored. The
  ecosystem is `uv`, not `pip`: `pip` updates `pyproject.toml` and leaves `uv.lock` frozen,
  which is the failure this release exists to fix, wearing the appearance of coverage.
- **`.github/CODEOWNERS`**, **`CODE_OF_CONDUCT.md`**, issue templates, a pull request
  template, and **`.gitleaks.toml`**.

### Changed

- **The dependency audit no longer re-resolves.** `ci.yml` ran `pip-audit --strict .`, which
  reads the range specs in `pyproject.toml` and resolves them fresh — reporting on what a new
  install would get today, never on what this project pins. It was green while the lock
  carried the four advisories above. It is now `uv export --format pylock.toml` followed by
  `pip-audit --strict --locked`, split into separate runtime and dev gates, and preceded by
  `uv lock --check` so a stale lock fails the build rather than being silently audited.
  (vikunja#670)
- **Every dependency range is bounded on both sides**, runtime, extras and dev. An unbounded
  upper bound is an unstated assumption that every future major is compatible; vikunja#627 is
  what that assumption costs.
- **Least-privilege `permissions:` on every workflow.** `ci.yml` had no block at all.
  `release.yml` declared `id-token: write` at the top level, granting the OIDC-minting
  capability to all three of its jobs when only `publish-pypi` exchanges it; it is now scoped
  to that job.
- **`ci.yml`'s "Verify wheel contents" step now verifies wheel contents.** It installed the
  wheel and imported the package — a useful install smoke, and not a contents assertion.
- **The coverage floor records its measurement and a date.** `fail_under = 88` against a
  measured **91.02% over 876 tests on 2026-09-08**. The previous comment said "~2 points
  under actual CI coverage (~90%)" — approximate, undated, and by then wrong.
- **`examples/` is exercised by CI.** All five manifests in `examples/manifests/` are
  validated against the installed wheel; previously no workflow referenced `examples/` at all.
- **`.pre-commit-config.yaml` ruff pin realigned** from v0.11.6 to v0.15.17, matching the
  `ruff>=0.15,<0.16` bound CI now enforces.

### Baselines recorded

Measured values, dated, so a later reader can tell a deliberate number from a stale one — the
same discipline the coverage floor is under (vikunja#680).

- **OSSF Scorecard: 6.6** — first published result, 2026-09-08, against commit `0770a3c`.
  Note the workflow has no `pull_request` trigger, so this could not come from the PR that
  added it; the first run is the first push to `main`. Treat the score as a measurement, not a
  target: several checks assess things this project deliberately does not do (signed releases,
  branch protection on a single-maintainer repo).
- **Test coverage: 91.02%** over 876 tests, 2026-09-08, against a `fail_under = 88` floor.
- **GitHub community profile: 100%**, 2026-09-08 (71% before this release — the community
  files were on the PR branch, and GitHub measures the default branch).

## [1.14.0] — 2026-08-31

### Added

- **HITL approvals are now attributable to the run that produced them (vikunja#596).**
  Every one of the 382 rows in `hitl_approvals` had a NULL `session_id`. The cause was
  not a failure: `insert_hitl_approval` has always accepted a `session_id`, and
  `hitl.py` simply never passed one. `task-dispatcher` has likewise always minted a
  per-launch `FORGE_RUN_ID` and injected it into the launched agent's environment.
  Nothing connected the two.

  **The run id now reaches the broker as a request header, not an environment
  variable.** This is the part worth reading: under the deployed HTTP transport
  scoped-mcp is *not* a per-session process — `run-scoped-mcp-http.sh` starts one
  long-lived PM2 process per agent at boot, which serves every run that agent ever
  performs. `FORGE_RUN_ID` lives in the `claude` CLI child's environment, on the far
  side of a socket, so reading `os.environ` in the broker would have found nothing,
  forever. Each agent's `.mcp.json` now forwards `X-Forge-Run-Id` / `X-Forge-Task-Id`
  via the CLI's `${VAR}` header interpolation — the same mechanism
  `SCOPED_MCP_BEARER_TOKEN` already uses. The `os.environ` path is kept as a fallback
  for the stdio transport, where the broker *is* per-session.

  A new `SessionAttributionMiddleware` registers the session via the existing
  `upsert_session`. It is placed **after the rate limiter and arg filter, before
  HITL**, and both halves matter: before HITL because `hitl_approvals.session_id` is
  a real foreign key so the row must exist first, and after the rate limiter because
  this middleware performs a database write — running it first would put an unmetered
  write ahead of the only thing bounding call volume, letting an agent that loops
  calls with a fresh run id grow the `sessions` table without hitting the limit.
  Registration is memoised per run id and refreshed every 60s, which also advances
  `sessions.last_seen_at` — previously every row had `last_seen_at == started_at`,
  one of them since 2026-07-17.

  `session_tasks` gets its first writer too, linking a session to the task it was
  launched for.

- **`session_registry` block in `scoped_mcp_status`.** The registry fails open by
  design — a down database must never block a HITL-gated tool call — but that failure
  was invisible: one WARNING at startup, then every writer silently no-oping. `state`
  reports `disabled` / `uninitialised` / `unavailable` / `recording`, where
  `unavailable` means approvals are landing unattributed. It deliberately does **not**
  affect top-level `healthy`, and never contains the DSN. Follows the
  `credential_health()` precedent.

### Fixed

- **An unknown `session_id` would have destroyed the approval audit row.**
  `hitl_approvals.session_id` carries a real FK, so a plain INSERT of an id with no
  `sessions` row raises `hitl_approvals_session_id_fkey` — and `insert_hitl_approval`'s
  fail-open `except` would have swallowed it, losing the entire approval record rather
  than just its attribution. The id is now resolved through a subselect, so an unknown
  session stores NULL and the row survives. Verified against the live schema.

### Security

- **The run id is validated as a UUID before use, and this is a control rather than
  tidiness.** When `FORGE_RUN_ID` is unset the Claude CLI interpolates the header to
  the *literal string* `${FORGE_RUN_ID}` — not an empty value, not an absent header
  (measured, not assumed). Accepting it would have registered one shared `sessions` row
  named `${FORGE_RUN_ID}` that every interactive approval across every agent joined to,
  turning an audit column from "unknown" into "known and wrong". An id that does not
  validate means no launcher-minted identity: nothing is registered and the column stays
  NULL. **A session id is never self-generated** — a self-minted UUID is
  indistinguishable in the table from a real one while carrying none of the guarantee,
  which would convert an audit control into self-attestation.

- `agent_id` is never taken from a header. It remains the broker's own root-controlled
  `AGENT_ID`, pinned by a per-agent port and bearer token, so *who acted* stays
  non-spoofable; only the session correlation rides the header.

- **A session id you do not already own is not your identity** (security audit, High).
  `sessions.session_id` is a bare TEXT primary key with no binding to an agent, and the
  run id arrives validated only as a well-formed UUID — not as *belonging to the caller*.
  Real run ids are readable from `~/.claude/comms/artifacts/task-launches/` by any agent
  running as the same user, and sessions are never closed, so every historical id stays a
  live target. As first written, `upsert_session`'s `ON CONFLICT` reassigned
  `agent_id = EXCLUDED.agent_id`, so whichever agent presented an id last owned the row —
  a session hijack reachable with nothing but a read of that directory and a request to
  the attacker's own broker.

  Closed in two parts, because the first alone is not sufficient: `agent_id` is no longer
  in the `DO UPDATE SET` list at all, **and** the update is guarded by
  `WHERE sessions.agent_id = EXCLUDED.agent_id` with `RETURNING session_id`, so a
  mismatched caller gets no row back and the upsert reports failure. Merely preserving the
  owner would still have handed the caller the id, letting it stamp its own approvals with
  someone else's session — the same misattribution running the other way. A mismatch is
  never legitimate (a run id is minted per launch for exactly one agent) and is logged at
  WARNING as `registry_session_owner_mismatch`.

- The 382 pre-existing approvals are **not** backfilled. The originating session is
  unrecoverable — `approval_id` carries the agent, not the session — and a synthesised
  value would be worse than NULL in an audit column.

### Known limitations

- **Sessions are never closed.** `status` stays `active`; read it as "last seen at
  `last_seen_at`", not "running now". A terminal status needs the launcher's exit
  signal, which lives in task-dispatcher's run records — that component runs from cron
  with no database access, so wiring it up means adding `asyncpg` and a DSN to a cron
  job and is tracked separately.

## [1.13.0] — 2026-08-25

### Fixed

- **Release workflow could not publish to PyPI.** `pypa/gh-action-pypi-publish` was pinned
  at v1.14.0, whose bundled Twine rejects `Metadata-Version: 2.5` outright
  (`InvalidDistribution: '2.5' is not a valid metadata version`). Current `hatchling`
  (1.32.0) emits exactly that, and `build-system.requires` does not pin it — so the release
  path broke on dependency drift alone, with no change on our side. v1.12.0 published fine
  on 2026-07-27; this was the first tag to hit it. Bumped the pin to v1.14.2, which ships
  Twine v7 specifically to accept metadata 2.5.

  The first v1.13.0 tag was cut before this fix and its release failed: `build` succeeded,
  `publish-pypi` failed, and `create-github-release` (which `needs: publish-pypi`) was
  skipped, leaving a tag with no GitHub release and no PyPI artifact. The tag was re-pointed
  to include this fix — safe here because nothing had consumed it: no release existed, PyPI
  still had 1.12.0, and forge deploys from a locally built wheel rather than PyPI.

### Added

- **Per-module tool inventory in `scoped_mcp_status`, `GET /health` and the health
  file.** An `mcp_proxy` enumerates its upstream exactly once, in `_discover_tools()`
  at `__init__`, and never widens that set afterwards — `_refresh_schemas_from_client()`
  deliberately refuses to add a tool, so a misconfigured or malicious upstream cannot
  widen the surface via a refresh. The consequence is that **a new upstream tool is
  invisible to a running proxy until the process restarts**, and nothing in the process
  notices. Each running proxy module now reports what it actually registered:

  ```json
  "tool_inventory": {
    "vikunja-mcp": {"tool_count": 73, "transport": "http",
                    "allowlisted": false, "denylisted": false,
                    "discovered_at": "2026-08-25T14:01:32+00:00"}
  }
  ```

  Two agents proxying the same upstream under the same filtering must report the same
  `tool_count`; a mismatch means one of them is serving a stale tool set and needs a
  restart. That comparison needs **no upstream credentials**, which is the point — a
  fleet-wide drift check must not be handed every upstream's secrets to query
  `tools/list` itself. `allowlisted`/`denylisted` are what keep the comparison sound: a
  count difference between a filtered and an unfiltered agent is expected, not drift.
  `discovered_at` is recorded at discovery rather than inferred from process start
  time, because the two diverge — the self-healer re-instantiates a recovered module
  and it re-discovers mid-process.

  Only `running` modules appear. A module that instantiated but failed `startup()`
  discovered tools it cannot serve; reporting its count would tell a consumer the agent
  serves a surface it does not. Its failure is already visible in `failed_count`.

  **Security:** `GET /health` is unauthenticated. It and the on-disk health file carry
  counts, transport and filtering booleans only — never tool names, schemas, URLs or
  headers. Only the authenticated `scoped_mcp_status` tool includes names, and the names
  it reports are the **normalized** ones this proxy registered (`[a-zA-Z0-9_]+`), not the
  raw upstream strings: the raw name is upstream-controlled, and the payload lands in an
  agent's context from where that agent may render it into Matrix or a tracker ticket.
  Escaping belongs to those destinations and can't be assumed here, so the value is
  constrained at the source instead. This matches
  the existing redaction contract, where `/health` already reduces module detail to
  counts and the health file carries `error_type` in place of the raw exception message.
  Every scoped-mcp binds `127.0.0.1`.

  The inventory builder is duck-typed on `tool_inventory()` rather than
  isinstance-checking `McpProxyModule`. Non-proxy modules have no upstream to drift from
  and are simply absent; an agent with no proxies gets no `tool_inventory` key at all,
  leaving its payload unchanged. A module that *raises* from `tool_inventory()` is
  reported as `{"error_type": ...}` — the exception never propagates (this feeds three
  health reporters and must not be able to fail any of them), and only the exception
  **type** is reported, matching the `_redact_module_errors` convention. The failure is
  also logged once per `(module, exception type)` per process rather than on every call,
  since `/health` is polled every two minutes.

  (vikunja#517, Phase 4 of `scoped-mcp-tool-drift-detection-2026-08`. Phases 1–3 — the
  hourly drift check, the health prober's agent enumeration, and naming the restart set
  at config-apply and MCP-deploy time — shipped in `host-forge-scripts`.)

## [1.12.0] — 2026-07-27

Security audit: 0 Critical, 0 High, 0 Medium, 1 Low, 2 Info — all resolved before merge
(`scoped-mcp-module-init-selfheal-2026-07`).

### Added

- **Module init self-heal** — a module that fails to initialise is now retried in
  the background instead of staying dead for the life of the process. Two
  mechanisms, in `module_selfheal.py`:
  - **Dependency-ready gate.** Before instantiating a module whose config carries
    a *loopback* HTTP `url`, the registry polls that port until it accepts a TCP
    connection, within a bounded budget (`dependency_wait_timeout_seconds`,
    default 30s; `dependency_wait_interval_seconds`, default 1s — both new
    per-module manifest fields). This removes the start-ordering race against a
    co-located dependency at source. Only loopback URLs gate startup: a remote
    dependency may be `optional: true` and deliberately powered off (SMCP-31), so
    blocking on it would turn a supported state into an outage. On expiry the
    module falls through to the existing `failed_init` path — startup never hangs.
  - **Background re-init loop.** After startup, any module left in `failed_init`
    or `failed_startup` is retried by one asyncio task with exponential backoff
    (5s → 5min cap), cancelled cleanly on shutdown. On success the module's tools
    are registered onto its already-mounted child server, `module_health` flips to
    `running` with the recorded error cleared, and the health file is rewritten —
    so `/health` returns 200 on the very next probe and the external prober emits
    its own RECOVERED, with **no restart**. Modelled on
    `credentials_vault.start_renewal()`. `failed_import` is never retried: the
    class does not exist in this process.
  - Ops alerts `module_init_degraded` / `module_recovered`, one per state
    transition and never per retry attempt. Optional modules keep the SMCP-31
    event names (`optional_module_offline` / `optional_module_recovered`) and are
    not double-alerted. Alert payloads carry the exception **type** only, never
    the message, which can embed a credentialed URL.

  Fixes the failure behind two multi-hour fleet degradations (2026-07-20/21 and
  2026-07-26/27) in which all five `scoped-mcp-*` proxies raced their shared local
  `system-ops` at startup, went `failed_init`, and stayed degraded-but-serving
  until manually restarted.

### Security

- **The health file no longer carries raw exception messages.** `SCOPED_MCP_HEALTH_FILE`
  entries now expose `error_type` (the exception class name) in place of `error`
  (`f"{type(exc).__name__}: {exc}"`). A module constructor can raise with a message
  echoing back a dependency URL that carries inline credentials, and the health file
  is a plain on-disk artifact polled by external watchers — so it is now held to the
  same contract the ops alerts and the `/health` route already had. The full message
  remains available through the ops log (`module_init_failed`) and the authenticated
  `scoped_mcp_status` tool. Pre-existing gap, widened by this release's new retry call
  site; found by the security audit of this build.
  **Schema note:** anything parsing `modules.<name>.error` out of the health file must
  read `modules.<name>.error_type` instead. No forge consumer does today.

### Changed

- The registry now mounts a child FastMCP server for **every** declared module,
  including ones that failed to instantiate, rather than only successful ones.
  `mount()` is a live link, so a module recovering later only has to add tools to
  its existing child for them to become dispatchable on the parent.
- `server.mount(child, prefix=…)` → `namespace=…`; `prefix` is deprecated in
  FastMCP 3.x. Tool naming is unchanged (`<module>_<tool>`).

## [1.11.0] — 2026-07-21

### Added

- **HITL interactive mode** (`hitl.mode: enforce | interactive`) — a formal,
  cheap, in-session approval path for agents working live with the operator,
  replacing the ad-hoc "read the Matrix message and self-resolve via a shell
  call" workaround.
  - New manifest field `hitl.mode` (`manifest.py`), default `enforce` — no
    behavior change for any manifest that does not opt in. `enforce` keeps the
    existing reject-then-wait via the matrix-hitl-bot endpoint / operator CLI.
  - `interactive` mode fires the same Matrix notify and the same immediate
    reject (the agent still stops and asks), but registers a companion tool
    **`scoped_mcp_hitl_confirm(approval_id, decision)`** (`registry.py`) that
    the agent calls directly to resolve the pending request. It reuses the
    shared `hitl_endpoint.approve`/`deny` logic — no duplicated approval path,
    no Matrix round-trip. The tool is registered **only** for interactive-mode
    agents that actually gate tools, so an `enforce`-mode / unattended agent can
    never reach it.
  - Audit rows now carry a `resolved_via` channel (`hitl_endpoint.py`,
    `hitl_http.py`, `registry_db.py`) — `matrix_bot` / `courier` for the real
    out-of-band paths vs `interactive_self_service` for the in-session shortcut
    — so an audit can always distinguish them. New migration
    `migrations/0002_hitl_resolved_via.sql` (`ADD COLUMN IF NOT EXISTS`, safe to
    apply before the code; the column write fails open until applied).
  - **Trust tradeoff (interactive only, by design):** `scoped_mcp_hitl_confirm`
    trusts the agent's own report that the operator approved in the current
    conversation turn — the same trust level every other interactive tool call
    already runs under. Agent guidance must only call it after an explicit
    in-conversation approve/deny, never speculatively. Enforce mode (unchanged)
    remains the correct mode for headless / clone-pool agents.

### Security

- Audit `scoped-mcp-hitl-bypass-mode-2026-07`: 1 HIGH (accepted), 2 Info.
  - **HIGH (accepted risk, tracked):** because scoped-mcp runs as one shared
    long-lived HTTP process per agent, the `scoped_mcp_hitl_confirm` registration
    gate (static `hitl.mode` field) cannot distinguish an attended session from a
    headless `workflow_mode: auto` launch of the same agent identity — so enabling
    interactive mode for an agent that is ever run headless-auto is a self-approval
    bypass. The scoped-mcp code ships safe (default `enforce`, dormant); the risk is
    realised only by the manifest flip + running those agents unattended. Accepted
    by the operator (developer/sysadmin not run headless-auto today); to be secured
    at the dispatcher layer before that changes.
  - **Info (fixed):** added test coverage for `scoped_mcp_hitl_confirm`'s fail-closed
    `backend_unavailable` path (a state-backend error must never fabricate an
    approval). `resolved_via` SQL param threading verified correct — no change.

## [1.10.1] — 2026-07-18

### Fixed

- **SMCP-37 — HITL agent-id clone-pool suffix normalization** (`hitl_http.py`):
  `/hitl/pending`'s `agent_id` query-param check hard-rejected any non-exact
  match against the deployed `AGENT_ID`, even though the check is advisory
  (the actual list is always filtered server-side to the process's own
  agent). Every scoped-mcp process deploys with a forward-compat numeric
  suffix (e.g. `sysadmin-01`), which previously forced matrix-hitl-bot's
  config to track that exact suffix instead of a stable bare alias. A
  trailing `-\d+` suffix is now stripped from both sides before comparing,
  so a bare alias and a suffixed deployed id both resolve, while a
  genuinely different agent still correctly does not match. Companion fix
  in `matrix-hitl-bot`. Audit: clean (1 Info finding, unrelated to this repo,
  fixed in matrix-dispatcher).

## [1.10.0] — 2026-07-18

### Fixed

- **SMCP-39 — HITL consumed-state transition** (`hitl.py`, `hitl_endpoint.py`,
  `hitl_cli.py`): the middleware now resolves a HITL audit row to `consumed`
  when the one-time pre-approval token is actually used, instead of leaving
  `hitl_approvals.state` stuck at `approved` forever. Previously, if a thread
  resumed via the normal reply path inside the ~10s window before the
  matrix-dispatcher's reconcile pass fired, the next pass still saw
  `state='approved'` and issued a spurious retry-nudge into an already-resolved
  session. The pre-approval token now carries the `approval_id` (both the
  in-session HTTP approve path and the operator CLI approve path write it), so
  the middleware can resolve the audit row on consumption. Fails open on a
  malformed or pre-upgrade plain-string token — the call still proceeds, only
  the audit resolve is skipped. `resolve_hitl_approval` gained an optional
  `expected_state` guard (`AND state = ...`, logged instead of silently
  applied on a mismatch) so the consumed-resolve can never clobber a row that
  raced to some other terminal state first (pre-merge audit finding).

### Added

- **SMCP-31 — allowed-offline manifest modules** (`manifest.py`, `registry.py`):
  a per-module `optional: true` manifest flag whose `failed_import` /
  `failed_init` / `failed_startup` no longer counts toward `failed_count` /
  `healthy` in `scoped_mcp_status`, the health file, or the `/health` route.
  Failures are tracked separately under `offline_optional_modules` so they
  stay visible without flipping the whole process to degraded/503 — built for
  `claudebox-ops`, which is expected to be down whenever claudebox is
  intentionally powered off. A healthy&harr;offline transition of an optional
  module fires exactly one low-severity ops alert via the existing SMCP-26
  Matrix&rarr;ntfy path (comparing against the previous process's state,
  persisted in the health file itself), so an *unplanned* outage is still
  caught, but a restart while the module stays offline does not re-alert.
  Non-optional module failures are unaffected — same degrade-to-503 behavior
  as before. Health-file reads now tolerate syntactically-valid-but-non-dict
  JSON (fall back to an empty set instead of raising), so a stale/foreign
  file at the configured path can no longer crash module lifespan startup
  for the whole process (pre-merge audit finding).

## [1.9.0] — 2026-07-17

### Added

- **SMCP-14 — in-session HITL approval endpoint + OTP** (`hitl_http.py`,
  `hitl_endpoint.py`, `hitl.py`, `state.py`, `state_dragonfly.py`): a scoped-mcp
  HTTP approve path so an operator can approve a gated tool call by replying in
  Matrix (via `matrix-hitl-bot`) instead of self-approving on a shell. New
  loopback routes `POST /hitl/approve`, `POST /hitl/deny`, `GET /hitl/pending`,
  registered only under the HTTP transport when the agent gates tools.
  - The routes self-authenticate with a **dedicated** bearer,
    `SCOPED_MCP_HITL_TOKEN` (distinct from the MCP tool bearer) — FastMCP custom
    routes bypass the MCP `BearerTokenVerifier`, so the check is enforced inside
    each handler. Only the trusted bot/courier holds it; the requesting agent
    never does.
  - On gate reject the middleware now mints a high-entropy one-time token (OTP,
    256-bit) stored **only** in Dragonfly (`hitl:otp:{approval_id}`, TTL =
    approval window), never in the operator notification — the requesting agent
    can read its own notify room, so no secret is ever posted there.
  - One-time semantics via new atomic `StateBackend.get_delete` (GETDEL); a new
    `StateBackend.scan` backs `/hitl/pending`. The OTP is bound to
    `{approval_id, tool_name}`; the pre-approval token stays bound to
    `{tool, args_hash}` as before.
  - **Fail-closed** on the state backend (rule M1): a Dragonfly error denies
    (503), never approves. The Postgres audit write is fail-open.
- **Agent session registry** (`registry_db.py`,
  `migrations/0001_agent_session_registry.sql`, new `[postgres]` extra): a
  fail-open asyncpg DAL over a v1 session registry on agent-postgres. First
  consumer is the HITL audit trail (`hitl_approvals`, storing only the OTP
  **hash**). Disabled unless `AGENT_REGISTRY_DSN` is set; every write is
  best-effort and can never block a tool call. P2/P3 tables are designed-in for
  later consumers.

## [1.8.0] — 2026-07-12

### Added

- **SMCP-27 — ntfy fallback sink for ops-alert** (`ops_alert.py`): the Vault-independent
  operational alerter now falls back to an ntfy topic when the primary Matrix sink is down
  or unconfigured. Configured from plain env (`SCOPED_MCP_ALERT_NTFY_URL`, optional
  `SCOPED_MCP_ALERT_NTFY_TOKEN`). This is a **fallback, not fan-out** — on the happy path
  (Matrix accepts) ntfy is never contacted; the fire-once-per-transition dedup still yields
  one alert overall. Deploying ntfy on a host external to forge keeps the fallback alive
  even when forge itself is degraded. Like every ops-alert sink it never touches Vault and
  never raises into the caller. Because ntfy is the one scoped-mcp path that leaves the
  host, the topic token is withheld (never sent) when the configured URL is not `https://`,
  so an operator misconfiguration cannot leak it in cleartext (audit INFO-1).

### Fixed

- **SMCP-16 / F-03 — stateless HTTP clients no longer share an audit trail**
  (`identity.py`): under the long-lived HTTP transport a client that negotiated no MCP
  session id fell back to the process-global `SESSION_ID`, so every such client collapsed
  onto one audit `session_id` and their trails merged. The resolver now derives a stable
  per-connection id from the TCP peer (`host:port`) — distinct concurrent connections get
  distinct ids, a kept-alive connection stays stable across calls, and the address is run
  through the same non-reversible `uuid5` mapping as a real session id so nothing
  connection-level leaks into a log. Falls back to the process default only when no peer is
  resolvable (stdio). Resolves the finding deferred from the v1.6.0 HTTP audit.

### Changed

- **Test coverage lifted to ~90%** and the coverage gate raised from `fail_under = 82` to
  `88`. New unit tests cover `contrib/otel.py` (observable-gauge registration + SDK-provider
  install path), `contrib/response_filter.py` (base64/url decode candidates), `modules/influxdb.py`
  and `modules/grafana.py` (HTTP CRUD happy paths + write-points input validation), `audit.py`
  (rotating file sinks + error-path agent-bus emit), and `server.py` (`_build_middleware`,
  the manifest-`validate` CLI, and `main()` dispatch). CI now installs the `[otel]` extra so
  the credential-metrics tests execute rather than skip. `server.py`'s `_run_serve` async
  serve loop and signal handlers are intentionally left uncovered (they need a live-transport
  integration harness for low value).

## [1.7.0] — 2026-07-12

### Added

- **SMCP-26 — Vault credential resilience + silent-failure alerting**: turns a silent,
  days-long credential failure into something that self-recovers and fails loud on
  independent channels. Four layers:
  - **L1 self-heal re-auth** (`credentials_vault.py`): on a permission/403-class renewal
    failure or a sustained failure streak, a full AppRole re-login mints a fresh token —
    covering the hard `token_max_ttl` (24h) ceiling that `renew-self` alone can never
    exceed. Gated on `SCOPED_MCP_VAULT_REAUTH=1` and safe only for a reusable secret_id
    (`secret_id_num_uses=0`); a guard refuses to re-login otherwise. The secret_id is no
    longer held as instance state — `_login()` re-reads it from the environment at call
    time. Adds `credential_health()`.
  - **L2 loud in-process** (`registry.py`): `scoped_mcp_status` gains a `credentials`
    block and drags top-level `healthy` to false when the token is unhealthy; the health
    file is now refreshable (rewritten on each health transition, with `written_at`); and
    a Vault-independent Matrix ops-alert (`ops_alert.py`) fires once per healthy⇄degraded
    transition, configured from plain env (`SCOPED_MCP_ALERT_MATRIX_*`) so it works when
    Vault is the broken dependency. Sink is pluggable (ntfy fallback deferred to SMCP-27).
  - **L2b 401-burst detection** (`http_auth.py`, SMCP-28 class): the bearer verifier
    counts recent `401`s in a sliding window and fires one rate-limited ops-alert on a
    burst — the misconfigured-client signal a session-start status check can't catch,
    because a 401'd client never reaches any tool.
  - **L3 `/health` route** (`registry.py`): under `--transport http`, an unauthenticated
    `GET /health` returns `200`/`503` (booleans/counts only — never token or lease values)
    so an external prober or load balancer can act on the status code alone.
  - **L4 OTel metrics** (`contrib/otel.py`): observable gauges
    `scoped_mcp.credentials.healthy` and `scoped_mcp.vault.consecutive_renewal_failures`
    export to SigNoz when `OTEL_EXPORTER_OTLP_ENDPOINT` is set, for a durable, queryable
    alert rule. No-op when the endpoint or `[otel]` extra is absent.

### Fixed

- **`examples/vault/vault-policy.hcl` documented only `read`** and said nothing about
  renew-self. Added a commented `auth/token/renew-self` rule plus notes on when it's
  needed (`token_no_default_policy = true`) and on the `token_max_ttl` ceiling vs.
  `token_period` / app-side re-auth — so a downstream user following the example doesn't
  hit a silent renewal failure.

- **SMCP-25 — `__version__` drifted from `pyproject.toml`** (`__init__.py`): was a
  hardcoded string last bumped at `0.3.3` while the package moved on to `1.6.1`. Now
  derived from `importlib.metadata.version("scoped-mcp")` — the installed package's own
  metadata is the single source of truth, so this can't drift from `pyproject.toml`
  again. Falls back to `"0.0.0+unknown"` if run from an uninstalled source checkout.

### Security

- **Health file written atomically** (`registry.py`): the now-refreshable health file is
  written to a sibling `.tmp` and `os.replace()`d into place, so the external prober that
  polls it can never read half-serialized JSON (pre-audit baseline FW-01).
- **401-burst tracking deque bounded** (`http_auth.py`): `_recent_401s` is capped
  (`maxlen=256`, well above the burst threshold) so a sustained local flood of bad bearers
  cannot inflate the sliding window; burst detection is unchanged (audit INFO-1).

## [1.6.1] — 2026-07-09

### Added

- **Manifest staleness detection** (`registry.py`): `scoped_mcp_status` now reports
  `manifest_path` and `manifest_loaded_at`, and adds `manifest_stale: true` plus a
  restart hint if the manifest file's mtime has moved since this process loaded it.
  Root cause of SMCP-24: under SMCP-15's long-lived HTTP transport, module discovery
  runs once at process start, so a manifest edit (new `tool_allowlist` entries, new
  modules) silently has no effect until a `pm2 restart scoped-mcp-<agent>` — this was
  implicit and automatic under `stdio` (fresh process per session) and undocumented
  under `http`. The staleness check is a soft diagnostic signal — a missing/unreadable
  manifest path at check time degrades to omitting the staleness fields, it never fails
  the call. `build_server()` gains an optional `manifest_path` parameter to enable it.

### Fixed

- **Vault token renewal called the wrong hvac API** (`credentials_vault.py`):
  `_renew_once()` called `self._client.auth.renew_self`, which does not exist on
  `hvac.Client` — the method is nested under `.auth.token.renew_self`. Every renewal
  raised `AttributeError`, so AppRole tokens were never renewed after process start
  (100% failure across all per-agent `scoped-mcp-*` PM2 processes since the 1.6.0
  PM2/HTTP deploy on 2026-07-02). Added a regression test that exercises the real
  hvac attribute chain instead of patching `asyncio.to_thread` wholesale.

## [1.6.0] — 2026-07-02

### Added

- **SMCP-15 — long-lived HTTP transport**: `scoped-mcp run` gains `--transport {stdio,http}`
  (default `stdio`, unchanged) plus `--host`/`--port`/`--path`. Under `http` the server runs
  as a long-lived streamable-http process (one per agent, under PM2), so a per-turn client
  recycle only drops a connection to a warm process — tool discovery no longer re-runs and
  tools never disappear mid-session. (`server.py`, `registry.py`)
- **Per-agent bearer authentication** (`http_auth.py`): the HTTP transport requires
  `Authorization: Bearer <SCOPED_MCP_BEARER_TOKEN>` and rejects missing/invalid tokens with
  401 before any tool dispatch (constant-time compare). Binds `127.0.0.1` only; a non-loopback
  `--host` is refused. stdio keeps its implicit private-pipe isolation (no auth). The verifier
  stamps the caller's `agent_id` onto the access token (`client_id` + `claims`) as a
  forward-compat guardrail for the future clone pool.
- **Per-connection session identity**: audit `session_id` is now resolved per request from the
  MCP connection context, not the process global — so one long-lived HTTP process emits distinct
  `session_id` values for concurrent clients. The raw MCP session id is mapped to a stable,
  non-reversible UUID so it both survives the audit sanitizer and never leaks a session secret
  into logs. `RequestIdentity` also carries a per-connection `agent_id` (clone-pool ready).
  (`identity.py`, `audit.py`)

### Changed

- **mcp_proxy self-healing**: a persistent stdio upstream call that fails with a dead-transport
  error (broken/closed pipe, subprocess exit) now transparently reconnects **once** and retries,
  logging `mcp_proxy_reconnect`. Long-lived processes previously left a dead pipe until restart;
  normal tool errors still propagate untouched so real outages are not masked. (`mcp_proxy.py`)
- **Audit/ops log rotation**: file sinks use a size-based `RotatingFileHandler`
  (`SCOPED_MCP_LOG_MAX_BYTES`, default 50 MiB; `SCOPED_MCP_LOG_BACKUPS`, default 5) so a
  long-lived process cannot grow an unbounded audit/ops file. stdio-per-turn behaviour is
  unchanged. (`audit.py`)

### Security

- Hardening from the SMCP-15 security audit (all Low/Info, none exploitable at ship):
  - **F-01**: the per-connection `agent_id` token claim is validated against
    `_AGENT_ID_PATTERN` before use, so a future clone-pool token issuer cannot introduce a
    path-traversal / scope-escape via a malformed claim. (`identity.py`)
  - **F-02**: the mcp_proxy dead-transport reconnect is serialized with an `asyncio.Lock` and
    re-checks the handle under the lock — concurrent callers no longer race to tear down and
    replace the persistent client. (`mcp_proxy.py`)
  - **F-04**: bearer comparison encodes to bytes so a non-ASCII token fails closed (clean 401)
    instead of raising. (`http_auth.py`)
  - **F-05**: a redaction filter scrubs the root stderr handler, so a dependency logging an
    `Authorization` header at DEBUG cannot persist a bearer to the long-lived process's logs.
    (`audit.py`)

## [1.5.2] — 2026-06-18

### Fixed

- **HITL pre-approval TTL too short**: `PREAPPROVAL_TTL_SECONDS` was 60 seconds — shorter
  than the default `hitl.timeout_seconds` of 300 seconds. After the operator ran
  `scoped-mcp hitl approve <id>`, the CLI wrote a 60-second one-time pre-approval token
  and deleted the pending key. If the agent took longer than 60 seconds to retry (common
  in a Claude session where reasoning steps occur between tool calls), the token expired,
  the middleware found no pre-approval, generated a fresh UUID, and fired a new
  notification — creating an infinite approval loop. Fixed by raising
  `PREAPPROVAL_TTL_SECONDS` to 300 seconds to match the approval window. (`hitl.py`)

## [1.5.1] — 2026-06-18

### Fixed

- **SMCP-9 — mcp_proxy stdio env propagation**: `McpProxyModule` now reads the `env`
  key from the manifest config block and passes it to the `mcpServers` stdio transport
  spec. Previously the key was silently dropped, causing tools that rely on environment
  variables (e.g. `DOCKHAND_ENDPOINT`) to fail with "required env var missing" on the
  post-HITL-approval retry — the only code path that actually spawns the subprocess.
  (`modules/mcp_proxy.py`)

## [1.5.0] — 2026-06-18

### Security (SMCP-8)

- **H-01 — HITL pre-approval token bound to (tool, args) hash**: Previously, approving
  a tool call wrote a token keyed by tool name only, allowing any call to the same tool
  within the 60-second TTL to proceed regardless of arguments. Tokens are now bound to
  a SHA-256 hash of the canonicalized arguments; a retry with different arguments does
  not consume the token and triggers a fresh approval request. CLI updated to read and
  store `args_hash` from the stored payload; legacy payloads (no `args_hash`) fall back
  to tool-name-only with a warning. (`hitl.py`, `hitl_cli.py`)

- **H-02 — Startup validation of gating glob patterns**: `approval_required`, `shadow`,
  and `rate_limits.per_tool` patterns that match no registered tool now emit a WARNING
  at startup. Tool names follow `{manifest_key}_{method}` format (underscores); dotted
  patterns such as `mcp_proxy.*` matched nothing and silently failed open. (`registry.py`)

- **H-02 — Docs: corrected glob pattern examples**: `mcp_proxy.*` fixed to `mcp_proxy_*`
  in rate_limit and hitl examples; tool naming convention documented with explicit
  fail-open warning. (`docs/manifest-schema.md`)

- **L-01 — DNS rebinding TOCTOU closed in http_proxy**: `_resolve_and_check` now returns
  the validated IP, and `_PinnedHostTransport` connects directly to that IP instead of
  letting httpx re-resolve the hostname. TLS SNI uses the original hostname via the
  `sni_hostname` extension so certificate validation is unaffected. Contradictory
  threat-model docs reconciled. (`modules/http_proxy.py`, `docs/threat-model.md`)

- **L-02 — arg_filter top-level-only scope documented prominently**: `_iter_string_fields`,
  `ArgumentFilterMiddleware`, and the manifest-schema docs now prominently state that
  argument filters inspect top-level string fields only — nested dicts/lists are not
  walked. (`contrib/arg_filter.py`, `docs/manifest-schema.md`)

- **M-01 / I-01 — mcp_proxy code comments**: Added comment on `scoping=None` explaining
  that room/resource scoping must be enforced at the upstream token level; added
  reliability note on stdio client multiplexing. (`modules/mcp_proxy.py`)

## [1.4.3] — 2026-06-17

### Changed
- **CI: Redis 7 service added to test matrix** — Dragonfly-gated tests in
  `test_state.py` now run in CI instead of being skipped; all four Python
  versions (3.11–3.14) exercise the DragonflyBackend. (SMCP-7 addendum)
- **tests: `dragonfly_backend` fixture moved to `conftest.py`** — shared by
  `test_state.py` and the new `test_hitl_cli.py`; `redis_client` async fixture
  added for raw-client injection. (SMCP-7 addendum)
- **`hitl_cli`: `_client=None` injection param on `_list_pending` and `_decide`**
  — allows tests to supply a pre-seeded client instead of calling
  `aioredis.from_url()` internally; production path unchanged. (SMCP-7 addendum)
- **tests: new `test_hitl_cli.py`** — 11 unit tests (no Redis) covering
  `_parse_approval_id`, `_key_for`, `_preapproval_key_for`, and
  `run_hitl_command` validation paths; 6 async integration tests covering
  `_list_pending` and `_decide` (approve, reject, missing ID). (SMCP-7 addendum)

## [1.4.2] — 2026-06-17

### Changed
- **tests: `pytest.importorskip()` guards on 6 test files** — `test_grafana`,
  `test_http_proxy`, `test_influxdb`, `test_matrix`, `test_notifications`, and
  `test_sqlite` now skip gracefully when optional extras (`respx`, `aiosqlite`) are
  absent instead of hard-failing at collection time. (SMCP-7)
- **tests: coverage raised to 83% (`fail_under` 80 → 82)** — added `SmtpModule`
  tests (`smtp.py` 14% → 100%) and `hitl_notify` tests covering `LogNotifier`,
  `NtfyNotifier`, `WebhookNotifier`, `MatrixNotifier`, `_format_message`, and
  `build_notifier` (`hitl_notify.py` 24% → 87%). (SMCP-7)
- **ruff: `E402` added to `tests/**/*.py` per-file-ignores** — suppresses the
  "import not at top of file" warning that the `importorskip` pattern legitimately
  triggers in test files. (SMCP-7)

### Fixed
- **filesystem: redundant `enforce()` call removed from `list_dir`** — `_resolve()`
  already enforces scope; the second call on the same resolved path was dead motion.
  (SMCP-7)

## [1.4.1] — 2026-06-17

### Fixed
- **mcp_proxy: `anyOf:[T,null]` params now advertise correct type** — FastMCP 2.x emits
  `anyOf: [{type: X}, {type: null}]` for `Optional[T]` fields (e.g. `list[str] | None`).
  `py_type()` in `_signature_from_schema` previously only handled the older
  `type: [X, null]` list form, so optional array/object params got annotation `Any`.
  scoped-mcp re-advertised these params with no type info, causing LLMs to pass JSON
  strings instead of arrays — which were then rejected by `_validate_arguments` with
  `_ProxyValidationError`. Fix: `py_type()` now unwraps `anyOf` and extracts the first
  non-null type. Affects `assignees`, `labels`, and other `list[str] | None` params on
  `plane-mcp create_work_item` and similar tools. (SMCP-6)

## [1.4.0] — 2026-06-17

### Added
- **registry: module fault isolation** — a single module failing to import, instantiate,
  or start up no longer kills the entire scoped-mcp process. Each phase is now isolated:
  - **Import failure** (`_discover_module_classes`): if a module file raises on import (e.g.
    missing optional dependency, syntax error), it is recorded in `failed_imports` and
    discovery continues for all remaining modules. Only truly unknown modules (not in
    `available` AND not in `failed_imports`) still raise `ManifestError` at startup.
  - **Init failure** (`build_server`): if `module_cls.__init__()` raises (bad config,
    missing credential), the exception is caught per-module; other modules are still
    instantiated and registered normally.
  - **Startup failure** (`_make_module_lifespan`): `asyncio.gather` now runs with
    `return_exceptions=True` so a single `startup()` failure does not abort the lifespan.
    Failed modules are recorded in `module_health`; the server yields and the remaining
    modules' tools stay available. (SMCP-5)
- **registry: `scoped_mcp_status` built-in tool** — always registered on the parent server
  regardless of manifest content. Returns `{modules, failed_count, total_count, healthy}`.
  Status values: `running`, `failed_import`, `failed_init`, `failed_startup`. Operators
  can call this at session start to identify and diagnose degraded modules before running
  tasks. (SMCP-5)
- **registry: `SCOPED_MCP_HEALTH_FILE` env var** — if set, the lifespan writes a JSON
  health report to this path after startup completes (success or failure). Intended for
  session-start hooks and external health-check scripts that need stable file-based status
  without calling MCP tools. (SMCP-5)

### Changed
- **registry: `_discover_module_classes` now returns `tuple[dict, dict]`** — the first
  element is the existing `{name: class}` map; the second is `{file_stem: error_string}`
  for modules that failed to import. Callers that patched this function in tests must
  update their `return_value` to a two-element tuple: `({"name": cls}, {})`.
- **registry: `_make_module_lifespan` takes `list[tuple[str, ToolModule]]`** — module
  instances must now be passed as `(manifest_name, instance)` pairs so the lifespan can
  use manifest-key names in health records and logs rather than the class-level `.name`
  attribute (which differs when `type:` is used).

## [1.3.4] — 2026-06-14

### Fixed
- **server: install SIGTERM handler for graceful shutdown** — Claude Desktop / Claude Code
  send SIGTERM to the scoped-mcp subprocess when a session ends. Without a handler the
  process could be killed mid-flight, bypassing module `shutdown()` hooks (open sockets,
  Vault token-renewal tasks, mcp_proxy subprocess handles, etc.). The handler calls
  `sys.exit(0)`, which raises `SystemExit` through anyio into FastMCP's lifespan
  finally-block and then into `_make_module_lifespan`'s finally-block, giving every module
  a clean shutdown. Prevents orphaned scoped-mcp processes. (SMCP-3)

### Changed
- **tests: clarify docstring for `test_extra_top_level_field_rejected`** — the test was
  correct after the SMCP-4 fix but its docstring predated the two-phase story. Updated to
  note it exercises the `load_manifest()` → `ManifestError` code path, distinct from the
  model-level guard in `test_real_manifests.py::test_unknown_top_level_field_still_rejected`.
  (SMCP-2)

## [1.3.3] — 2026-06-13

### Fixed
- **manifest: model `workspace_access` as an explicit optional field** — regression fix
  (SMCP-4). 1.3.2 restored `extra="forbid"` on the top-level `Manifest` model, which rejected
  the `workspace_access` block present in every agent manifest with
  `ValidationError: workspace_access extra_forbidden`, breaking scoped-mcp connections
  forge-wide after the venv upgraded. Rather than reverting to `extra="ignore"` (which
  silently swallows all unknown top-level fields and loses shadowing-attack protection),
  `workspace_access` is now a typed `list[WorkspaceAccessEntry]` field. `Manifest` keeps
  `extra="forbid"`, so genuinely unknown fields are still rejected. (SMCP-4)

### Added
- **test: regression guard loading every real agent manifest** — `tests/test_real_manifests.py`
  validates all `~/.claude/manifests/*-agent.yml` through `Manifest.model_validate` so a future
  stale-branch merge cannot silently re-break manifest validation. (SMCP-4)

## [1.3.2] — 2026-06-13

### Changed
- **registry: start upstream modules concurrently** — `_make_module_lifespan` now starts
  all proxied modules with `asyncio.gather` instead of serially, cutting cold-start time
  from ~5.5s (17 upstreams) to roughly the slowest single module (<1s). Removes the
  tool-unavailable window during per-connection restarts (e.g. under CloudCLI's stream-json
  driver). (SMCP-1)

### Fixed
- **registry: guard against subprocess handle leak on partial startup failure** — modules
  are now registered to the `started` list before `await mod.startup()` so the `finally`
  cleanup block can call `shutdown()` on any module that was cancelled or failed mid-startup.
  `shutdown()` already guards with `if self._client_handle is not None`, making the call a
  no-op for modules whose handles were never set. (SMCP-1)
- **manifest: restore `extra="forbid"` on top-level Manifest model** — a prior commit
  loosened this to `extra="ignore"`, silently dropping unknown top-level fields and
  removing the shadowing-attack protection. All other models in the file use `extra="forbid"`;
  this aligns `Manifest` with them. (SMCP-2)

## [1.3.1] — 2026-05-30

### Fixed

- **`hitl.py`: switch HITL from suspend-and-wait to reject-then-wait** — the v1.0
  design blocked the MCP connection while waiting for a pub/sub approval decision,
  causing session deadlocks in Claude (tool call hangs; no other tools can run,
  including the CLI approval command). The middleware now rejects immediately with
  an approval ID and retry instructions. The operator runs `scoped-mcp hitl approve
  <id>`, which writes a one-time pre-approval token to Dragonfly (60 s TTL). The
  agent retries the tool call; the middleware finds and consumes the token and
  forwards the call upstream.
- **`hitl_cli.py`: filter preapproval keys from `hitl list`** — the scan pattern
  `*:hitl:*.*` matched preapproval keys for tools with dots in their names (e.g.
  `mcp_proxy.delete_file`). Preapproval keys are now explicitly skipped before the
  GET to avoid unnecessary Redis operations and silent `JSONDecodeError` swallowing.

## [1.3.0] — 2026-05-29

### Added

- **`mcp_proxy.py`: header injection for upstream HTTP connections** — new `headers`
  config field on `McpProxyModule`. When set, uses `StreamableHttpTransport` to pass
  custom headers (e.g. `Authorization: Bearer ${TOKEN}`) to upstream MCP servers.
  Stdio transports log a warning and ignore headers. Supports `${VAR}` substitution
  via scoped-mcp's existing env-var expansion.
- **`manifest.py`: `max_auto_risk` and `interaction_permissions` manifest fields** — new
  optional top-level fields accepted by the `Manifest` model. These are platform metadata
  consumed by the task dispatcher and agent bus; scoped-mcp parses and stores them but
  does not act on them. Fixes `ValidationError` for agents whose manifests include these
  fields.

## [1.2.2] — 2026-05-27

### Security

- **`manifest.py`: suppress secret values from `ManifestError` messages** — `yaml.YAMLError`
  and Pydantic `ValidationError` messages were interpolated directly into `ManifestError`
  strings. After env var substitution, those messages could include expanded secret values
  (e.g. a password that corrupts YAML, or a Pydantic field dump). The YAML path now emits
  a static `"YAML syntax error"` string; the validation path emits only `type(e).__name__`.
  The `__cause__` chain is preserved for debugging. Docstring warning added to
  `_expand_env_vars()` advising that substitution sites should be YAML-quoted to prevent
  structure corruption from special characters in secret values.

## [1.2.1] — 2026-05-26

### Fixed

- **`registry.py`: double module prefix in tool names** — `child.tool(name=tool_name)` was
  registering tools with the full `{module}_{method}` name, then `server.mount(prefix=module)`
  added the prefix a second time, producing `{module}_{module}_{method}`. HITL
  `approval_required` and `rate_limits.per_tool` patterns never matched as a result — approvals
  were silently bypassed on forge. Fixed by registering with `child.tool(name=method.__name__)`
  (bare name) and letting `mount()` add the prefix once.
- **`audit.py`: tilde not expanded in agent-bus comms path** — `Path(_agent_bus_comms_dir)` did
  not call `.expanduser()`, so paths like `~/.claude/comms` were resolved relative to CWD.
  Events were being written to `{CWD}/~/.claude/comms/logs/` instead of the intended
  `/home/ted/.claude/comms/logs/`. Fixed by adding `.expanduser()`.

### Changed

- **`pyproject.toml` version bumped to 1.2.1** — version was not bumped during the v1.2.0
  release.

## [1.2.0] — 2026-05-26

### Added

- **Manifest env var substitution** (`manifest.py`) — `${VAR_NAME}` placeholders in manifest
  files are expanded from the process environment before YAML parsing. Only the braced form
  is supported (`${VAR}`, not `$VAR`) to prevent accidental expansion. Undefined variables
  at startup are a hard error (`ManifestError` naming the variable, never its value) — the
  agent will not start with incomplete config. Expanded values are never written to audit or
  ops JSONL output.

## [1.1.1] — 2026-05-26

### Security

- **`contrib/otel.py`: replace `record_exception` with `add_event`** — `span.record_exception(exc)`
  emits a separate OTel event with an unredacted `exception.message`, bypassing `_redact_string()`.
  Replaced with `span.add_event("exception", attributes={...})` so only the redacted message
  reaches the OTLP collector. `exception.type` (class name) included for schema compatibility.

## [1.1.0] — 2026-05-26

### Added

- **Pre-call hook registry** (`hooks.py`) — `register_before(server, tool, handler)` /
  `run_before_hooks(server, tool, kwargs)` pattern. Hooks chain in registration order and
  fire in `mcp_proxy.proxy_call()` before each upstream call. Used by the signing hook and
  available to contrib extensions.
- **ed25519 signing hook** (`contrib/signing_hook.py`) — `create_signing_hook(priv_b64, pub_b64)`
  factory returns an async hook that signs agent-bus `log_event` calls with an ed25519
  private key loaded from Vault at startup. Key fingerprint is included in the signed
  canonical payload; the raw key never appears in logs or event metadata.
- **Auto-registration** (`registry._register_signing_hook_if_available`) — if the Vault
  bundle contains `signing_private_key` + `signing_public_key`, the signing hook is
  registered automatically on server startup; no manifest change required.
- **`_manifest_key` on `McpProxyModule` instances** — registry sets this attribute after
  instantiation so hooks are keyed to the logical server name (e.g. `"agent-bus"`) rather
  than the class name.

### Security

- **OTel span exception redaction** — `exception.message` span attribute now passes through
  `_redact_string` to prevent upstream exception messages from leaking request data
  (embedded tokens, quoted argument values) to the OTLP collector. The status description
  was already redacted; this closes the remaining gap.

## [1.0.2] — 2026-05-26

### Added

- **Session ID** — `SESSION_ID` UUID generated at process start; injected into every audit
  log entry and OTel span as `session.id`. Allows correlating all tool calls within a
  single agent session.
- **Agent-bus event emission** — `_emit_agent_bus_event()` writes a JSONL event to
  `~/.claude/comms/logs/` after each tool call. Emits `tool_name`, `outcome`,
  `elapsed_ms`, and error type only — kwargs and result content are never included.
- **OTel session span injection** — `_inject_session_id_to_current_span()` adds `session.id`
  to the active OTel span when one is present.
- **`AuditConfig` and `ResponseFilterRule` manifest models** — opt-in audit configuration
  and per-field response scanning rules wired at server startup.
- **Response filter** (`contrib/response_filter.py`) — post-execution content scanning with
  `block` / `warn` / `redact` modes. Redact applies only to `isinstance(value, str)` leaves
  in structured responses — never to serialized dict/list blobs.

## [1.0.1] — 2026-05-26

### Fixed

- **fastmcp 3.x compatibility** — Five patches to resolve breaking changes introduced in
  fastmcp 3.2.4: `ToolAnnotations` constructor kwarg rejection (P1), stdio subprocess
  config format (P2), `None` result serialization (P3), `TracerProvider` OTel init
  signature (P4), middleware tool signature passthrough (P5). scoped-mcp is now
  compatible with fastmcp >=3.2.0 as declared in the project dependencies.
- **Silent exception handlers** — Bare `pass` blocks in exception handlers replaced with
  structured `_log.warning(...)` calls. Startup failures now surface in logs rather than
  manifesting as silently missing tools.

### Changed

- **`mode: read` + `mcp_proxy` warning** — Emits a startup warning when a manifest
  combines `mode: read` with an `mcp_proxy` module, since `mode: read` has no effect on
  proxied tools. Use `tool_denylist` to restrict tool access for `mcp_proxy` modules.

### Added

- **`examples/launcher/`** — Template launcher scripts for the stdio subprocess env
  inheritance pattern (`run-scoped-mcp.sh`, `run-langfuse-mcp.sh`) with documentation.

## [1.0.0] — 2026-04-27

Final phase of the scoped-mcp hardening roadmap. Project moves to
`Development Status :: 4 - Beta` — the four core guardrails (per-agent
credential isolation, scope enforcement, audit logging, and now
operator-in-the-loop approval) are stable and exercised by 432 tests at
82% coverage.

### Added

- **`HitlMiddleware`** (`scoped_mcp.hitl`) — human-in-the-loop approval
  middleware. Glob-pattern matching against tool names selects calls that
  require explicit operator approval (`approval_required`) or are logged-only
  (`shadow`). Shadow takes precedence: a tool matched by both shadow and
  approval_required returns a synthetic empty-success response without ever
  forwarding upstream, regardless of operator decision. Auto-rejects after
  `timeout_seconds` (default 300s) with no decision. Backend write failures
  fail closed — the agent receives `HitlRejectedError`, not a forwarded call.

- **Notifier abstraction** (`scoped_mcp.hitl_notify`) — `LogNotifier`
  (default, no extra deps), `NtfyNotifier`, `WebhookNotifier`, `MatrixNotifier`.
  All transport failures are logged and swallowed so a notification outage
  cannot wedge the approval loop. Notifiers receive only the sanitised
  argument summary — raw values never reach the operator channel.

- **HITL operator CLI** (`scoped-mcp hitl …`) — `list`, `approve <id>`,
  `reject <id> [reason]`. Reads the Dragonfly URL from the manifest.
  Verifies the approval key is still pending before publishing a decision.

- **`hitl:` manifest section** — `approval_required`, `shadow`,
  `timeout_seconds`, `notify` (type + topic/room/url with format validators).
  Manifest validator: HITL with non-empty patterns requires
  `state_backend.type: dragonfly`.

- **`HitlRejectedError`** — raised on explicit reject, `reject:<reason>`, or
  timeout. Generic agent-facing message; rule/pattern detail stays in the
  audit log.

- **Approval ID format** — `{agent_id}.{uuid_hex_12}` with 48 bits of entropy
  in the random suffix. The agent_id prefix lets the operator CLI find the
  right Dragonfly key prefix without a separate lookup key.

### Changed

- **`StateBackend.subscribe()` is now a coroutine returning an async iterator**
  (was an async generator). Registration / network handshake completes
  synchronously when awaited, eliminating a publish-before-subscribe race
  that caused fast operator decisions to be lost. Callers must use
  `sub = await state.subscribe(channel)` before `async for msg in sub`.

- **Project status: `Development Status :: 4 - Beta`** — bumped from Alpha now
  that the v0.7 → v1.0 hardening roadmap is complete.

## [0.9.0] — 2026-04-27

### Added

- **mcp_proxy inputSchema validation** — every proxied `tools/call` is validated
  against the upstream tool's JSON Schema before forwarding. Schemas are cached
  at discovery and refreshed on stdio reconnect. The refresh path filters new
  tools through `tool_allowlist`/`tool_denylist` so a malicious upstream cannot
  widen the exposed surface, and *merges* into the cache rather than replacing
  it — tools that disappear from a refresh keep their cached schema (fail-safe
  to stale-but-strict over silent no-validation). Validation failures log the
  argument *keys* only, never values.

- **`ArgumentFilterMiddleware`** (`scoped_mcp.contrib.arg_filter`) — pattern-based
  blocking or alerting on tool argument values. Configured via the new
  `argument_filters:` manifest section; auto-registered after rate limiting.
  Supports optional decode steps `base64`, `urlsafe_base64`, and `url` to catch
  obfuscated payloads. Decode results are capped at 64 KiB to bound the ReDoS
  amplification surface. Block rules are evaluated before warn rules and
  short-circuit on the first hit. The structured audit log records the rule
  name, tool name, field name, and a `raw`/`decoded` label — never the matched
  value. The agent-facing block error is generic so an agent cannot enumerate
  filter configuration via probe-and-observe.

- **`argument_filters:` manifest section** — list of rules with `name`, `pattern`,
  `fields`, `action` (`block`|`warn`), `decode`, and `case_insensitive`. Patterns
  are compiled at manifest load so a malformed regex fails the manifest, not
  the first call. `extra="forbid"` on every rule.

### Changed

- **`jsonschema` pin tightened to `>=4.18`** — earlier versions ship a legacy
  `RefResolver` that auto-fetches external `$ref` URLs, turning a permissive
  upstream `inputSchema` into a controlled outbound HTTP channel. 4.18+ uses
  the `referencing` library where external refs are unresolvable by default.

- **`docs/threat-model.md`** — added explicit sections on the schema-validation
  semantic gap (shape ≠ intent) and the argument-filter limits (top-level
  strings only, 64 KiB decode cap, no per-match regex timeout).

## [0.8.0] — 2026-04-27

### Added

- **`VaultCredentialSource`** — fetch agent credentials from HashiCorp Vault using
  AppRole auth. Supports KV v1 and v2, `{agent_type}` interpolation in the secret
  path, and a background renewal task that refreshes the client token at 2/3 of
  the lease TTL. The `secret_id` is removed from the instance attribute before
  the AppRole login call so it cannot leak via traceback-with-locals capture on
  auth failure. Requires the new `[vault]` optional extra (`hvac>=2.0,<3`).

- **`credentials.vault:` manifest section** — set `credentials.source: vault` and
  configure `addr`, `auth: approle`, `role_id_env`, `secret_id_env`, `path`, and
  `kv_version`. Path traversal sequences (`..`) in the interpolated path are
  rejected at startup. The vault bundle is fetched once during `build_server()`
  and filtered per module so each module receives only the keys it declares.

- **Vault token redaction in audit logs** — `_VAULT_TOKEN_RE` matches modern
  base64url SSTs (`hvs.`/`hvb.`/`hvr.` with `_` and `-` characters) and all
  legacy prefixes (`s.`/`b.`/`r.`). `secret_id`, `role_id`, `lease_id`, and
  `accessor` are added to the `_SENSITIVE_KEYS` redaction set.

- **Renewal shutdown timeout** — `VaultCredentialSource.close()` bounds the wait
  for an in-flight renewal HTTP call to 5 seconds so a Vault outage at shutdown
  cannot stall server termination.

- **`examples/vault/`** — drop-in manifest, Vault policy HCL, and AppRole setup
  script for getting Vault-backed credentials running.

## [0.7.0] — 2026-04-27

### Added

- **`StateBackend` protocol** — pluggable shared state for rate limiting and HITL.
  `InProcessBackend` (default, no external dependencies) uses asyncio locks and a
  sliding-window deque. `DragonflyBackend` (optional `[dragonfly]` extra) uses
  redis-py with a Lua sorted-set sliding window for atomic multi-process rate limiting.
  Keys are namespaced `scoped-mcp:{agent_id}:` to prevent cross-agent bleed.

- **`[dragonfly]` optional extra** — `redis>=5.0,<6`. Enables `DragonflyBackend` for
  shared state across processes. Works with any Redis-compatible server (Dragonfly,
  Valkey, Redis).

- **`RateLimitMiddleware`** — sliding window rate limiting in `scoped_mcp.contrib.rate_limit`.
  Configures via `rate_limits:` manifest section. Supports a global per-agent limit and
  per-tool limits with glob pattern support (`mcp_proxy.*`). Glob patterns share a single
  counter so all matched tools count against the same window. Fail-closed: backend errors
  block tool calls rather than silently bypassing limits.

- **`scoped-mcp validate` CLI subcommand** — validates a manifest file, exits 0 on success
  and 1 on failure. Suitable for CI pre-flight checks. Usage:
  `scoped-mcp validate --manifest /path/to/manifest.yml`

- **`scoped-mcp run` CLI subcommand** — explicit subcommand replacing the legacy flat
  invocation. Legacy flat args (`scoped-mcp --manifest ...`) are preserved for backwards
  compatibility.

- **`state_backend:` manifest section** — configures the state backend.
  `type: in_process` (default) or `type: dragonfly` (requires `url:`).

- **`rate_limits:` manifest section** — declares global and per-tool sliding window limits.
  Format: `<N>/second|minute|hour`. Supports glob patterns in `per_tool:`.

- **`credentials.source: vault`** — manifest schema now accepts Vault as a credential source
  (schema validation only in v0.7; full Vault integration ships in v0.8). Requires a
  `vault:` block with `addr`, `auth`, and `path`.

- **`[vault]` optional extra** — `hvac>=2.0,<3`. Reserved for v0.8 Vault integration.

### Changed

- **Manifest validation strengthened** — all Pydantic config models now use
  `extra="forbid"`, including `RateLimitsConfig` and `ModuleConfig`. Unknown fields in
  any manifest section raise `ManifestError` at load time.

- **`build_state_backend()` factory** — wires the `StateBackend` from manifest config.
  Called automatically by `scoped-mcp run`; available for programmatic use.

## [0.6.0] — 2026-04-27

### Added

- **Tool call middleware** — `ToolCallMiddleware` protocol and `MiddlewareChain`
  for composable per-call interception (`src/scoped_mcp/middleware.py`). Middleware
  wraps every tool invocation at the registry level, after scoping and before
  execution. ASGI-style `call_next` chain. Pass a list of middleware to
  `build_server(middleware=[...])`.

- **`OtelMiddleware`** — reference implementation in `scoped_mcp.contrib.otel`.
  Emits one OpenTelemetry span per tool call with `scoped_mcp.*` attributes
  (`agent.id`, `agent.type`, `tool.name`, `call.status`). Tool arguments are
  excluded from spans to prevent credential leakage. Auto-enabled when
  `OTEL_EXPORTER_OTLP_ENDPOINT` is set. Install with `pip install scoped-mcp[otel]`.
  Works with SigNoz, Grafana Tempo, Jaeger, and Langfuse OTLP ingest.

- **`[otel]` optional extra** — `opentelemetry-api>=1.20`, `opentelemetry-sdk>=1.20`,
  `opentelemetry-exporter-otlp-proto-grpc>=1.20`.

- **`build_server()` `middleware=` parameter** — pass a list of `ToolCallMiddleware`
  instances for programmatic configuration. Empty list is the default (no overhead).

## [0.5.0] — 2026-04-27

### Added

- **Module lifecycle hooks** — `ToolModule` base class now exposes `startup()` and
  `shutdown()` async methods. `startup()` is called once after the server event loop
  starts; `shutdown()` is called on graceful server stop, in reverse module order.
  Default implementations are no-ops; modules override them to open and release
  persistent resources.

- **Persistent stdio subprocess for `mcp_proxy`** — stdio-transport `mcp_proxy`
  entries now open a persistent subprocess in `startup()` that is reused for all
  tool calls, then closed cleanly in `shutdown()`. Previously each tool call spawned
  a fresh subprocess. HTTP transport is unchanged (reconnects per-call).

- **Registry lifespan wiring** — `build_server()` now passes a FastMCP-compatible
  `lifespan` context manager to the parent server. The lifespan calls `startup()` on
  all modules in manifest order and `shutdown()` in reverse order, ensuring dependent
  modules (e.g. persistent stdio subprocesses) are torn down safely.

## [0.4.0] — 2026-04-27

### Added

- **`mcp_proxy` module** — proxy any existing MCP server through scoped-mcp.
  Supports HTTP (streamable-http) and stdio transports. Tools discovered at
  startup via `tools/list`; forwarded per-call via `fastmcp.Client`.
  `tool_allowlist` and `tool_denylist` config options control which upstream
  tools are exposed. No new dependencies required.

- **`type:` field in module config** — allows multiple instances of the same
  module class under different manifest keys. Example: two `mcp_proxy` entries
  for separate upstream servers (`task-queue` and `memory-search`). Backwards
  compatible — existing manifests without `type:` are unchanged.

### Security

- `mcp_proxy` intentionally does not apply `http_proxy`'s SSRF blocklist.
  Upstream URLs are operator-declared in the manifest, not user-supplied.
  See `docs/threat-model.md` for the security boundary distinction.

## [0.3.3] — 2026-04-25

### Fixed

- **`agent_id` logged as `"unknown"` in audit events:** The `@audited` decorator
  was resolving `agent_ctx` from `args[0]` at call time, assuming the first
  positional argument was the module instance (`self`). When the registry wraps
  bound tool methods, `args[0]` is actually the first tool argument (e.g. the
  `room` string for `matrix.send`), so `agent_id` always fell back to
  `"unknown"`. Fixed by capturing `agent_ctx` from `fn.__self__` at decoration
  time; falls back to `args[0]` for the unbound case used in tests.

## [0.3.2] — 2026-04-25

### Fixed

- **Audit log corrupting stdio MCP stream:** `configure_logging()` was using
  `structlog.PrintLoggerFactory()` which defaults to stdout. Since scoped-mcp
  runs as a stdio MCP server, stdout is the JSON-RPC wire — any log line
  written there would corrupt the protocol. Fixed by switching to
  `structlog.stdlib.LoggerFactory()` with a `StreamHandler(sys.stderr)` on
  the root logger. All log output now goes to stderr.
- **`--audit-log` / `--ops-log` flags silently ignored:** `configure_logging()`
  accepted path arguments but discarded them (`_ = audit_log, ops_log`). File
  sinks are now wired via stdlib `FileHandler`s attached to the named `audit`
  and `ops` loggers. When a path is provided, output goes to both stderr (via
  root propagation) and the specified file. The `startup` ops event now
  includes the active `audit_log` and `ops_log` paths.

### Changed

- **`--audit-log` / `--ops-log` help text** corrected from "stdout always
  enabled" to "stderr always enabled".

### Tests

- Extracted `MatrixModule` tests from `test_notifications.py` into a dedicated
  `tests/test_modules/test_matrix.py`, consistent with the per-module pattern
  used by `test_influxdb.py`, `test_grafana.py`, etc. Matrix is bidirectional
  (send + receive via matrix-channel) and conceptually distinct from one-way
  notification webhooks.

## [0.3.1] — 2026-04-19

### Added

- Credential reference table in README — lists required and optional env vars for all
  10 built-in modules, with startup-fail behavior note and pointer to Vaultwarden example.
- Process management section in `examples/claude-code/multi-agent-setup.md` — covers
  Claude Code native (recommended), PM2 with `ecosystem.config.js` example, and systemd
  pointer.
- `## Security` section in README — links to `docs/threat-model.md` and
  `docs/security-audit.md`; replaces thin 3-bullet verification section with a full
  walkthrough covering filesystem isolation, credential non-exposure, and audit log
  confirmation.
- Provenance note in README intro — 2 sentences noting scoped-mcp was built using the
  same multi-agent pattern it secures, with link to TadMSTR/homelab-agent.
- `examples/vaultwarden/README.md` — Pattern A (secrets file via `bw` CLI, recommended
  for headless agents) and Pattern B (env vars for interactive Claude Code sessions),
  headless unlock options, and Vaultwarden item naming convention. Surfaces
  `--audit-log` and `--ops-log` CLI flags in Pattern A script.
- `docs/troubleshooting.md` — startup errors, clean startup event sequence, scope
  violation log format and jq filter patterns, `--audit-log`/`--ops-log` flag usage,
  tools-not-appearing checklist, and credential sanitization assurance.
- `examples/audit-log/README.md` — Alloy (Flow/HCL) and Promtail configs with
  `agent_id`/`event`/`status` label promotion, log directory setup, logrotate
  (`copytruncate`), LogQL query library, and Grafana dashboard panel table.

## [0.3.0] — 2026-04-19

### Added

- `SECURITY.md` — vulnerability disclosure policy covering private reporting channels,
  scope definition, and response SLA. Required for showcase-tier compliance.
- `.pre-commit-config.yaml` — local pre-commit hooks: ruff lint+format,
  trailing-whitespace, end-of-file-fixer, check-yaml, check-toml.
- `modules/_influxdb_validators.py` — private helper module extracted from `influxdb.py`
  (8 functions + 6 constants). No behavior change; `influxdb.py` imports from it.
- CI: `create-github-release` job added to `release.yml`. On each version tag, attaches
  the wheel and sdist to a GitHub Release and auto-generates release notes from commits.
  Requires no secrets (uses built-in `github.token`).
- Claude Code badge added to README header.

### Changed

- `PrefixScope.enforce` docstring tightened — removes redundant re-explanation of the
  symlink-walk logic; adds forward reference to `_check_ancestor_symlinks`.

### Removed

- `SchemaScope` — removed at alpha; the sqlite module deprecated it in v0.2.0
  (audit finding C1) and there is no installed base to protect. New modules
  should use `PrefixScope` (file-per-agent) or `NamespaceScope` (key-prefix).

### Fixed

- `src/scoped_mcp/__init__.py`: `__version__` was `0.1.0`; bumped to `0.2.1` to match
  `pyproject.toml`. The mismatch was a stale artifact from before 0.2.x releases.
- `modules/influxdb.py`, `modules/sqlite.py`: two `UP038` ruff violations
  (isinstance tuple syntax — `(X, Y)` → `X | Y`), surfaced by pre-commit run.

## [0.2.1] — 2026-04-16

Post-release hygiene. No API or behavior changes to any module; one breaking
pip install-config change (see Changed).

### Changed

- **Ruff lint rules:** expanded selection to include `UP` (pyupgrade),
  `B` (flake8-bugbear), `SIM` (flake8-simplify), and `RUF` (ruff-specific).
  Fixed all resulting findings: `raise ... from None` inside except blocks
  in `scoping.py` / `modules/filesystem.py`, `strict=False` on `zip()` in
  `modules/influxdb.py`, ternary in `filesystem._resolve`, raw-string regex
  in the sqlite deprecated-config test, `ClassVar` annotation in
  `tests/test_registry.py`, and hyphen-minus (not en-dash) in the
  identity-validation error messages.
- **Pip extras — breaking install-config change:** removed per-service HTTP
  extras (`[grafana]`, `[influxdb]`, `[ntfy]`, `[slack]`, `[discord]`,
  `[matrix]`). Install `scoped-mcp[http]` instead — it enables every
  HTTP-based module. `[smtp]`, `[sqlite]`, `[all]`, and `[dev]` are unchanged.
- **Coverage threshold:** moved `fail_under` from the CI flag
  (`--cov-fail-under=75`) to `[tool.coverage.report]` in `pyproject.toml` so
  local `pytest --cov=scoped_mcp` runs enforce it too. Raised the floor from
  75% to 80% (current is ~83%).

### Fixed

- Added `.ruff_cache/` to `.gitignore`.
- Removed redundant `pythonpath = ["src"]` from the pytest config — with a
  src-layout package and editable install, pytest resolves `scoped_mcp` from
  installed package metadata, and the override could mask install-config bugs.

## [0.2.0] — 2026-04-16

Security remediation release addressing all 14 findings from the 2026-04-16
internal audit. Contains breaking config and API changes — see the Breaking
Changes section below for migration guidance.

### Security

- **C1 (Critical) — SQLite isolation:** The sqlite module now gives each agent
  its own database file at `{db_dir}/agent_{agent_id}.db`. Previously,
  `SchemaScope` + SQLite `ATTACH DATABASE ':memory:'` left unqualified table
  references resolving against the shared `main` schema — effectively no
  isolation. Addressed by 2026-04-16 audit finding C1.
- **M7 — sqlite `create_table` validation:** Column names must pass
  `str.isidentifier()`; column types must match a closed allowlist
  (`INTEGER`, `TEXT`, `REAL`, `BLOB`, `NUMERIC`, `BOOLEAN`, and common
  `PRIMARY KEY` / `NOT NULL` / `UNIQUE` combinations). Unknown values raise
  `ValueError` before any SQL is issued.
- **H1 (High) — Flux injection:** `influxdb.query()` no longer takes a raw
  Flux `predicate` string. Agents now pass a list of structured
  `{field, op, value}` filter dicts; every segment is validated (field against
  a Flux identifier regex, op against a closed set of comparison operators)
  and string values are rendered through `json.dumps()` so a value cannot
  close its own literal and escape the filter. Time ranges are validated
  against an RFC3339 / Flux-duration / `now()` grammar. Addressed by
  2026-04-16 audit finding H1.
- **M2 — Line-protocol escaping:** `influxdb.write_points()` now escapes tag
  keys, tag values, and field keys per the InfluxDB v2 line-protocol spec
  (backslash, comma, equals, space) and rejects any value containing a
  newline or carriage return. Previously, unescaped tag values could be used
  to inject arbitrary lines into the write batch.
- **M3 — Measurement validation:** Measurement names are now validated
  against `^[A-Za-z_][A-Za-z0-9_-]*$` in every tool that accepts one
  (`query` filters on `_measurement`, `get_schema`, `write_points`,
  `delete_points`). `delete_points` previously embedded the measurement into
  a Flux predicate string without escaping.
- **H2 (High) — SSRF defense in http_proxy:** The blocklist now covers
  IPv4-mapped IPv6 (`::ffff:0:0/96`), IPv6 link-local (`fe80::/10`),
  IPv6 unspecified (`::/128`), NAT64 (`64:ff9b::/96`), CGNAT
  (`100.64.0.0/10`), and the `0.0.0.0/8` range — in addition to the
  existing loopback / RFC1918 / 169.254.0.0/16 / unique-local sets.
  Every request now re-resolves the hostname via `getaddrinfo` at request
  time and rejects the call if any returned address is in the blocklist,
  defeating DNS-rebinding attacks where a whitelisted hostname flips to an
  internal IP between init and tool invocation. Addressed by 2026-04-16
  audit finding H2.
- **M5 — Identity validation:** `AgentContext.from_env()` now validates
  `AGENT_ID` against `^[a-z0-9][a-z0-9-]{0,62}$` and `AGENT_TYPE` against
  `^[a-z0-9][a-z0-9_-]{0,62}$`. Values containing slashes, spaces,
  uppercase, leading hyphens, or exceeding 63 characters raise
  `ConfigError` before any scope is applied. Prevents an operator
  misconfiguration from injecting path traversal or unexpected characters
  into filesystem / schema / namespace scopes downstream.
- **M6 — Credential file permissions:** `resolve_credentials("file", ...)`
  now checks that the secrets file is mode `0600` (or stricter) and owned
  by the invoking uid. Group- or world-readable files raise
  `CredentialError` by default. Operators who explicitly accept the risk
  can pass `strict_permissions: false` on the credential source config in
  the manifest; `scoped-mcp` will log a `WARNING` and proceed.
- **M8 — PrefixScope ancestor-walk defense:** `enforce()` now walks each
  existing component of the resolved path between the agent root and the
  target, and rejects the call if any component is a symlink that
  resolves outside the agent root. Previously, an operator-seeded symlink
  used as an ancestor of a non-existent write target could pass the
  `relative_to` check because the non-existent-tail fallback resolved the
  nearest existing ancestor without inspecting the intermediate
  components. The `docs/scoping-strategies.md` operator guidance now
  calls out that scope directories should not contain pre-seeded symlinks.
- **H3 — `@audited` contract honestified:** The `scope_strategy` parameter
  on the `@audited` decorator was documented as "the thing that enforces
  scope" but never actually called `enforce()`. It has been removed. The
  module-author contract is now explicit in `AGENTS.md` and
  `docs/module-authoring.md`: every tool method must call
  `self.scoping.enforce(value, self.agent_ctx)` (or validate against an
  explicit allowlist in `self.config`) before issuing any backend call.
  `@audited` provides structured audit logging only. `ARCHITECTURE.md`
  and `scoping.py` docstrings were updated to match.
- **M1 — Grafana datasource allowlist:** `grafana.query_datasource` now
  requires the module config to include `allowed_datasources: list[str]`;
  calls to any datasource not in that list raise `ScopeViolation`. Without
  an allowlist the tool is disabled entirely (previously it would run
  against any datasource the SA token could see — which, for Grafana SA
  tokens, is the full org). `list_datasources` is also filtered to the
  allowlist when one is configured.
- **L1 — Broader audit-log redaction:** The structlog sanitizer now walks
  the full `event_dict` (not just the `args` sub-mapping) so credentials
  leaking into `error`, `detail`, or any other field are still caught.
  The sensitive-suffix list expanded to `_PWD`, `_PASS`, `_AUTH`; full-match
  keys now include `authorization`, `cookie`, `session`, `bearer`,
  `password`, `token`, `secret`, `api_key`, `apikey`, `access_token`, and
  `refresh_token`. Pattern-based redaction was added for JWTs, `Bearer <tok>`
  substrings, long hex strings, and GitHub PATs. The log-frame fields
  `event`, `level`, `logger`, `timestamp`, and `status` are preserved so
  labels like `"scope_violation"` can never be clobbered.
- **L2 — `ntfy` bearer token now loaded:** Modules can declare
  `optional_credentials: list[str]` as a ClassVar. The registry loads
  those keys non-fatally from env or the secrets file; missing optional
  keys are simply omitted from `self.credentials`. `NtfyModule` now
  declares `NTFY_TOKEN` as an optional credential, so configuring it in
  the environment / secrets file actually attaches
  `Authorization: Bearer <token>` to outbound ntfy requests. Previously
  the module's docstring claimed the header was sent when `NTFY_TOKEN`
  was set, but the registry never loaded the key and the header was never
  attached.
- **L3 — GitHub Actions pinned to commit SHAs:** `.github/workflows/ci.yml`
  and `.github/workflows/release.yml` now pin every action to a full
  commit SHA with a comment naming the version — `actions/checkout`,
  `actions/setup-python`, `actions/upload-artifact`,
  `actions/download-artifact`, and `pypa/gh-action-pypi-publish`. Floating
  tag references reachable by the upstream maintainer or via tag hijack
  could have published a backdoored wheel under the project name via the
  `id-token: write` OIDC publisher.

### Breaking Changes

- **`sqlite` config:** `db_path` (pointing at a file) → `db_dir` (pointing at a
  directory). Passing `db_path` now raises a clear `ValueError` with migration
  instructions. Each agent's data lives in `{db_dir}/agent_{agent_id}.db`.

  Migration:
  ```yaml
  # before
  sqlite:
    config:
      db_path: /data/shared.db
  # after
  sqlite:
    config:
      db_dir: /data/sqlite
  ```
- **`influxdb.query` signature:** `predicate: str` → `filters: list[dict]`.

  Migration:
  ```python
  # before
  query(bucket="metrics", predicate='r._measurement == "cpu"')
  # after
  query(
      bucket="metrics",
      filters=[{"field": "_measurement", "op": "==", "value": "cpu"}],
  )
  ```
  Multiple filters are combined with the `logical_op` parameter
  (`"and"` — default — or `"or"`).
- **`@audited` decorator signature:** the `scope_strategy` parameter was
  removed. Third-party module authors who relied on the (never-actually-wired)
  invariant that `@audited` enforces scope must explicitly call
  `self.scoping.enforce(value, self.agent_ctx)` in every tool method, or
  validate the argument against an allowlist. See the updated module-author
  checklist in `AGENTS.md` and the "Scope enforcement is your responsibility"
  callout in `docs/module-authoring.md`. None of the built-in modules relied
  on the removed parameter — every one of them already enforced scope
  inside its tool methods.
- **`grafana.query_datasource` now requires an allowlist:** callers using
  the Grafana module in `mode: write` must add
  `allowed_datasources: ["name1", "name2"]` to the module config. Without
  it, `query_datasource` raises `ScopeViolation` on every call.

  Migration:
  ```yaml
  # before
  grafana:
    mode: write
    config: {}
  # after
  grafana:
    mode: write
    config:
      allowed_datasources: ["prom-agent", "postgres-agent"]
  ```

### Deprecated

- `scoped_mcp.scoping.SchemaScope` — retained for backwards compatibility but
  not used by any built-in module. New modules should use `PrefixScope`,
  `NamespaceScope`, or a per-agent file.

## [0.1.0] — 2026-04-16

Initial release.

### Added

- **Core framework**: `ToolModule` base class with `@tool(mode="read"|"write")` decorator;
  `AgentContext` identity; `Manifest` YAML/JSON loader; `build_server()` registry that
  discovers and mounts modules onto a parent FastMCP server
- **Scope strategies**: `PrefixScope` (filesystem paths with symlink defense),
  `SchemaScope` (SQL schema isolation), `NamespaceScope` (key-value namespace isolation)
- **Credential isolation**: resolved from env vars or YAML secrets file at startup;
  never exposed in tool responses or audit logs
- **Structured audit logging**: `@audited` decorator wraps every registered tool call;
  JSON-L structlog output with sensitive-key redaction (`_TOKEN`, `_PASSWORD`, `_SECRET`,
  `_KEY`, `_CREDENTIALS`)
- **10 built-in modules**:
  - `filesystem` — read, write, list, delete within a scoped directory tree
  - `sqlite` — scoped schema queries and writes; AST validation blocks PRAGMA/ATTACH/DETACH/DROP
  - `ntfy` — send notifications to scoped topics with priority capping
  - `smtp` — send email to an allowlisted recipient set
  - `matrix` — post to allowlisted Matrix rooms via direct httpx (no matrix-nio)
  - `slack_webhook` — post to a single Slack channel via incoming webhook
  - `discord_webhook` — post to a single Discord channel via webhook (2000 char limit)
  - `http_proxy` — allowlisted outbound HTTP with SSRF prevention (RFC1918 / loopback / link-local / 169.254.169.254)
  - `grafana` — dashboard CRUD scoped to an agent-owned folder
  - `influxdb` — time-series query/write restricted to an allowlisted bucket set
- **Documentation**: README, ARCHITECTURE, CONTRIBUTING, AGENTS.md, four Mermaid diagrams,
  quickstart and module reference docs
- **CI**: GitHub Actions matrix (Python 3.11–3.14), ruff lint + format, pytest with 80% coverage gate
- **Release**: tag-triggered PyPI publish via OIDC trusted publishing

### Commits

- `b43a8f4` — chore: scaffold project structure and packaging config
- `437db97` — feat: implement core framework (Phase 1)
- `5d8e783` — feat: add storage modules — filesystem and sqlite (Phase 2)
- `6c57abe` — feat: add notification modules — ntfy, smtp, matrix, slack, discord (Phase 3)
- `ad9ea0e` — feat: add HTTP proxy, Grafana, InfluxDB modules (Phase 4)
- `cbb7853` — docs: add full documentation suite (Phase 5)
- `94def51` — ci: add CI/CD workflows and fix all lint issues (Phase 6)
