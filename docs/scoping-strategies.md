# Scoping Strategies

How resource isolation works, and when to use each strategy.

## The invariant

Every tool call passes through `enforce()` before any backend operation. The `@audited` decorator (applied by the registry) handles structured logging only — scope enforcement is the module's responsibility. Every tool method must call `self.scoping.enforce()` on each resource-addressing argument before any backend I/O.

```
Agent calls tool
    → @audited wrapper fires
    → tool method executes
        → scope.enforce(args, agent_ctx)  ← called by the tool method
        → backend operation (or ScopeViolation raised + logged)
    → audit log written
```

## Two agents, same backend

```mermaid
flowchart TB
    subgraph agents["Two agents, same backend"]
        A1["Agent A: research-01<br/>filesystem: read"]
        A2["Agent B: build-01<br/>filesystem: write"]
    end

    subgraph proxyA["scoped-mcp (Agent A)"]
        SA["PrefixScope<br/>agents/research-01/"]
        TA["Tools: read_file, list_dir"]
    end

    subgraph proxyB["scoped-mcp (Agent B)"]
        SB["PrefixScope<br/>agents/build-01/"]
        TB2["Tools: read_file, list_dir,<br/>write_file, delete_file"]
    end

    subgraph storage["Shared Filesystem"]
        FA["agents/research-01/<br/>notes.md, data.json"]
        FB["agents/build-01/<br/>output.tar, log.txt"]
        FC["agents/monitor-01/<br/>report.csv"]
    end

    A1 --> SA --> TA
    A2 --> SB --> TB2

    TA -- "can read" --> FA
    TA -- "blocked" --> FB
    TA -- "blocked" --> FC

    TB2 -- "blocked" --> FA
    TB2 -- "can read + write" --> FB
    TB2 -- "blocked" --> FC
```

## PrefixScope

For filesystem paths, object storage keys, and any prefix-addressable resource.

**Pattern:** `{base_path}/agents/{agent_id}/{path}`

**Defenses:**
- Resolves symlinks before checking scope — a symlink pointing outside the prefix is an escape attempt
- Checks `os.path.realpath` of the whole path, which follows every symlink in the existing prefix (dangling ones included). After a missing component it collapses `..` lexically, which the kernel does not (it returns ENOENT); that is safe only because `resolve_checked` returns the checked path, and the filesystem verbs act on it rather than on the raw input
- As a second check, while the path is lexically under the root, walks each existing component and refuses a symlink that escapes it. This also refuses a path that leaves the root through one link and comes back through another, which `realpath` alone accepts
- `delete_file` acts on the entry the path names, so its parent goes through the same scope check: a path that leaves the root lexically and names a link elsewhere that points back in is refused
- `delete_file` removes a symlink itself, not its target; a symlink whose target is outside the root is refused

**Operator guidance:** Do not pre-seed symbolic links inside an agent scope directory. The built-in filesystem module does not create symlinks; if your deployment process does, place them outside any agent scope. The defense-in-depth ancestor-walk catches the common case, but the safest posture is to keep scope directories free of links entirely.

**When to use:** Any resource addressable by a path prefix.

## Per-agent file (SQLite)

For SQLite, each agent gets its own database file.

**Pattern:** `{db_dir}/agent_{agent_id}.db`

**Defenses:**
- Isolation is filesystem-level — agents cannot address another agent's file at all
- sqlglot AST parsing still enforces defense-in-depth: PRAGMA, ATTACH, DETACH, DROP, and multi-statement batches blocked; read-mode tools accept SELECT/WITH only
- `create_table` validates column names against `str.isidentifier()` and column types against a closed allowlist (`INTEGER`, `TEXT`, `REAL`, `BLOB`, `NUMERIC`, `BOOLEAN`, and common `PRIMARY KEY` / `NOT NULL` / `UNIQUE` combinations)

**When to use:** SQLite and other file-backed embedded databases. For server databases (PostgreSQL, MySQL) use role-per-agent auth — not covered by a built-in strategy yet.

**Removed:** `SchemaScope` was deleted in the 2026-04-19 cleanup build. The original sqlite implementation used `SchemaScope` + SQLite `ATTACH DATABASE ':memory:'` to namespace agents, but unqualified table references resolved against the shared `main` schema regardless of the attached name — effectively no isolation. See the 2026-04-16 audit (finding C1) for the full trail.

## NamespaceScope

For key-value stores, message queue topics, time-series database buckets.

**Pattern:** `{agent_id}:{key}`

**When to use:** Redis keys, InfluxDB bucket names, NATS subjects, any shared namespace where agents share a store but need isolated keyspaces.

## None (no scoping)

For write-only modules where the credential itself is the scope boundary.

**Examples:** Slack webhook (one URL = one channel), Discord webhook, ntfy with a configured topic.

**When to use:** When the backend's access model is "one credential = one resource." The agent can never exceed the credential's scope because the proxy holds the credential and the agent only provides content.

## Custom strategies

Implement `ScopeStrategy` for backends that don't fit the built-in patterns. See `docs/module-authoring.md` for an example.
