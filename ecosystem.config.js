// PM2 ecosystem — one long-lived HTTP-transport scoped-mcp broker per agent.
//
// WHY THIS FILE EXISTS. These processes previously had no start definition in
// version control: they existed only in PM2's own dump file, which is not
// tracked, is rewritten wholesale by every `pm2 save`, and is regenerated from
// running state rather than from reviewed configuration. Declaring them here
// makes `pm2 start ecosystem.config.js` the recovery path instead of
// `pm2 resurrect`. It also unblocks ordinary maintenance: removing an env var
// from a PM2 app requires `pm2 delete` + `pm2 start`, because
// `restart --update-env` can add or overwrite a value but never delete one.
//
// NO SECRETS BELONG IN THIS FILE, and none are needed. The launcher is
// world-readable and sources its own per-agent env file (see LAUNCHER below)
// with `set -a` before exec'ing the broker. Confirmed on this deployment that
// every ${VAR} referenced by any deployed agent manifest is present in that
// agent's own env file, so nothing resolves out of the ambient environment.
// The two variables below per agent are the complete set this file must carry.
//
// EXPECT A LARGE, MISLEADING ENV DIFF. A process started by hand from an
// interactive shell inherits that shell's whole environment, and PM2 freezes it
// into the dump. Comparing the dump's env for these apps against this file will
// therefore report ~100 "missing" variables. They are inherited shell state
// (SSH_*, XDG_*, and whatever the login profile sources), not configuration.
// Do not reconcile that diff by copying the dump's env back into this file —
// doing so would commit inherited credential material into version control.
//
// Corollary: systemd's `pm2 resurrect` runs in a NON-LOGIN context and does not
// re-source the login profile, which is why those inherited values get frozen
// into the dump to survive a boot at all. A file that declares what it needs
// explicitly is therefore strictly better than resurrect, not merely equivalent.
//
// The agent list and ports below were taken from live process state, not from
// the fleet documentation, which was stale and listed only six of these eight.
// Building the map from the doc would have left two brokers undeclared — the
// same gap this file exists to close.
"use strict";

const LAUNCHER = "/usr/local/sbin/forge/run-scoped-mcp-http.sh";

// AGENT_TYPE -> SCOPED_MCP_HTTP_PORT. Both are required by the launcher, which
// fails loudly by name if either is unset. Every port here is bound to
// 127.0.0.1 by the launcher. Add a row to onboard a new broker.
//
// The steward broker is deliberately ABSENT: it runs under systemd as its own
// dedicated user rather than under PM2, and adding it here would create a
// second supervisor racing the first for the same port. Do not "complete the set".
const AGENTS = {
  research: 8471,
  developer: 8472,
  sysadmin: 8473,
  security: 8474,
  writer: 8475,
  jobsearch: 8476,
  "doc-health": 8477,
  "memory-sync": 8478,
  // fleet: every host except forge (fleet-argus-2026-10). 8479 is taken by the
  // systemd steward broker; 8480 was free 2026-10-04.
  fleet: 8480,
};

function buildApp(agentType, httpPort) {
  return {
    name: `scoped-mcp-${agentType}`,
    script: LAUNCHER,
    interpreter: "bash",
    // The launcher execs an absolute path and reads only absolute paths, so cwd
    // is not load-bearing — but pinning it explicitly stops `pm2 save` from
    // stamping in whatever directory the caller happened to be run from, which
    // is how several apps on this host acquired a meaningless recorded cwd.
    cwd: "/home/ted",
    exec_mode: "fork",
    autorestart: true,
    // KEEP RETRYING A SEALED SECRET STORE. With OpenBao sealed (every boot
    // until Ted unseals), the broker exits 1 at credential fetch in ~0.64 s.
    // With no restart delay that is 16 restarts inside PM2's unstable-restart
    // window (min_uptime 1 s x max_restarts 16 = 16 s after the app is
    // created), so PM2 parked every broker `errored` and nothing came back
    // after the unseal. With exponential backoff (1 s, growing x1.5, capped at
    // 15 s by PM2), only ~5 restarts land in that window, so the cap is never
    // reached. Auto-restarts do not reset the window (only a manual
    // restart/reload does), so after the first 16 s a crash is never counted.
    // The broker therefore retries every <= 15 s until the store unseals, and
    // PM2 resets the backoff after 30 s of stable uptime. Verified against
    // PM2 6.0.14 lib/God.js handleExit; see README "Sealed store at startup".
    // Leave max_restarts and min_uptime at their defaults: raising either
    // widens the window. vikunja#1268.
    exp_backoff_restart_delay: 1000,
    // Matches current running state. Log paths are left to PM2's default
    // (~/.pm2/logs/<name>-{out,error}.log), which is already where these write.
    merge_logs: true,
    // ONLY THE env BLOCK BELOW REACHES THE BROKER. Without filter_env, PM2 merges
    // the environment of whoever ran `pm2 start` into every app, so a Vault token,
    // another agent's credential or a run id in that shell reached all brokers and
    // their stdio children, a manifest ${VAR} missing from the agent's env file
    // resolved from it silently, and `pm2 save` froze it into the dump. The launcher
    // sources the agent's own env file for everything else.
    // The array form, not `true`: PM2 6.0.14 (lib/Common.js prepareAppConf) filters
    // only when `filter_env.length > 0`, which `true` never passes, so `true` kept
    // the whole shell. An array drops every variable whose name contains one of its
    // strings, and every name contains "".
    filter_env: [""],
    env: {
      AGENT_TYPE: agentType,
      SCOPED_MCP_HTTP_PORT: String(httpPort),
      // Filtered out with everything else, so set here. stdio upstream children
      // inherit these two from the broker (the MCP SDK passes HOME and PATH on when
      // the parent has them), and a wrapper script there may rely on either.
      HOME: "/home/ted",
      PATH: "/usr/local/bin:/usr/bin:/bin",
    },
  };
}

module.exports = {
  apps: Object.entries(AGENTS).map(([agentType, port]) => buildApp(agentType, port)),
};
