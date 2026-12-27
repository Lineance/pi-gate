# pi-gate (v1.0.0)

[![CI](https://github.com/Lineance/pi-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/Lineance/pi-gate/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/@lineance/pi-gate)](https://www.npmjs.com/package/@lineance/pi-gate)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Policy gate for [pi coding agent](https://github.com/earendil-works/pi). Pure policy layer — zero execution.** Sits in front of every tool call: guard chain + tiered approval. Execution belongs entirely to the pi-native base (`bash`, `ssh_read/write/edit/bash`).

```
LLM ═▶ tool_call ──▶ ┌────────────────────────────────────────┐
                     │ pi-gate (pure policy layer)        │        ┌─ execution base (pi-native)
                     │ route: allow / gate / deny per tool    │ pass   │ bash · ssh_* tools
                     │ RetryGuard: 3 consecutive blocks→abort ├───done▶│
                     │ GuardRegistry (linear, in order):      │        ▼
                     │  chain → allowlist → ssh → path →      │      block + reason
                     │  danger → secrets → writeScope →       │
                     │  interactive → git                     │
                     │ ApprovalGate: once/session/project/auto│
                     │ Audit log                              │
                     └────────────────────────────────────────┘
```

## Invariants

1. **Linear chain**: guards run unconditionally in fixed code order. `block` is the only early exit — no guard can exempt a command from later guards or from approval. `allow` routing skips the prompt, never the guards.
2. **Fail-closed everywhere**: invalid config → startup meltdown; guard crash → block; parse failure → block; no UI → deny; policy file tampered → deny.
3. **Closed registration**: guards are registered by this repo's code only — third-party extensions cannot bolt locks onto the gate.
4. **Reasons teach**: every block is structured English (`Blocked / Violation / Scope / Hint`, ≤15 words per sentence) and always routes the agent to the user instead of retrying variants.

## Parallel evaluation, aggregated reporting

Guards run to completion — no short-circuit. All violations are reported at once, priority-ordered:

```
Blocked by Gate: 3 violations.
1. [ChainGuard] not a single simple command — "&&" chaining. Hint: Run one command per tool call.
2. [PathGuard] `./cache` in rm (relative path). Hint: Use absolute paths (rm/cp/mv/...).
3. [WriteScopeGuard] `/etc/cron.d/x` is outside the write scopes. Scope: /srv/app/**. Hint: ...
Fix all listed violations. If you cannot, stop and report to the user.
```

Fewer round trips = fewer RetryGuard false trips.

## Security profiles

```jsonc
{ "profile": "standard" }   // defaults, user config wins
{ "profile": "strict" }     // forces: no pipes, transfer=block, nested=block, secrets on, selfConfig on
{ "profile": "paranoid" }   // strict + chain.mode=block, no wrapped cmds, secrets args on
```

Profile is applied AFTER your config and **wins over per-field overrides** — one line switches posture; pair it with `--gate-config <dir>` for per-environment policy packs.

## Security notes

- **Self-config protection**: gate-owned files AND their containing directories (`.pi/`, agent dir) are write-protected across destructive commands, redirects (incl. relative paths and `>|`), `sed -i`, `find -exec`, and remote write-tool paths. Reads stay free. The only change channel is `gate_policy`.
- **Fail-closed**: startup meltdown blocks everything except allow-routed tool targets that still pass SecretsGuard/SelfConfigGuard — a meltdown never opens the vault.
- **Windows**: POSIX permission/owner checks on policy files are skipped (`process.platform === "win32"`). Threat model: any process able to write `~/.pi/agent/` can plant grants without detection. Treat Windows as dev-only.
- **Known accepted risks** (documented trade-offs): interpreter payloads denied rather than parsed; file-based scripts (`bash deploy.sh`) opaque; current git branch unknowable without execution; approval pattern granularity (`head sub *`) mitigated by exact-fingerprint co-recording and hard-unsafe channels (redirects/ssh → Allow Once only).

## Audit redaction

Audit lines pass `redactSecrets()` before hitting disk: `Authorization: Bearer ***`, `API_KEY=***`, known token shapes (`sk-`/`ghp_`/`AKIA`/JWT), basic-auth URLs. Secrets never land in `gate-audit.log`.

## Guards

| Guard | What it enforces | Verdict |
|---|---|---|
| `nested` | Payload smuggling: `bash -c '<payload>'` unwrapped transparently (analyze mode, depth-budgeted) so the whole chain sees the effective command; interpreter one-liners (`python -c`, `node -e`, …) denied; mode: `analyze` / `block` / `off` | block / pass |
| `chain` | Exactly one simple command per call: no `; && \|\| &`, `$()`, subshells, control flow, heredocs. Quoted separators immune; parse failure = block. mode: `block` / `downgrade` (Allow-Once-only) / `off` | block / downgrade |
| `allowlist` | **Strict scope layer (off by default).** Structured rules: `{tools, head, subs, paths, targets, redirect, allowWrapped}`. Miss = hard block with the complete scope declaration. Grants cannot extend the scope; hits still flow through every later guard + approval | block on miss |
| `ssh` | Execution channel (`ssh`/`mosh`/`sshpass`) hard-blocked **only while a sanctioned ssh tool is registered** (`pi.getActiveTools()`); stands down otherwise (audited). Transfer channel (`scp`/`rsync`) passes and flows through the rest of the chain. `sftp` blocked (interactive) | block / pass |
| `path` | Destructive commands (`rm cp mv chmod … scp rsync`) require absolute (or `~/`) operands; blocks `$VAR`, bare globs, relative paths. `user@host:` prefixes stripped before checking. Remote write tools require absolute paths | block |
| `danger` | deny list + deny regex patterns hard-block; nested shells (`bash -c`, `eval`, …) block (anti-smuggling); confirm list forces a prompt on every call, ignoring grants | block / forcePrompt |
| `secrets` | Credential paths (`.env*`, `*.pem`, `*.key`, `id_rsa*`, `.ssh/**`, …) across tool `path` params AND command args. **Hard boundary — not escalation-eligible** | block, no prompt |
| `writeScope` | Write-radius whitelist (off by default): destructive operands + `>`/`>>` targets + remote write paths must match scope globs. Enabled + empty scopes = write lockdown | block |
| `interactive` | REPL/UI programs (`vim`, `top`, bare `python`/`mysql`…) hang non-interactive bash — block with non-interactive hints | block |
| `selfConfig` | Gate-owned files (config/grants/trust/audit) are write-protected everywhere — the only change channel is the `gate_policy` tool (preview + confirm). Reads stay free | block, no bypass |
| `git` | Protected branches vs `push --force`/`--delete`, `branch -D`, history rewrite. Command-string based (a policy layer cannot run `git status` — documented limitation). Unknown-target destructive ops → forcePrompt | block / forcePrompt |
| `retry` (wrapper) | 3 consecutive blocks (denials count) → halt + `ctx.abort()`; every further call this turn is blocked. Resets on a new user message | halt |

## Approval levels (per tool)

| Level | Prompt options | Meaning |
|---|---|---|
| `once` | Once / Deny | ceiling = this call |
| `session` (default) | Once / Session / Deny | ceiling = this session |
| `project` | Once / Session / Project / Deny | ceiling = persistent (trust-gated) |
| `auto` | never prompts | config is the approval; meaningful only with allowlist on, otherwise falls back to `session` |

Levels cap **new** grants only; existing grants still auto-allow. `forcePrompt` (danger confirm) bypasses all grants. `reusableUnsafe` commands (chained-downgraded, uncertain, relative paths) are always capped to Once/Deny.

## Install

```bash
pi install npm:@lineance/pi-gate     # from npm (1.0.0+)
pi install git+https://github.com/Lineance/pi-gate   # from GitHub
pi install /path/to/pi-gate          # local checkout
pi -e /path/to/pi-gate/src/index.ts  # quick test
```

Dependency: `bash-parser` (pure JS).

**Platform matrix**: Linux is the enforcement target (POSIX permission/owner checks on policy files are active). On Windows the POSIX permission checks are skipped (known trade-off, see Security notes below) — this makes Windows usable for development, not a hardened enforcement target.

**Config directory**: honors `PI_CODING_AGENT_DIR` (pi official override), defaulting to `~/.pi/agent`. All gate-owned files (config, grants, trust, audit) resolve through one shared helper — no split-brain paths.

## Config v2

`~/.pi/agent/gate.json` (global) ⊕ `<git-root>/.pi/gate.json` (project, deep-merged). Validation failure → startup meltdown.

```jsonc
{
  "version": 2,
  "enabled": true,                        // master switch; /gate on|off toggles at runtime
  "tools": { "default": "allow", "bash": "gate", "ssh_bash": "gate", "ssh_write": "gate",
             "ssh_edit": "gate", "write": "gate", "edit": "gate" },
  "commandTools": ["bash", "ssh_bash"],
  "absolutePathTools": ["ssh_write", "ssh_edit"],
  "guards": {
    "chain":     { "enabled": true, "mode": "block", "allowPipes": true, "allowArithmetic": false, "allowHeredoc": false },
    "allowlist": { "enabled": false, "allowWrapped": false,
                   "allow": [ { "tools": ["ssh_bash"], "head": "kubectl", "subs": ["logs", "get", "top"],
                                "paths": ["/var/log/*"], "targets": ["deploy@prod-*"], "redirect": false } ] },
    "ssh":       { "enabled": true, "transfer": "gate", "transferAllow": ["scp", "rsync"], "sshTools": ["ssh_bash"] },
    "path":      { "enabled": true, "destructive": ["rm","cp","mv","chmod","chown","ln","tee","dd","truncate","shred","install","mkfifo","rmdir","scp","rsync"], "allowTilde": true },
    "danger":    { "enabled": true, "deny": ["reboot","shutdown","mkfs","fdisk","parted","wipefs","..."],
                   "denyPatterns": ["dd\\s+[^|;]*of=/dev/", "..."],
                   "confirm": ["systemctl","iptables","kill","apt","docker","kubectl","..."] },
    "secrets":   { "enabled": true, "patterns": [".env*","*.pem","*.key","id_rsa*",".ssh/**","*.p12","credentials*"], "commandArgs": true },
    "writeScope":{ "enabled": false, "scopes": ["/etc/nginx/**", "/srv/app/**"] },
    "interactive":{ "enabled": true, "heads": ["vim","vi","nano","less","top","htop","ftp","telnet","emacs","more"],
                   "replHeads": ["python","python3","node","deno","irb","julia","R","ghci","mysql","psql","sqlite3","mongo","mongosh"] },
    "git":       { "enabled": true, "protectedBranches": ["main", "master", "release/*"] }
  },
  "retryGuard": { "enabled": true, "maxConsecutiveBlocks": 3, "action": "abort" },
  "approval":   { "levels": { "default": "session", "bash": "once", "ssh_bash": "project" } },
  "promptRules":{ "enabled": false, "text": null },   // OFF by default: never touches the system prompt
  "audit":      { "enabled": true }
}
```

Unknown `guards.*` sections are surfaced in the status panel (forward-compatible, non-fatal). The agent can propose config changes via the `gate_policy` tool: validate → merged preview → explicit user confirm → write + hot reload + audit. Manual config edits are picked up lazily via mtime on the next tool call.

## CLI flag: custom config directory

```bash
pi --gate-config ~/ops-profiles/prod
```

Points at a directory containing `gate.json`; that file **replaces the global config layer** for the session (defaults remain the base, the project `.pi/gate.json` still merges on top). Useful for per-environment profiles: `readonly-prod/`, `audit-strict/`, …

- Missing file in the flag directory → startup meltdown (fail-closed), status bar shows the reason.
- Hot reload and mtime detection track the flag file instead of the default global path.
- `/gate` panel shows the active global-layer file under "Config (global layer)".

## Commands

```
/gate                 status: switch / health / retry / routing+levels / guards / grants
/gate on | off        runtime master switch
/gate reload          hot reload
/gate revoke <prefix> revoke a session grant by fingerprint prefix
/gate clear-session   clear all session grants
```

## Renames & migration (v0.1 → v2)

`ssh-policy-global.json` → `gate-grants.json`; `.pi/ssh-bash-permissions.json` → `.pi/gate-grants.json`; `ssh-policy-trust.json` → `gate-trust.json`. Old files are read automatically when the new ones are missing and are never deleted.

## Residual risk & adoption notes

Borrowed from `cc-safety-net` (MIT, kenryu42): transparent-wrapper payload analysis, self-config protection, audit redaction, capability-matrix profiles, and the rulebook-with-fixtures idea (project rule packages carrying their own must-block/must-allow corpora — future work). Known accepted risks (standard mode): interpreter payload semantics (denied rather than parsed), file-based scripts (`bash deploy.sh`) treated as opaque, current-git-branch unknowable without execution. These are documented trade-offs, not bugs.

## Tests

```bash
npm test    # node --experimental-strip-types --test tests/*.test.ts
```

125 tests: chain AST matrix (quotes/escapes/background/heredoc/here-strings/pipes), allowlist rule semantics, ssh two-channel + registration-state detection, path (incl. `host:` stripping), danger/smuggling, secrets, writeScope, interactive, git, RetryGuard state machine, GuardRegistry (linear/crash/flags), config v2 merge + validation, store/trust rename migration, reason formatting, approval levels.

## Lineage

Core parser/analyzer/policy layers reused from `bu5hm4nn/pi-permissions`. v2 adds: GuardRegistry with closed registration, structured English reasons, allowlist scope layer, secrets/writeScope/interactive/git guards, RetryGuard, tiered approvals, `gate_policy` tool, storage renames, and the removed execution layer (this fork never spawns processes).
