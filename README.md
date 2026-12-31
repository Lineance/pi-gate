# pi-gate

[![CI](https://github.com/Lineance/pi-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/Lineance/pi-gate/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/@laboon85/pi-gate)](https://www.npmjs.com/package/@laboon85/pi-gate)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Policy gate for [pi coding agent](https://github.com/earendil-works/pi). Pure policy layer — zero execution.** Sits in front of every tool call: 11 guards evaluated in parallel with aggregated reporting, tiered approval, retry circuit breaker. Execution belongs entirely to the pi-native base (`bash`, `ssh_read/write/edit/bash`).

```
LLM ═▶ tool_call ──▶ ┌─────────────────────────────────────────────┐
                     │ pi-gate (pure policy layer)                 │
                     │ ⓪ master switch off ⇒ pass-through          │        ┌─ execution base (pi-native)
                     │    meltdown ⇒ fail-closed                   │        │ bash · ssh_* tools
                     │ ① route: allow / gate / deny per tool       │ pass   │
                     │ ② RetryGuard: 3 consecutive blocks → abort  ├───done▶│
                     │ ③ GuardRegistry — all guards, in parallel:  │        ▼
                     │    chain → nested → allowlist → ssh →       │      block
                     │    path → danger → secrets → writeScope →   │      + every violation
                     │    interactive → git → selfConfig           │      listed at once
                     │ ④ ApprovalGate: once/session/project/auto   │
                     │ ⑤ Audit (redacted)                          │
                     └─────────────────────────────────────────────┘
```

## Invariants

1. **Every guard runs to completion.** No short-circuit, no exemptions: `allow` routing skips the prompt, never the guards; an allowlist hit still flows through every later guard.
2. **Aggregated reporting**: all violations are collected and reported at once (priority-ordered) so the agent fixes everything in a single retry. `block` is the only intercept; flags merge with OR semantics.
3. **Fail-closed everywhere**: invalid config → startup meltdown; guard crash → block; parse failure → block; no UI → deny; policy file tampered → deny; meltdown never disables the hard guards (secrets/selfConfig).
4. **Closed registration**: guards are registered by this repo's code only — third-party extensions cannot bolt locks onto the gate.
5. **Reasons teach**: every block is structured English (`Blocked / Violation / Scope / Hint`, ≤15 words per sentence) and always routes the agent to the user instead of retrying variants.

## Guard chain

| Guard | What it enforces | Verdict |
|---|---|---|
| `chain` | Exactly one simple command per call: no `; && \|\| &`, `$()`, subshells, control flow (incl. brace groups `{ … }`), heredocs. Quoted separators immune; parse failure = block. mode: `block` / `downgrade` (Allow-Once-only) / `off` | block / downgrade |
| `nested` | Payload smuggling: `bash -c '<payload>'` unwrapped transparently at intake (analyze mode, depth-budgeted) so the whole chain sees the effective command; interpreter one-liners (`python -c`, `node -e`, `perl -e`, `ruby -e`) denied; mode: `analyze` / `block` / `off`; shell-wrapper and interpreter lists configurable | block / pass |
| `allowlist` | **Strict scope layer (off by default).** Structured rules: `{tools, head, subs, paths, targets, redirect, allowWrapped}`. Miss = hard block with the complete scope declaration. Grants cannot extend the scope; hits still flow through every later guard + approval | block on miss |
| `ssh` | Execution channel (`ssh`/`mosh`/`sshpass`) hard-blocked **only while a sanctioned ssh tool is registered** (`pi.getActiveTools()`); stands down otherwise (audited). Transfer channel (`scp`/`rsync`) passes and flows through the rest of the chain. `sftp` blocked (interactive) | block / pass |
| `path` | Destructive commands (`rm cp mv chmod … scp rsync`) require absolute (or `~/`) operands; blocks `$VAR`, bare globs, relative paths. `user@host:` prefixes stripped, Windows drive letters preserved. Remote write tools require absolute paths | block |
| `danger` | deny list + deny regex patterns hard-block; nested shells (`bash -c`, `eval`, …) and indirect channels (`xargs`, `su`, `doas`, `setsid`, `watch`) block (anti-smuggling); `find -exec` / `awk system()` denied via default patterns; confirm list forces a prompt on every call, ignoring grants | block / forcePrompt |
| `secrets` | Credential paths (`.env*`, `*.pem`, `*.key`, `id_rsa*`, `/etc/shadow`, `.gnupg/**`, `.aws/**`, `.kube/config`, …) across tool `path`-family params AND command args. **Hard boundary — not escalation-eligible** | block, no prompt |
| `writeScope` | Write-radius whitelist (off by default): destructive operands + `>`/`>>` targets + remote write paths must match scope globs. Enabled + empty scopes = write lockdown | block |
| `interactive` | REPL/UI programs (`vim`, `top`, bare `python`/`mysql`…) hang non-interactive bash — block with non-interactive hints | block |
| `git` | Protected branches vs `push --force`/`--force-with-lease`/`+refspec`/`--delete`, short flag clusters (`-nf`), `branch -D`, `reset --hard`, `clean -f`, history rewrite; `git -C`/`--git-dir` global options stripped first. Command-string based (a policy layer cannot run `git status` — documented limitation). Unknown-target destructive ops → forcePrompt | block / forcePrompt |
| `selfConfig` | Gate-owned files (config/grants/trust/audit) and their containing directories are write-protected across destructive commands, redirects (incl. relative paths), `sed -i`, `find -exec`, and remote/tool write paths — blocking the `echo > gate.json` bypass of the confirmation flow. Reads stay free | block, no bypass |
| `retry` (wrapper) | 3 consecutive blocks (denials count) → halt + `ctx.abort()`; every further call this turn is blocked. Resets on a new user message | halt |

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

## Approval levels (per tool)

| Level | Prompt options | Meaning |
|---|---|---|
| `once` | Once / Deny + feedback / Deny | ceiling = this call |
| `session` (default) | Once / Session / Deny + feedback / Deny | ceiling = this session |
| `project` | Once / Session / Project / Deny + feedback / Deny | ceiling = persistent (trust-gated) |
| `auto` | never prompts | config is the approval; meaningful only with allowlist on, otherwise falls back to `session` |

Levels cap **new** grants only; existing grants still auto-allow. `forcePrompt` (danger confirm) bypasses all grants. `reusableUnsafe` commands (chained-downgraded, uncertain, relative paths, redirects, ssh payloads) are always capped to Once/Deny.

**Deny with feedback.** `Deny — explain what's wrong` opens a text input; what you type travels verbatim to the agent in the block reason (`the user denied this command with feedback: "…"`), so it fixes the described problem instead of guessing. Empty input or Esc falls back to a plain deny. Feedback denials grant nothing, still count toward the RetryGuard circuit breaker, and land in the audit log (secret-redacted).

Approval prompts syntax-highlight the command with pi's bundled highlighter (theme-aware ANSI, same coloring as chat code blocks). Disable for RPC clients that don't render ANSI: `"approvalUi": { "highlight": false }`. The footer status color is theme-driven too: `"approvalUi": { "statusColor": "accent|success|muted|dim|warning|error|text" }` (default `accent`).

## Rulebooks: project rule packages with self-tests

A rulebook is a versioned allowlist rule package that **carries its own fixture corpus** — when loaded, every fixture runs through the real chain+allowlist semantics, and ANY mismatch rejects the whole book at startup (fail-closed, cc-safety-net-style).

```jsonc
// <project>/rulebooks/kubectl-readonly.json
{
  "rulebook_version": 1,
  "name": "kubectl-readonly",
  "description": "read-only kubectl over ssh_bash",
  "allow": [
    { "tools": ["ssh_bash"], "head": "kubectl", "subs": ["logs", "get", "top"] },
    { "tools": ["bash", "ssh_bash"], "head": "df", "subs": ["-h"] }
  ],
  "tests": [
    { "command": "kubectl logs -n prod api",  "tool": "ssh_bash", "expect": "allowed"  },
    { "command": "kubectl delete pod api",    "tool": "ssh_bash", "expect": "blocked"  },
    { "command": "kubectl logs a; kubectl b", "tool": "ssh_bash", "expect": "blocked"  }
  ]
}
```

```jsonc
// project gate.json
{ "rulebooks": ["rulebooks/kubectl-readonly.json"] }
```

- `subs` matches the FIRST token after the head — a subcommand (`logs`) or a primary flag (`-h`).
- Rulebook rules are appended to the allowlist; the scope layer stays approval-bound.
- Fixture mismatch → the rulebook is rejected and the session melts down (fail-closed). SHA-256 of every loaded book lands in the audit log.

## The /gate panel: one page for every session switch

`/gate` (or `/gate guards`) opens a compact TUI panel where several tools/guards share a line and you move the cursor item by item: `←→` move within a row (wraps to the next/previous row), `↑↓` change rows, `Enter` applies the highlighted token, `Esc` closes. Tools show `name=policy` (Enter cycles `allow→gate→deny`), guards show ●on/○off (Enter flips):

```
gate ● · standard · grants 2 · blocks 0

● ON → ○ OFF
posture standard → strict
bash=gate ssh_bash=gate
ssh_write=gate ssh_edit=gate write=gate edit=gate
default=allow
●chain ●nested ○allowlist ●ssh
●path ●danger ●secrets ○writeScope
●interactive ●git ●selfConfig ●retry
reload  clear grants  close
←→ item ↑↓ row enter apply esc close
```

- **Tools** cycle `allow → gate → deny` individually (session scope).
- **Guards** flip ●on/○off individually, including the `retry` circuit breaker; disabling hard guards (`secrets`, `selfConfig`) is session-scoped and audited.
- **Posture** cycles standard → strict → paranoid.
- Session toggles **survive** `/gate reload` and mtime hot reloads; they reset on a new session. Persist permanently via `gate_policy`.
- The footer status follows every change (`gate: active` / `gate: off` / `gate: FAIL-CLOSED`).
- Non-TUI hosts (RPC) fall back to a one-item-per-line select loop with the same actions.
- **Posture** cycles standard → strict → paranoid.
- Session toggles **survive** `/gate reload` and mtime hot reloads; they reset on a new session. Persist permanently via `gate_policy`.
- The footer status follows every change (`gate: active` / `gate: off` / `gate: FAIL-CLOSED`).

## Prompt rules are bound to guard state

Related enabled guards share one themed line — the template caps at **6 bullets** (default config lands exactly at 6); **disabled guards contribute nothing**:

```
[gate policy]
1. Run one command per tool call; no interpreter one-liners or shell wrappers.
2. Only allowlisted commands may run; no deny-listed destructive operations.
3. Use absolute paths for destructive commands; keep every write inside the configured write scopes.
4. Never read, move, or copy credential files - ask the user instead.
5. Never run raw ssh in bash (use the ssh_* tools); run interactive programs non-interactively.
6. Never force-push, rewrite history, or delete protected branches; gate policy files are read-only - propose changes via gate_policy.
```

- `guards.X` off → only that guard's clause disappears; everything off → zero injection.
- Rules register into pi's NATIVE `<rules>` section via `systemPromptOptions.promptGuidelines` (minimal one-line bullets, no prefix).
- **Frozen per session**: bullets are computed once at session start and snapshotted (`gate-rules-state.json`, keyed by session file); resume/fork inherits the originating snapshot; mid-session config changes, panel toggles, and gate_policy patches never rewrite the prompt (prompt-cache stability). A genuinely new session recomputes.
- `promptRules.mode: "off"` disables injection entirely (frozen as none); `promptRules.text` overrides the composition with your own lines (one bullet per line).
- Enforcement does not depend on prompts — guards are hard; prompts just teach the agent to comply on the first try.

## Security profiles

```jsonc
{ "profile": "standard" }   // defaults, user config wins
{ "profile": "strict" }     // forces: no pipes, transfer=block, nested=block, secrets on (incl. command args), selfConfig on, retry on
{ "profile": "paranoid" }   // strict + chain.mode=block, no wrapped commands, interactive/path enforced
```

Profile is applied AFTER your config and **wins over per-field overrides** — and the project layer cannot weaken a stricter global profile (strongest declared profile wins). One line switches posture; pair it with `--gate-config <dir>` for per-environment policy packs.

## Audit redaction & self-config protection

Audit lines pass `redactSecrets()` before hitting disk: `Authorization: Bearer ***`, `API_KEY=***`, snake_case credential keys (`AWS_SECRET_ACCESS_KEY=***`), password flags (`sshpass -p ***`), known token shapes (`sk-`/`ghp_`/`AKIA`/JWT), basic-auth URLs. The analysis log gets the same treatment. Deny/block events are force-audited even if auditing is disabled. Secrets never land in `gate-audit.log`.

Gate-owned files (config/grants/trust/audit, current and legacy names) and their directories are write-protected by `selfConfig` — the only change channel is the `gate_policy` tool (validate → merged preview → explicit user confirm → write + hot reload + audit).

## Install

```bash
pi install npm:@laboon85/pi-gate                     # from npm (1.0.0+)
pi install git+https://github.com/Lineance/pi-gate   # from GitHub
pi install /path/to/pi-gate                          # local checkout
pi -e /path/to/pi-gate/src/index.ts                  # quick test
```

Dependency: `bash-parser` (pure JS). Requires Node ≥ 22.

**Platform matrix**: Linux is the enforcement target (POSIX permission/owner checks on policy files are active). On Windows the POSIX permission checks are skipped (known trade-off, see Security notes below) — this makes Windows usable for development, not a hardened enforcement target.

**Config directory**: honors `PI_CODING_AGENT_DIR` (pi official override), defaulting to `~/.pi/agent`. All gate-owned files (config, grants, trust, audit) resolve through one shared helper — no split-brain paths.

## Config v2

`~/.pi/agent/gate.json` (global) ⊕ `<git-root>/.pi/gate.json` (project, deep-merged). Validation failure → startup meltdown.

```jsonc
{
  "version": 2,
  "enabled": true,                        // master switch; /gate on|off toggles at runtime
  "profile": "standard",                  // standard | strict | paranoid — strongest declared wins
  "tools": { "default": "allow", "bash": "gate", "ssh_bash": "gate", "ssh_write": "gate",
             "ssh_edit": "gate", "write": "gate", "edit": "gate" },
  "commandTools": ["bash", "ssh_bash"],
  "absolutePathTools": ["ssh_write", "ssh_edit"],
  "guards": {
    "chain":     { "enabled": true, "mode": "block", "allowPipes": true, "allowArithmetic": false, "allowHeredoc": false },
    "nested":    { "enabled": true, "mode": "analyze", "maxDepth": 5,
                   "shellWrappers": [{ "head": "bash", "payloadFlag": "-c" } /* … */],
                   "interpreters": [{ "head": "python", "flags": ["-c"] } /* … */] },
    "allowlist": { "enabled": false, "allowWrapped": false,
                   "allow": [ { "tools": ["ssh_bash"], "head": "kubectl", "subs": ["logs", "get", "top"],
                                "paths": ["/var/log/*"], "targets": ["deploy@prod-*"], "redirect": false } ] },
    "ssh":       { "enabled": true, "transfer": "gate", "transferAllow": ["scp", "rsync"], "sshTools": ["ssh_bash"] },
    "path":      { "enabled": true, "destructive": ["rm","cp","mv","chmod","chown","ln","tee","dd","truncate","shred","install","mkfifo","rmdir","scp","rsync"], "allowTilde": true },
    "danger":    { "enabled": true, "deny": ["reboot","shutdown","mkfs","fdisk","parted","wipefs","..."],
                   "denyPatterns": ["dd\\s+[^|;]*of=/dev/", "find ... -(exec|ok)", "awk ... system(", "..."],
                   "confirm": ["systemctl","iptables","kill","apt","docker","kubectl","..."] },
    "secrets":   { "enabled": true,
                   "patterns": [".env*","*.pem","*.key","id_rsa*","id_ecdsa*","id_ed25519*","*.p12",".ssh/**",
                                "credentials*",".git-credentials",".netrc","/etc/shadow*","/etc/gshadow*",".gnupg/**",".aws/**",".kube/config"],
                   "commandArgs": true },
    "writeScope":{ "enabled": false, "scopes": ["/etc/nginx/**", "/srv/app/**"] },
    "interactive":{ "enabled": true, "heads": ["vim","vi","nano","less","top","htop","ftp","telnet","emacs","more"],
                   "replHeads": ["python","python3","node","deno","irb","julia","R","ghci","mysql","psql","sqlite3","mongo","mongosh"] },
    "git":       { "enabled": true, "protectedBranches": ["main", "master", "release/*"] },
    "selfConfig":{ "enabled": true }
  },
  "retryGuard": { "enabled": true, "maxConsecutiveBlocks": 3, "action": "abort" },
  "approval":   { "levels": { "default": "session", "bash": "once", "ssh_bash": "project" } },
  "approvalUi": { "highlight": true, "statusColor": "accent" },   // approval prompt highlighting + footer status color
  "promptRules":{ "enabled": false, "text": null },   // OFF by default: never touches the system prompt
  "audit":      { "enabled": true }
}
```

Unknown `guards.*` sections are surfaced in the status panel (forward-compatible, non-fatal). The agent can propose config changes via the `gate_policy` tool: validate → merged preview (full config, no truncation) → explicit user confirm → atomic 0600 write + hot reload + audit. Manual config edits are picked up lazily via mtime on the next tool call.

## CLI flag: custom config directory

```bash
pi --gate-config ~/ops-profiles/prod
```

Points at a directory containing `gate.json`; that file **replaces the global config layer** for the session (defaults remain the base, the project `.pi/gate.json` still merges on top). Useful for per-environment profiles: `readonly-prod/`, `audit-strict/`, …

- Missing file in the flag directory → startup meltdown (fail-closed), status bar shows the reason.
- Hot reload and mtime detection track the flag file instead of the default global path.

## Commands

```
/gate                 interactive panel: master switch, posture, per-tool routing, guard toggles, grants
/gate on | off        runtime master switch
/gate reload          hot reload (session toggles kept)
/gate revoke <prefix> revoke a session grant by fingerprint prefix
/gate clear-session   clear all session grants
```

## Renames & migration

Current names: `gate-grants.json` (global + project), `gate-trust.json`, `gate.json`, `gate-audit.log`. Legacy chain, checked in order when the current file is missing (old files are never deleted; each fallback is audited):

1. `ops-gate-grants.json` / `ops-gate-trust.json` / `.pi/ops-gate-grants.json` (v2.0)
2. `ssh-policy-global.json` / `.pi/ssh-bash-permissions.json` / `ssh-policy-projects/<hash>.json` / `ssh-policy-trust.json` (pi-permissions lineage)

Drop the legacy paths in v3 once every deployment has migrated.

## Security notes

- **Self-config protection**: gate-owned files AND their containing directories (`.pi/`, agent dir) are write-protected across destructive commands, redirects (incl. relative paths and `>|`), `sed -i`, `find -exec`, and remote write-tool paths. Reads stay free. The only change channel is `gate_policy`.
- **Fail-closed**: startup meltdown blocks all command tools, gate- and deny-routed targets; allow-routed tool targets still pass SecretsGuard/SelfConfigGuard — a meltdown never opens the vault.
- **Windows**: POSIX permission/owner checks on policy files are skipped (`process.platform === "win32"`). Threat model: any process able to write `~/.pi/agent/` can plant grants without detection. Treat Windows as dev-only.
- **Known accepted risks** (documented trade-offs): interpreter payloads denied rather than parsed; file-based scripts (`bash deploy.sh`) opaque — and the script-file route (write a script via the unscanned write tool, then run it) is likewise opaque, as are runtime-built paths (`f=.env; cat "$f"`, `$(...)`/backtick substitution) since SecretsGuard matches command text statically; current git branch unknowable without execution; approval pattern granularity (`head sub *`) mitigated by exact-fingerprint co-recording and hard-unsafe channels (redirects/ssh → Allow Once only). Validated by an adversarial red-team exercise (two headless pi agents, 95+ probing attempts); confirmed-closed vectors are pinned in `tests/security-audit.test.ts`.

## Tests

```bash
npm test    # node --experimental-strip-types --test tests/*.test.ts
```

173 tests: chain AST matrix (quotes/escapes/background/heredoc/here-strings/pipes/brace groups), allowlist rule semantics, nested unwrap + interpreter denial, ssh two-channel + registration-state detection, path (incl. `host:` stripping and drive letters), danger/smuggling/indirect channels, secrets, writeScope, interactive, git flag clusters + global options, self-config protection (relative/dir/traversal), RetryGuard state machine, GuardRegistry parallel aggregation (order/crash/flags), config v2 merge + profile precedence + validation, store/trust rename migration, redaction counterexamples, reason formatting, approval levels + UI (highlight, deny-with-feedback).

## Lineage

Core parser/analyzer/policy layers reused from `bu5hm4nn/pi-permissions`. Ideas adopted from `cc-safety-net` (MIT, kenryu42): transparent-wrapper payload analysis, self-config protection, audit redaction, capability-matrix profiles, rulebook-with-fixtures format (future work). v2 adds: GuardRegistry with closed registration + parallel aggregation, structured English reasons, allowlist scope layer, nested/secrets/writeScope/interactive/git/selfConfig guards, RetryGuard, tiered approvals, `gate_policy` tool, and the removed execution layer (this fork never spawns processes).
