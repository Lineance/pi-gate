import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type { GateConfig } from "../config.ts";

/**
 * Minimal, config-driven rule bullets registered into pi's native <rules>
 * section via systemPromptOptions.promptGuidelines.
 *
 * FREEZE SEMANTICS (prompt-cache stability): bullets are computed ONCE per
 * session (from the config at session start) and stay fixed for the whole
 * conversation. Mid-session config changes (toggles, gate_policy, mtime
 * reloads) do NOT alter them; resume/fork restores the originating session's
 * snapshot via the state file; only a genuinely new session recomputes.
 */
export function buildRuleBullets(config: GateConfig): string[] {
	if (config.promptRules.mode === "off") return [];
	const custom = config.promptRules.text?.trim();
	if (custom) {
		return custom
			.split("\n")
			.map((line) => line.replace(/^[-*]\s+/, "").replace(/^\d+[.)]\s+/, "").trim())
			.filter((line) => line.length > 0);
	}

	// Themed bullets: related guards share one line so the rules section stays
	// lean (<=6 lines on the default config). Each line composes only the
	// clauses whose guard is enabled; disabling a guard drops just its clause.
	const g = config.guards;
	const bullets: string[] = [];
	const add = (...clauses: Array<string | false | undefined>) => {
		const line = clauses.filter((clause): clause is string => typeof clause === "string").join("; ");
		if (line) bullets.push(line.charAt(0).toUpperCase() + line.slice(1));
	};

	add(
		g.chain.enabled && "run one command per tool call",
		g.nested.enabled && "no interpreter one-liners or shell wrappers",
	);
	add(
		g.allowlist.enabled && "only allowlisted commands may run",
		g.danger.enabled && "no deny-listed destructive operations",
	);
	add(
		g.path.enabled && "use absolute paths for destructive commands",
		g.writeScope.enabled && "keep every write inside the configured write scopes",
	);
	add(g.secrets.enabled && "never read, move, or copy credential files - ask the user instead");
	add(
		g.ssh.enabled && "never run raw ssh in bash (use the ssh_* tools)",
		g.interactive.enabled && "run interactive programs non-interactively",
	);
	add(
		g.git.enabled && "never force-push, rewrite history, or delete protected branches",
		g.selfConfig.enabled && "gate policy files are read-only - propose changes via gate_policy",
	);
	return bullets;
}

/** One-line live on/off note appended by the context hook while OFF/fail-closed. */
export function gateStateNote(state: "on" | "off" | "fail-closed", rulesCount: number): string {
	if (state === "off") {
		return rulesCount > 0
			? "Gate is OFF - the command restrictions in <rules> are NOT enforced this turn."
			: "Gate is OFF - no command restrictions this turn.";
	}
	if (state === "fail-closed") {
		return "Gate is ON but FAIL-CLOSED - tool calls are blocked until the guard recovers.";
	}
	return rulesCount > 0
		? `Gate is ON - ${rulesCount} command restrictions are enforced (see <rules>).`
		: "Gate is ON - command restrictions are enforced (none frozen in <rules>).";
}

// ---------- per-session rules snapshot (state file) ----------

export interface RulesSnapshotEntry {
	rules: string[];
	createdAt: string;
}

export type RulesSnapshotFile = Record<string, RulesSnapshotEntry>;

const MAX_SNAPSHOT_ENTRIES = 300;

function basenameOf(file: string): string {
	return file.replace(/\\/g, "/").split("/").pop() ?? "";
}

function spinBackoff(attempt: number): void {
	const end = Date.now() + 25 * (attempt + 1);
	while (Date.now() < end) {
		// sync backoff for transient AV/indexer file locks
	}
}

/**
 * Windows note: freshly-written files can be transiently ENOENT/EBUSY under
 * AV/indexer locks. Retry briefly (sync backoff) before degrading.
 */
function readSnapshotFile(statePath: string): RulesSnapshotFile {
	for (let attempt = 0; ; attempt++) {
		let raw: string;
		try {
			raw = readFileSync(statePath, "utf-8");
		} catch (e) {
			// genuinely no state file - final; anything else (EBUSY/EPERM AV or
			// indexer lock) is transient - retry then degrade
			if ((e as { code?: string }).code === "ENOENT" || attempt >= 2) return {};
			spinBackoff(attempt);
			continue;
		}
		try {
			const parsed = JSON.parse(raw);
			if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed as RulesSnapshotFile;
			return {};
		} catch {
			return {}; // corrupt JSON is not transient
		}
	}
}

function writeSnapshotFile(statePath: string, snapshot: RulesSnapshotFile): void {
	for (let attempt = 0; ; attempt++) {
		try {
			mkdirSync(dirname(statePath), { recursive: true, mode: 0o700 });
			// atomic tmp+rename: a torn write would corrupt ALL snapshots and
			// degrade every session to recompute (prompt changes vs history)
			const tmp = `${statePath}.tmp`;
			writeFileSync(tmp, `${JSON.stringify(snapshot, null, 2)}\n`, { mode: 0o600 });
			renameSync(tmp, statePath);
			return;
		} catch {
			if (attempt === 0) {
				const end = Date.now() + 30;
				while (Date.now() < end) {
					// transient AV/indexer lock - retry once
				}
				continue;
			}
			return; // snapshot persistence is best-effort; losing it degrades resume to recompute
		}
	}
}

export function loadRulesSnapshot(statePath: string, key: string): string[] | null {
	const entry = readSnapshotFile(statePath)[key];
	return Array.isArray(entry?.rules) ? entry.rules : null;
}

export function saveRulesSnapshot(statePath: string, key: string, rules: string[]): void {
	if (!key) return;
	const snapshot = readSnapshotFile(statePath);
	snapshot[key] = { rules, createdAt: new Date().toISOString() };
	const keys = Object.keys(snapshot);
	if (keys.length > MAX_SNAPSHOT_ENTRIES) {
		// evict oldest createdAt first (insertion order ties broken naturally)
		const sorted = keys.sort((a, b) => (snapshot[a].createdAt < snapshot[b].createdAt ? -1 : 1));
		for (const k of sorted.slice(0, keys.length - MAX_SNAPSHOT_ENTRIES)) delete snapshot[k];
	}
	writeSnapshotFile(statePath, snapshot);
}

/**
 * Resolve the rule bullets for a session, honoring freeze semantics:
 * - resume/fork: inherit the originating session's snapshot when present
 * - reload: keep the session's existing snapshot
 * - startup/new (or missing snapshot): compute from the current config
 */
export function resolveSessionRules(input: {
	reason: "startup" | "reload" | "new" | "resume" | "fork";
	currentSessionFile?: string;
	previousSessionFile?: string;
	config: GateConfig;
	statePath: string;
}): string[] {
	const snapshot = readSnapshotFile(input.statePath);
	const currentKey = input.currentSessionFile ? basenameOf(input.currentSessionFile) : undefined;
	const previousKey = input.previousSessionFile ? basenameOf(input.previousSessionFile) : undefined;

	// fork: branch off the SOURCE session's bullets under the new session key
	if (input.reason === "fork" && previousKey && currentKey && !snapshot[currentKey]) {
		const inherited = snapshot[previousKey]?.rules;
		if (Array.isArray(inherited)) {
			saveRulesSnapshot(input.statePath, currentKey, inherited);
			return inherited;
		}
	}

	// resume / -c continuation / reload: the session's OWN frozen snapshot
	// always wins and is never overwritten. pi's resume event sets
	// previousSessionFile to the DEPARTED session - its bullets must not leak
	// across into the resumed conversation.
	if (currentKey) {
		const existing = snapshot[currentKey]?.rules;
		if (Array.isArray(existing)) return existing;
	}

	const rules = buildRuleBullets(input.config);
	if (currentKey) saveRulesSnapshot(input.statePath, currentKey, rules);
	return rules;
}

/** Remove the snapshot state file (cleanup helper for tests). */
export function clearRulesSnapshot(statePath: string): void {
	try {
		rmSync(statePath, { force: true });
	} catch {
		// nothing to clean
	}
}
