/**
 * Prompt rules: minimal per-guard bullets registered into pi's native
 * <rules> section, plus the per-session freeze snapshot semantics.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import {
	buildRuleBullets,
	gateStateNote,
	loadRulesSnapshot,
	resolveSessionRules,
	saveRulesSnapshot,
} from "../src/prompt/prompt-rules.ts";
import { DEFAULT_CONFIG } from "../src/config.ts";

function cfgWith(guardOverrides: Record<string, unknown> = {}, promptRules: Record<string, unknown> = {}): any {
	return {
		...DEFAULT_CONFIG,
		promptRules: { ...DEFAULT_CONFIG.promptRules, ...promptRules },
		guards: { ...DEFAULT_CONFIG.guards, ...guardOverrides },
	} as any;
}

// ---------- buildRuleBullets ----------

test("bullets: themed merged lines, one per guard group, no prefixes", () => {
	const bullets = buildRuleBullets(DEFAULT_CONFIG);
	// 9 default-on guards merged into themed lines: chain+nested, danger
	// (allowlist off), path, secrets, ssh+interactive, git+selfConfig = 6
	// lines - the template cap. Enabling allowlist still keeps it at 6.
	assert.equal(bullets.length, 6, "default guards merge into 6 themed bullets");
	assert.ok(bullets.every((b) => !b.startsWith("gate:")), "no gate: prefix");
	assert.ok(bullets.every((b) => b.length > 0 && b.length < 140), "each bullet is a short single line (merged lines run longer)");
	assert.ok(bullets.some((b) => /one command per tool call/i.test(b)), "chain clause present");
	assert.ok(bullets.some((b) => /interpreter one-liners/i.test(b)), "nested clause present");
	assert.ok(bullets.some((b) => /credential files/i.test(b)), "secrets clause present");
	assert.ok(bullets.some((b) => /protected branches/i.test(b)), "git clause present");
	assert.ok(bullets.some((b) => /gate_policy/i.test(b)), "selfConfig clause present");
});

test("bullets: disabled guards contribute nothing", () => {
	const cfg = cfgWith({
		chain: { enabled: false, mode: "off", allowPipes: true, allowArithmetic: false, allowHeredoc: false },
		secrets: { enabled: false, patterns: [], commandArgs: true },
	});
	const bullets = buildRuleBullets(cfg);
	assert.ok(!bullets.some((b) => /one command per tool call/i.test(b)), "chain off -> no chain bullet");
	assert.ok(!bullets.some((b) => /credential files/i.test(b)), "secrets off -> no secrets bullet");
});

test("bullets: mode off yields empty (frozen as none)", () => {
	assert.deepEqual(buildRuleBullets(cfgWith({}, { mode: "off" })), []);
});

test("bullets: custom text overrides, split per line", () => {
	const bullets = buildRuleBullets(cfgWith({}, { mode: "auto", text: "First custom rule\n\n- Second custom rule\n" }));
	assert.deepEqual(bullets, ["First custom rule", "Second custom rule"]);
});

test("bullets: all guards enabled stays at the 6-line cap", () => {
	const all: Record<string, unknown> = {};
	for (const key of ["chain", "nested", "allowlist", "ssh", "path", "secrets", "writeScope", "interactive", "danger", "git", "selfConfig"]) {
		all[key] = { enabled: true };
	}
	const bullets = buildRuleBullets(cfgWith(all));
	assert.equal(bullets.length, 6, "template cap: 6 themed lines with all 11 guards on");
	assert.match(bullets[1], /Only allowlisted commands may run; no deny-listed destructive operations/);
	assert.match(bullets[2], /keep every write inside the configured write scopes/);
});

test("bullets: surviving clause is capitalized when its partner is off", () => {
	const bullets = buildRuleBullets(cfgWith({ chain: { enabled: false, mode: "off", allowPipes: true, allowArithmetic: false, allowHeredoc: false } }));
	const nested = bullets.find((b) => /interpreter one-liners/.test(b));
	assert.ok(nested, "nested clause survives");
	assert.ok(nested.startsWith("No interpreter one-liners"), `capitalized, got: ${nested}`);
});

// ---------- live on/off state note ----------

test("state note: on with rules, on without rules, off with/without rules, fail-closed", () => {
	assert.match(gateStateNote("on", 6), /Gate is ON - 6 command restrictions are enforced/);
	assert.match(gateStateNote("on", 0), /none frozen in <rules>/);
	assert.match(gateStateNote("off", 6), /Gate is OFF - the command restrictions in <rules> are NOT enforced/);
	assert.equal(gateStateNote("off", 0), "Gate is OFF - no command restrictions this turn.");
	assert.match(gateStateNote("fail-closed", 6), /FAIL-CLOSED - tool calls are blocked/);
});

// ---------- per-session snapshot semantics ----------

function harness() {
	const dir = mkdtempSync(join(tmpdir(), "gate-rules-"));
	const statePath = join(dir, "gate-rules-state.json");
	return {
		statePath,
		clean: () => rmSync(dir, { recursive: true, force: true }),
		read: () => {
			try {
				return JSON.parse(readFileSync(statePath, "utf-8")) as Record<string, { rules: string[] }>;
			} catch {
				return {};
			}
		},
	};
}

test("resolve: startup computes from config and persists under the session key", () => {
	const h = harness();
	const rules = resolveSessionRules({ reason: "startup", currentSessionFile: "/s/s1.jsonl", config: DEFAULT_CONFIG, statePath: h.statePath });
	assert.equal(rules.length, 6);
	const raw = (() => { try { return readFileSync(h.statePath, "utf-8"); } catch (e) { return `READ-ERR: ${(e as Error).message}`; } })();
	const reloaded = loadRulesSnapshot(h.statePath, "s1.jsonl");
	assert.deepEqual(reloaded, rules);
	h.clean();
});

test("resolve: resume keeps the resumed session's OWN snapshot (never clobbered)", () => {
	// pi sets previousSessionFile to the DEPARTED session on resume - the
	// resumed session's own frozen bullets must survive untouched
	const h = harness();
	saveRulesSnapshot(h.statePath, "current.jsonl", ["current-rules"]);
	saveRulesSnapshot(h.statePath, "departed.jsonl", ["departed-rules"]);
	const rules = resolveSessionRules({
		reason: "resume",
		currentSessionFile: "/s/current.jsonl",
		previousSessionFile: "/s/departed.jsonl",
		config: DEFAULT_CONFIG,
		statePath: h.statePath,
	});
	assert.deepEqual(rules, ["current-rules"]);
	assert.deepEqual(loadRulesSnapshot(h.statePath, "current.jsonl"), ["current-rules"], "not clobbered by the departed session");
});

test("resolve: resume without an own snapshot computes fresh", () => {
	const h = harness();
	const rules = resolveSessionRules({
		reason: "resume",
		currentSessionFile: "/s/current.jsonl",
		previousSessionFile: "/s/departed.jsonl",
		config: DEFAULT_CONFIG,
		statePath: h.statePath,
	});
	assert.equal(rules.length, 6);
	console.log("[dbg] exists:", existsSync(h.statePath));
	try { console.log("[dbg] raw:", readFileSync(h.statePath, "utf8").slice(0, 120)); } catch (e) { console.log("[dbg] err:", e.message); }
	console.log("[dbg] load:", JSON.stringify(loadRulesSnapshot(h.statePath, "current.jsonl")));
	assert.deepEqual(loadRulesSnapshot(h.statePath, "current.jsonl"), rules);
});

test("resolve: -c style startup with an existing snapshot keeps it (no recompute)", () => {
	// pi -c at process start fires reason "startup" with the SAME session
	// file - the session's frozen bullets must not be recomputed away
	const h = harness();
	saveRulesSnapshot(h.statePath, "s1.jsonl", ["frozen-from-before"]);
	const rules = resolveSessionRules({ reason: "startup", currentSessionFile: "/s/s1.jsonl", config: DEFAULT_CONFIG, statePath: h.statePath });
	assert.deepEqual(rules, ["frozen-from-before"]);
	h.clean();
});

test("resolve: fork inherits the SOURCE snapshot under the new session key", () => {
	const h = harness();
	saveRulesSnapshot(h.statePath, "source.jsonl", ["a", "b"]);
	const rules = resolveSessionRules({
		reason: "fork",
		currentSessionFile: "/s/forked.jsonl",
		previousSessionFile: "/s/source.jsonl",
		config: DEFAULT_CONFIG,
		statePath: h.statePath,
	});
	assert.deepEqual(rules, ["a", "b"]);
	assert.deepEqual(loadRulesSnapshot(h.statePath, "forked.jsonl"), ["a", "b"], "inherited snapshot persisted for the fork");
	h.clean();
});

test("resolve: missing snapshot degrades to compute + persist", () => {
	const h = harness();
	const rules = resolveSessionRules({
		reason: "resume",
		currentSessionFile: "/s/old.jsonl",
		previousSessionFile: "/s/ancient.jsonl",
		config: DEFAULT_CONFIG,
		statePath: h.statePath,
	});
	assert.equal(rules.length, 6);
	const reloaded = loadRulesSnapshot(h.statePath, "old.jsonl");
	assert.deepEqual(reloaded, rules);
	h.clean();
});

test("resolve: reload keeps the session's existing snapshot", () => {
	const h = harness();
	saveRulesSnapshot(h.statePath, "s1.jsonl", ["frozen"]);
	const rules = resolveSessionRules({ reason: "reload", currentSessionFile: "/s/s1.jsonl", config: DEFAULT_CONFIG, statePath: h.statePath });
	assert.deepEqual(rules, ["frozen"]);
	h.clean();
});

test("resolve: no session file (print mode) computes without persisting", () => {
	const h = harness();
	const rules = resolveSessionRules({ reason: "startup", config: DEFAULT_CONFIG, statePath: h.statePath });
	assert.equal(rules.length, 6);
	assert.equal(existsSync(h.statePath), false, "no state file is created without a session key");
	h.clean();
});

test("snapshot store: prunes beyond 300 entries", () => {
	const h = harness();
	for (let i = 0; i < 305; i++) saveRulesSnapshot(h.statePath, `k${String(i).padStart(4, "0")}.jsonl`, ["r"]);
	const snapshot = JSON.parse(readFileSync(h.statePath, "utf-8"));
	assert.ok(Object.keys(snapshot).length <= 300);
	assert.ok(snapshot["k0304.jsonl"], "newest kept");
	assert.ok(!snapshot["k0000.jsonl"], "oldest pruned");
	h.clean();
});
