/**
 * v1.0 feature tests: rulebooks (schema/fixtures/merge), prompt rules bound
 * to guard state, session runtime toggles.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { assertRulebook, runRulebookFixtureTests, allowRulesFromRulebooks } from "../src/policy/rulebook.ts";
import { composePromptRules } from "../src/prompt/prompt-rules.ts";
import { DEFAULT_CONFIG } from "../src/config.ts";
import { deepMerge, applyProfile, validateConfig } from "../src/config.ts";

const GOOD_BOOK = {
	rulebook_version: 1,
	name: "kubectl-readonly",
	version: "1.0.0",
	description: "read-only kubectl over ssh_bash",
	allow: [
		{ tools: ["ssh_bash"], head: "kubectl", subs: ["logs", "get", "top"] },
		{ tools: ["bash", "ssh_bash"], head: "df", subs: ["-h"] },
	],
	tests: [
		{ command: "kubectl logs -n prod api", tool: "ssh_bash", expect: "allowed" },
		{ command: "kubectl delete pod api", tool: "ssh_bash", expect: "blocked" },
		{ command: "df -h", tool: "bash", expect: "allowed" },
	],
};

test("assertRulebook: valid book passes", () => {
	const book = assertRulebook(GOOD_BOOK);
	assert.equal(book.name, "kubectl-readonly");
	assert.equal(book.allow.length, 2);
});

test("assertRulebook: schema violations throw", () => {
	assert.throws(() => assertRulebook({ rulebook_version: 2, name: "x", allow: [] }), /rulebook_version must be 1/);
	assert.throws(() => assertRulebook({ rulebook_version: 1, name: "", allow: [] }), /non-empty string/);
	assert.throws(() => assertRulebook({ rulebook_version: 1, name: "x", allow: [{ tools: [], head: "h" }] }), /non-empty string array/);
	assert.throws(() => assertRulebook({ rulebook_version: 1, name: "x", allow: [{ tools: ["bash"], head: "" }] }), /non-empty string/);
	assert.throws(() => assertRulebook({ rulebook_version: 1, name: "x", allow: [{ tools: ["bash"], head: "h" }], tests: [{ command: "x", expect: "maybe" }] }), /allowed.*blocked/);
});

test("fixtures: consistent book passes its own corpus", () => {
	const book = assertRulebook(GOOD_BOOK);
	const failures = runRulebookFixtureTests(book, DEFAULT_CONFIG.guards.chain);
	assert.deepEqual(failures, []);
});

test("fixtures: inconsistent book (expects allowed, actually blocked) is caught", () => {
	const bad = {
		...GOOD_BOOK,
		tests: [{ command: "kubectl delete pod api", tool: "ssh_bash", expect: "allowed" }],
	};
	const book = assertRulebook(bad);
	const failures = runRulebookFixtureTests(book, DEFAULT_CONFIG.guards.chain);
	assert.equal(failures.length, 1);
	assert.equal(failures[0].got, "blocked");
});

test("fixtures: chained command in corpus is blocked by chain guard", () => {
	const book = assertRulebook({
		...GOOD_BOOK,
		tests: [{ command: "kubectl logs a; kubectl logs b", tool: "ssh_bash", expect: "allowed" }],
	});
	const failures = runRulebookFixtureTests(book, DEFAULT_CONFIG.guards.chain);
	assert.equal(failures.length, 1);
	assert.equal(failures[0].got, "blocked");
});

test("allowRulesFromRulebooks merges", () => {
	const rules = allowRulesFromRulebooks([assertRulebook(GOOD_BOOK), assertRulebook({ ...GOOD_BOOK, name: "b2", allow: [{ tools: ["bash"], head: "free", subs: ["-m"] }] })]);
	assert.equal(rules.length, 3);
});

// ---------- prompt rules bound to guard state ----------

function cfgWith(guardOverrides: Record<string, any>, promptRules: any = { mode: "auto" }) {
	return { ...DEFAULT_CONFIG, promptRules, guards: { ...DEFAULT_CONFIG.guards, ...guardOverrides } } as any;
}

test("prompt: default standard posture injects the single-command rule", () => {
	const text = composePromptRules(cfgWith({}));
	assert.match(text!, /Run one command per tool call/);
});

test("prompt: chain off removes the single-command fragment", () => {
	const text = composePromptRules(cfgWith({ chain: { enabled: false, mode: "off", allowPipes: true, allowArithmetic: false, allowHeredoc: false } }));
	assert.ok(!text!.includes("Run one command per tool call"));
});

test("prompt: allowlist on adds scope rule; secrets on adds credential rule", () => {
	const text = composePromptRules(cfgWith({ allowlist: { enabled: true, allow: [], allowWrapped: false }, secrets: { enabled: true, patterns: [], commandArgs: true } }));
	assert.match(text!, /project allowlist/);
	assert.match(text!, /credential files/);
});

test("prompt: every guard disabled -> no injection at all", () => {
	const guards: Record<string, any> = {};
	for (const [k, v] of Object.entries(DEFAULT_CONFIG.guards)) {
		guards[k] = { ...v, enabled: false };
	}
	guards.chain = { ...guards.chain, mode: "off" };
	const text = composePromptRules(cfgWith(guards));
	assert.equal(text, null);
});

test("prompt: custom text overrides composition; mode off wins over everything", () => {
	const custom = composePromptRules(cfgWith({}, { mode: "auto", text: "custom rule" }));
	assert.equal(custom, "[gate policy]\ncustom rule");
	const off = composePromptRules(cfgWith({}, { mode: "off", text: "custom rule" }));
	assert.equal(off, null);
});

// ---------- runtime override rebuild ----------

test("runtime guard toggle flips effective enabled + prompt composition", () => {
	const base = DEFAULT_CONFIG;
	const toggled = deepMerge(base, { guards: { chain: { enabled: false } } } as any);
	validateConfig(toggled);
	const text = composePromptRules(toggled);
	assert.ok(!text!.includes("Run one command per tool call"));
});

test("runtime profile override escalates posture", () => {
	const escalated = deepMerge(DEFAULT_CONFIG, { profile: "strict" } as any);
	validateConfig(escalated);
	const applied = applyProfile(escalated);
	assert.equal(applied.guards.ssh.transfer, "block");
});
