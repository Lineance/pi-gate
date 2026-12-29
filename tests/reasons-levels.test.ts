import { test } from "node:test";
import assert from "node:assert/strict";
import { formatGuardReason } from "../src/reasons.ts";
import { resolveLevel } from "../src/gate/approval-gate.ts";
import { optionsForLevel } from "../src/prompt/approval-ui.ts";

test("formatGuardReason: three-line skeleton with scope", () => {
	const text = formatGuardReason({
		guard: "allowlist",
		title: "AllowlistGuard",
		violation: "`kubectl delete pod x` is not allowlisted for ssh_bash",
		scope: "kubectl (logs/get/top)@ssh_bash",
		hint: "Ask the user to update the project allowlist.",
	});
	const lines = text.split("\n");
	assert.equal(lines[0], "Blocked by Gate AllowlistGuard.");
	assert.match(lines[1], /^Violation: /);
	assert.ok(lines.some((l) => l.startsWith("Scope (complete, do not work around it):")));
	assert.ok(lines.some((l) => /^Hint: /.test(l)));
	// every sentence <= 15 words
	for (const line of lines) {
		const sentences = line.replace(/^Hint: /, "").split(/(?<=\.)\s+/);
		for (const s of sentences) {
			assert.ok(s.split(/\s+/).length <= 16, `sentence too long: ${s}`);
		}
	}
	// closing handover semantics present (hint or closing line)
	assert.match(text, /ask the user|report/i);
});

test("formatGuardReason: hint containing report avoids duplicate closing line", () => {
	const text = formatGuardReason({ guard: "retry", violation: "halted", hint: "Stop calling tools. Report status to the user." });
	assert.equal(text.split("\n").length, 3);
});

// ---------- approval levels ----------

const levels = { default: "session", bash: "once", ssh_bash: "auto" } as any;

test("resolveLevel: per-tool override wins", () => {
	assert.equal(resolveLevel(levels, "bash", false), "once");
});

test("resolveLevel: default fallback", () => {
	assert.equal(resolveLevel(levels, "write", false), "session");
});

test("resolveLevel: auto falls back to session without allowlist", () => {
	assert.equal(resolveLevel(levels, "ssh_bash", false), "session");
	assert.equal(resolveLevel(levels, "ssh_bash", true), "auto");
});

test("optionsForLevel caps prompt options", () => {
	assert.deepEqual(optionsForLevel("once", false), ["Allow Once", "Deny — explain what's wrong", "Deny"]);
	assert.deepEqual(optionsForLevel("session", false), ["Allow Once", "Allow for this session", "Deny — explain what's wrong", "Deny"]);
	assert.deepEqual(optionsForLevel("project", false), ["Allow Once", "Allow for this session", "Allow for this Project", "Deny — explain what's wrong", "Deny"]);
	assert.deepEqual(optionsForLevel("auto", false), ["Allow Once", "Allow for this session", "Deny — explain what's wrong", "Deny"]);
});

test("optionsForLevel: reusableUnsafe caps everything to Once/Deny", () => {
	assert.deepEqual(optionsForLevel("project", true), ["Allow Once", "Deny — explain what's wrong", "Deny"]);
});
