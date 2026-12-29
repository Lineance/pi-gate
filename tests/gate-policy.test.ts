/**
 * gate_policy tool — end-to-end patch application.
 * Regression: mkdirSync/dirname were used without being imported, so the
 * very first real gate_policy execution crashed with a ReferenceError
 * after the user had already confirmed the patch.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { executePolicyChange } from "../src/tools/gate-policy.ts";

test("gate_policy: applies a confirmed patch end-to-end", async () => {
	const root = mkdtempSync(join(tmpdir(), "gate-policy-"));
	const ctx = {
		hasUI: true,
		ui: { confirm: async () => true },
	} as unknown as Parameters<typeof executePolicyChange>[1];

	const result = await executePolicyChange(
		{ approvalUi: { highlight: false } },
		ctx,
		{ getProjectRoot: () => root, reload: async () => {}, audit: async () => {} },
	);

	const file = join(root, ".pi", "gate.json");
	assert.ok(existsSync(file), "project gate.json written");
	const written = JSON.parse(readFileSync(file, "utf-8"));
	assert.equal(written.approvalUi.highlight, false);
	assert.match(result.content[0].text, /Applied and reloaded/);
});

test("gate_policy: user rejection aborts without writing", async () => {
	const root = mkdtempSync(join(tmpdir(), "gate-policy-"));
	const ctx = {
		hasUI: true,
		ui: { confirm: async () => false },
	} as unknown as Parameters<typeof executePolicyChange>[1];

	await assert.rejects(
		executePolicyChange(
			{ approvalUi: { highlight: false } },
			ctx,
			{ getProjectRoot: () => root, reload: async () => {}, audit: async () => {} },
		),
		/User rejected/,
	);
	assert.ok(!existsSync(join(root, ".pi", "gate.json")));
});
