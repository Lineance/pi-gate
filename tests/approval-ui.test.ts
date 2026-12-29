/**
 * Approval prompt UI.
 *
 * promptApproval is exercised with a fake ExtensionContext. Outside the pi
 * host the lazy highlighter import resolves undefined, so commands render
 * plain — exactly the fallback behavior under test.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { commandLine, promptApproval, type ApprovalView } from "../src/prompt/approval-ui.ts";
import { simulateConfig } from "../src/config.ts";

const fakeHighlighter = (code: string): string[] => code.split("\n").map((l) => `\x1b[32m${l}\x1b[0m`);

function view(overrides: Partial<ApprovalView> = {}): ApprovalView {
	return {
		toolName: "ssh_bash",
		domain: "ssh",
		target: "rasp",
		command: "find /x -type f | awk '{n++} END {print n}'",
		inputPreview: "",
		patterns: [],
		reusableUnsafe: false,
		level: "session",
		...overrides,
	};
}

function fakeCtx(ui: { select: (title: string, options: string[]) => Promise<string | undefined> }) {
	// Minimal ExtensionContext shape used by promptApproval.
	return { hasUI: true, ui } as unknown as Parameters<typeof promptApproval>[0];
}

test("commandLine: plain without highlighter, ANSI with one", () => {
	const cmd = "find /x | awk '{print $1}'";
	assert.equal(commandLine(cmd), `Command: ${cmd}`);
	const line = commandLine(cmd, fakeHighlighter);
	assert.match(line, /Command: \x1b\[32mfind/);
	assert.match(line, /\}'\x1b\[0m$/);
});

test("commandLine: one highlighted line per command line", () => {
	const line = commandLine("echo a\necho b", fakeHighlighter);
	assert.equal(line.split("\n").length, 2);
});

test("promptApproval: no UI denies", async () => {
	const decision = await promptApproval({ hasUI: false } as unknown as Parameters<typeof promptApproval>[0], view());
	assert.equal(decision, "deny");
});

test("promptApproval: cancel denies, title carries the plain command outside the pi host", async () => {
	let title = "";
	const decision = await promptApproval(
		fakeCtx({ select: async (t) => { title = t; return undefined; } }),
		view(),
	);
	assert.equal(decision, "deny");
	assert.match(title, /SSH command requires approval/);
	assert.match(title, /Command: find \/x -type f \| awk/);
	assert.ok(!title.includes("\x1b["), "no host highlighter outside pi → plain command");
});

test("promptApproval: highlight=false renders the same plain text", async () => {
	let title = "";
	await promptApproval(
		fakeCtx({ select: async (t) => { title = t; return undefined; } }),
		view({ highlight: false }),
	);
	assert.match(title, /Command: find \/x -type f \| awk/);
	assert.ok(!title.includes("\x1b["));
});

test("config: approvalUi defaults to highlight=true and validates", () => {
	const cfg = simulateConfig(null, null);
	assert.equal(cfg.approvalUi.highlight, true);
	assert.equal(simulateConfig({ approvalUi: { highlight: false } }, null).approvalUi.highlight, false);
	assert.throws(
		() => simulateConfig({ approvalUi: { highlight: "yes" } }, null),
		/approvalUi\.highlight must be boolean/,
	);
});
