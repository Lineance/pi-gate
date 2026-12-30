/**
 * Approval prompt UI + approval-gate feedback flow.
 *
 * promptApproval is exercised with a fake ExtensionContext. Outside the pi
 * host the lazy highlighter import resolves undefined, so commands render
 * plain — exactly the fallback behavior under test.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { commandLine, optionsForLevel, promptApproval, type ApprovalView } from "../src/prompt/approval-ui.ts";
import { createApprovalGate } from "../src/gate/approval-gate.ts";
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

interface FakeUI {
	select: (title: string, options: string[]) => Promise<string | undefined>;
	input?: (title: string, placeholder?: string) => Promise<string | undefined>;
}

function fakeCtx(ui: FakeUI) {
	// Minimal ExtensionContext shape used by promptApproval.
	return { hasUI: true, ui } as unknown as Parameters<typeof promptApproval>[0];
}

// ---------- command syntax highlighting ----------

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

test("config: approvalUi defaults to highlight=true and validates", () => {
	const cfg = simulateConfig(null, null);
	assert.equal(cfg.approvalUi.highlight, true);
	assert.equal(cfg.approvalUi.statusColor, "accent");
	assert.equal(simulateConfig({ approvalUi: { highlight: false } }, null).approvalUi.highlight, false);
	assert.equal(simulateConfig({ approvalUi: { statusColor: "dim" } }, null).approvalUi.statusColor, "dim");
	assert.throws(
		() => simulateConfig({ approvalUi: { highlight: "yes" } }, null),
		/approvalUi\.highlight must be boolean/,
	);
	assert.throws(
		() => simulateConfig({ approvalUi: { statusColor: "chartreuse" } }, null),
		/approvalUi\.statusColor must be/,
	);
});

// ---------- prompt flow ----------

test("promptApproval: no UI denies", async () => {
	const result = await promptApproval({ hasUI: false } as unknown as Parameters<typeof promptApproval>[0], view());
	assert.deepEqual(result, { decision: "deny" });
});

test("promptApproval: cancel denies, title carries the plain command outside the pi host", async () => {
	let title = "";
	const result = await promptApproval(
		fakeCtx({ select: async (t) => { title = t; return undefined; } }),
		view(),
	);
	assert.deepEqual(result, { decision: "deny" });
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

// ---------- deny with feedback ----------

test("optionsForLevel: session level lists feedback option before plain Deny", () => {
	assert.deepEqual(optionsForLevel("session", false), [
		"Allow Once",
		"Allow for this session",
		"Deny — explain what's wrong",
		"Deny",
	]);
});

test("promptApproval: numbered options map back to decisions", async () => {
	const result = await promptApproval(
		fakeCtx({ select: async (_t, opts) => opts.find((o) => o.includes("Allow for this session")) }),
		view(),
	);
	assert.deepEqual(result, { decision: "allow_session" });
});

test("promptApproval: deny with feedback opens a text input and attaches the trimmed text", async () => {
	let askedTitle = "";
	let askedPlaceholder = "";
	const result = await promptApproval(
		fakeCtx({
			select: async (_t, opts) => opts.find((o) => o.includes("explain what's wrong")),
			input: async (title, placeholder) => {
				askedTitle = title;
				askedPlaceholder = placeholder ?? "";
				return " don't touch main, use a feature branch ";
			},
		}),
		view(),
	);
	assert.deepEqual(result, { decision: "deny", feedback: "don't touch main, use a feature branch" });
	assert.equal(askedTitle, "What's the problem?");
	assert.ok(askedPlaceholder.length > 0);
});

test("promptApproval: deny with feedback falls back to plain deny on empty or cancelled input", async () => {
	for (const inputResult of [undefined, "", "   "]) {
		const result = await promptApproval(
			fakeCtx({
				select: async (_t, opts) => opts.find((o) => o.includes("explain what's wrong")),
				input: async () => inputResult,
			}),
			view(),
		);
		assert.deepEqual(result, { decision: "deny" });
	}
});

test("promptApproval: feedback is capped at 500 chars", async () => {
	const result = await promptApproval(
		fakeCtx({
			select: async (_t, opts) => opts.find((o) => o.includes("explain what's wrong")),
			input: async () => "x".repeat(800),
		}),
		view(),
	);
	assert.equal(result.feedback?.length, 500);
});

// ---------- approval-gate: feedback lands in the block reason + audit ----------

function makeGate() {
	const audits: Array<Record<string, unknown>> = [];
	const gate = createApprovalGate({
		getStorePaths: () => ({}),
		getConfig: () => simulateConfig(null, null),
		audit: async (entry) => {
			audits.push(entry);
		},
	} as unknown as Parameters<typeof createApprovalGate>[0]);
	return { gate, audits };
}

test("approval-gate: deny with feedback lands verbatim in the block reason and audit", async () => {
	const { gate, audits } = makeGate();
	const ctx = fakeCtx({
		select: async (_t, opts) => opts.find((o) => o.includes("explain what's wrong")),
		input: async () => "don't touch main, use a feature branch",
	});
	const result = await gate.handle(ctx, {
		toolName: "bash",
		domain: "bash",
		command: "git push --force origin main",
		patterns: ["git push --force *"],
		reusableUnsafe: true,
		forcePrompt: true,
	});
	assert.equal(result.allowed, false);
	assert.equal(result.feedback, "don't touch main, use a feature branch");
	assert.match(result.blockReason!, /with feedback: "don't touch main, use a feature branch"/);
	assert.match(result.blockReason!, /request approval again/);
	assert.equal(audits.length, 1);
	assert.equal(audits[0].event, "user_denied");
	assert.equal(audits[0].withFeedback, true);
	assert.equal(audits[0].feedback, "don't touch main, use a feature branch");
});

test("approval-gate: plain deny keeps the existing block reason", async () => {
	const { gate, audits } = makeGate();
	const ctx = fakeCtx({ select: async (_t, opts) => opts[opts.length - 1] });
	const result = await gate.handle(ctx, {
		toolName: "bash",
		domain: "bash",
		command: "rm -rf /tmp/x",
		patterns: [],
		reusableUnsafe: true,
		forcePrompt: true,
	});
	assert.equal(result.allowed, false);
	assert.equal(result.feedback, undefined);
	assert.match(result.blockReason!, /Do not retry variants/);
	assert.equal(audits[0].event, "user_denied");
	assert.equal(audits[0].withFeedback, undefined);
});
