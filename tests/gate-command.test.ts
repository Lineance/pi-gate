/**
 * /gate panel: the pure token-grid model (buildPanelRows/buildHeader) and the
 * custom TUI component (createPanelComponent with injected deps — no pi-tui
 * needed), plus the on|off|reload subcommands and the select fallback.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import {
	buildHeader,
	buildPanelRows,
	createPanelComponent,
	registerGateCommand,
	type GateCommandState,
	type PanelDeps,
	type PanelToken,
} from "../src/commands/gate.ts";
import { simulateConfig } from "../src/config.ts";

function makeState() {
	const calls = {
		notifies: [] as string[],
		refreshStatus: 0,
		enabled: true,
		toolPolicies: [] as Array<{ tool: string; policy: string }>,
		guardToggles: [] as Array<{ id: string; on: boolean }>,
		profiles: [] as string[],
		reloads: 0,
	};
	const state: GateCommandState = {
		getHealth: () => ({ healthy: true, detail: "ok" }),
		isEnabled: () => calls.enabled,
		setEnabled: (on) => {
			calls.enabled = on;
		},
		refreshStatus: () => {
			calls.refreshStatus++;
		},
		setToolPolicy: (tool, policy) => {
			calls.toolPolicies.push({ tool, policy });
			return { ok: true, message: "ok" };
		},
		toggleGuard: (id, on) => {
			calls.guardToggles.push({ id, on });
			return { ok: true, message: "ok" };
		},
		setProfile: (profile) => {
			calls.profiles.push(profile);
			return { ok: true, message: "ok" };
		},
		reload: async () => {
			calls.reloads++;
		},
		getSessionConfig: () => simulateConfig(null, null),
		revokeSessionByPrefix: () => ({ ok: true, message: "ok" }),
		clearSession: () => {},
		sessionSize: () => 0,
		retryState: () => ({ consecutiveBlocks: 0, halted: false }),
	};
	return { state, calls };
}

// ---------- buildHeader / buildPanelRows ----------

test("header: one state line with dots, plus FAIL-CLOSED when unhealthy", () => {
	const { state } = makeState();
	const lines = buildHeader(state);
	assert.equal(lines.length, 1);
	assert.match(lines[0], /gate ● · standard · grants 0 · blocks 0/);

	const unhealthy = makeState();
	unhealthy.state.getHealth = () => ({ healthy: false, detail: "boom" });
	const lines2 = buildHeader(unhealthy.state);
	assert.equal(lines2.length, 2);
	assert.equal(lines2[1], "FAIL-CLOSED: boom");
});

test("rows: tool tokens show name=policy, apply cycles that tool only", () => {
	const { state, calls } = makeState();
	const rows = buildPanelRows(state, { onFail: () => {}, onReloaded: () => {} });
	const toolTokens = rows.flat().filter((t) => /^[\w]+=/i.test(t.text));
	assert.deepEqual(
		toolTokens.map((t) => t.text),
		["bash=gate", "ssh_bash=gate", "ssh_write=gate", "ssh_edit=gate", "write=gate", "edit=gate", "default=allow"],
	);
	toolTokens.find((t) => t.text === "bash=gate")!.apply();
	assert.deepEqual(calls.toolPolicies, [{ tool: "bash", policy: "deny" }]);
	assert.equal(calls.toolPolicies.length, 1, "only the picked token acts");
});

test("rows: guard tokens carry ●/○ and apply flips that guard (incl. retry)", () => {
	const { state, calls } = makeState();
	const rows = buildPanelRows(state, { onFail: () => {}, onReloaded: () => {} });
	const guardTokens = rows.flat().filter((t) => /^[●○]/.test(t.text) && t.text !== "● ON → ○ OFF" && t.text !== "○ OFF → ● ON");
	assert.deepEqual(
		guardTokens.map((t) => t.text),
		[
			"●chain", "●nested", "○allowlist", "●ssh",
			"●path", "●danger", "●secrets", "○writeScope",
			"●interactive", "●git", "●selfConfig", "●retry",
		],
	);
	guardTokens.find((t) => t.text === "○allowlist")!.apply();
	assert.deepEqual(calls.guardToggles, [{ id: "allowlist", on: true }]);
	guardTokens.find((t) => t.text === "●retry")!.apply();
	assert.deepEqual(calls.guardToggles[1], { id: "retry", on: false });
});

test("rows: master/posture/action tokens dispatch their actions", async () => {
	const { state, calls } = makeState();
	const rows = buildPanelRows(state, { onFail: () => {}, onReloaded: () => {} });
	const flat = rows.flat();
	flat.find((t) => t.text === "● ON → ○ OFF")!.apply();
	flat.find((t) => t.text.startsWith("posture"))!.apply();
	await flat.find((t) => t.text === "reload")!.apply();
	flat.find((t) => t.text === "clear grants")!.apply();
	assert.equal(calls.enabled, false);
	assert.deepEqual(calls.profiles, ["strict"]);
	assert.equal(calls.reloads, 1);
});

// ---------- custom TUI component ----------

interface Harness {
	component: ReturnType<typeof createPanelComponent>;
	deps: {
		requests: number;
		done: boolean;
		applied: number;
	};
}

function makeComponent(): Harness {
	const { state, calls } = makeState();
	const deps = {
		requests: 0,
		done: false,
		applied: 0,
	};
	const component = createPanelComponent({
		tui: { requestRender: () => deps.requests++ },
		theme: {
			fg: (_token, text) => text,
			bold: (text) => text,
			dim: (text) => text,
		},
		keybindings: {
			matches: (data, id) =>
				id === "tui.select.confirm" ? data === "confirm" : id === "tui.select.cancel" ? data === "cancel" : false,
		},
		keys: { matchesKey: (data, keyId) => data === keyId },
		truncate: (line, width) => line.slice(0, width),
		done: () => {
			deps.done = true;
		},
		getRows: () => buildPanelRows(state, { onFail: () => {}, onReloaded: () => {} }),
		getHeader: () => buildHeader(state),
		onApply: () => {
			deps.applied++;
			calls.refreshStatus++;
		},
	});
	return { component, deps };
}

test("component: renders header, tokens with cursor on first token, hint line", () => {
	const h = makeComponent();
	const lines = h.component.render(120);
	assert.match(lines[0], /gate ●/);
	assert.match(lines[1], /▸● ON → ○ OFF◂/);
	assert.match(lines[2], /posture standard → strict/);
	assert.match(lines[lines.length - 1], /←→ item/);
});

test("component: right/left move the cursor within a row", () => {
	const h = makeComponent();
	h.component.handleInput("right"); // wraps: row 0 has one token → row 1 (posture)
	const lines = h.component.render(120);
	assert.match(lines[2], /▸posture/);
	assert.ok(!lines[1].includes("▸"));
	h.component.handleInput("left"); // wraps back to row 0
	assert.match(h.component.render(120)[1], /▸● ON/);
});

test("component: down/up change rows and clamp column to the new row", () => {
	const h = makeComponent();
	// row 1 (posture) has 1 token; move right past the end wraps to row 2 col 0
	h.component.handleInput("right");
	h.component.handleInput("right");
	const lines = h.component.render(120);
	assert.match(lines[3], /▸bash=gate/);
	// back up two rows lands on row 0
	h.component.handleInput("up");
	h.component.handleInput("up");
	assert.match(h.component.render(120)[1], /▸● ON/);
});

test("component: enter applies the highlighted token and triggers onApply", async () => {
	const h = makeComponent();
	h.component.handleInput("right"); // posture token
	h.component.handleInput("confirm");
	await new Promise((r) => setImmediate(r));
	assert.deepEqual(h.deps, { requests: 2, done: false, applied: 1 });
});

test("component: esc calls done", () => {
	const h = makeComponent();
	h.component.handleInput("cancel");
	assert.equal(h.deps.done, true);
});

// ---------- subcommands + select fallback ----------

function makeCommandHarness() {
	const { state, calls } = makeState();
	let handler: ((args: string, ctx: unknown) => Promise<void>) | undefined;
	const pi = {
		registerCommand: (_name: string, def: { handler: (args: string, ctx: unknown) => Promise<void> }) => {
			handler = def.handler;
		},
	};
	const picks: Array<(option: string) => boolean> = [];
	const ctx = {
		hasUI: true,
		mode: "rpc", // force the select fallback in tests (no pi-tui here anyway)
		ui: {
			notify: (message: string) => calls.notifies.push(message),
			select: async (_title: string, options: string[]) => {
				const match = picks.shift();
				if (!match) return options[options.length - 1];
				return options.find(match) ?? options[options.length - 1];
			},
		},
	};
	registerGateCommand(pi as Parameters<typeof registerGateCommand>[0], state);
	return { calls, picks, run: (args: string) => handler!(args, ctx) };
}

test("/gate on|off toggles the master switch and refreshes the footer", async () => {
	const h = makeCommandHarness();
	await h.run("off");
	assert.equal(h.calls.enabled, false);
	assert.equal(h.calls.refreshStatus, 1);
	await h.run("on");
	assert.equal(h.calls.enabled, true);
	assert.equal(h.calls.refreshStatus, 2);
});

test("/gate reload reloads and refreshes the footer", async () => {
	const h = makeCommandHarness();
	await h.run("reload");
	assert.equal(h.calls.reloads, 1);
	assert.equal(h.calls.refreshStatus, 1);
});

test("select fallback: granular per-item rows (one tool per line)", async () => {
	const h = makeCommandHarness();
	h.picks.push((o) => o.startsWith("tool bash:"));
	h.picks.push((o) => o.startsWith("guard chain:"));
	h.picks.push((o) => o === "close");
	await h.run("");
	assert.deepEqual(h.calls.toolPolicies, [{ tool: "bash", policy: "deny" }]);
	assert.deepEqual(h.calls.guardToggles, [{ id: "chain", on: false }]);
});
