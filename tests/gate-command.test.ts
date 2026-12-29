/**
 * /gate interactive panel: master switch, posture cycle, per-tool routing
 * cycle, per-guard toggles, reload — plus the on|off|reload subcommands
 * keeping the footer status in sync.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { registerGateCommand, type GateCommandState } from "../src/commands/gate.ts";
import { simulateConfig } from "../src/config.ts";

function makeHarness() {
	const calls = {
		notifies: [] as string[],
		refreshStatus: 0,
		enabled: true,
		toolPolicies: [] as Array<{ tool: string; policy: string }>,
		guardToggles: [] as Array<{ id: string; on: boolean }>,
		profiles: [] as string[],
		reloads: 0,
	};
	const sessionConfig = simulateConfig(null, null);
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
		getSessionConfig: () => sessionConfig,
		revokeSessionByPrefix: () => ({ ok: true, message: "ok" }),
		clearSession: () => {},
		sessionSize: () => 0,
		retryState: () => ({ consecutiveBlocks: 0, halted: false }),
	};

	let handler: ((args: string, ctx: unknown) => Promise<void>) | undefined;
	const pi = {
		registerCommand: (_name: string, def: { handler: (args: string, ctx: unknown) => Promise<void> }) => {
			handler = def.handler;
		},
	};

	// Queue of matchers; each ui.select consumes one. Exhausted queue → "close" (last option).
	const picks: Array<(option: string) => boolean> = [];
	const ctx = {
		hasUI: true,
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
	const h = makeHarness();
	await h.run("off");
	assert.equal(h.calls.enabled, false);
	assert.equal(h.calls.refreshStatus, 1);
	await h.run("on");
	assert.equal(h.calls.enabled, true);
	assert.equal(h.calls.refreshStatus, 2);
});

test("/gate reload reloads and refreshes the footer", async () => {
	const h = makeHarness();
	await h.run("reload");
	assert.equal(h.calls.reloads, 1);
	assert.equal(h.calls.refreshStatus, 1);
});

test("panel: tool row cycles every tool on the row, stays open, refreshes status", async () => {
	const h = makeHarness();
	h.picks.push((o) => o.startsWith("bash=")); // row: bash=gate ssh_bash=gate → both cycle to deny
	h.picks.push((o) => o === "close");
	await h.run("");
	assert.deepEqual(h.calls.toolPolicies, [
		{ tool: "bash", policy: "deny" },
		{ tool: "ssh_bash", policy: "deny" },
	]);
	assert.equal(h.calls.refreshStatus, 1);
});

test("panel: guard row flips every guard on the row (incl. retry)", async () => {
	const h = makeHarness();
	h.picks.push((o) => o.includes("chain")); // row ●chain ●nested ○allowlist ●ssh → all flip
	h.picks.push((o) => o.includes("retry")); // row ●interactive ●git ●selfConfig ●retry → all flip
	h.picks.push((o) => o === "close");
	await h.run("");
	assert.deepEqual(h.calls.guardToggles, [
		{ id: "chain", on: false },
		{ id: "nested", on: false },
		{ id: "allowlist", on: true },
		{ id: "ssh", on: false },
		{ id: "interactive", on: false },
		{ id: "git", on: false },
		{ id: "selfConfig", on: false },
		{ id: "retry", on: false },
	]);
});

test("panel: master switch and posture cycle from one page", async () => {
	const h = makeHarness();
	h.picks.push((o) => o.startsWith("● ON"));
	h.picks.push((o) => o.startsWith("posture"));
	h.picks.push((o) => o === "close");
	await h.run("");
	assert.equal(h.calls.enabled, false);
	assert.deepEqual(h.calls.profiles, ["strict"]);
	assert.equal(h.calls.refreshStatus, 2);
});

test("panel: exhausted queue defaults to close without action", async () => {
	const h = makeHarness();
	await h.run("");
	assert.equal(h.calls.enabled, true);
	assert.deepEqual(h.calls.toolPolicies, []);
	assert.deepEqual(h.calls.profiles, []);
});
