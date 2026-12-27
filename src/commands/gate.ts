import type { ExtensionAPI, ExtensionCommandContext } from "@earendil-works/pi-coding-agent";
import { readPolicyMigrated } from "../policy/store.ts";
import type { StorePaths } from "../policy/store.ts";
import type { GateConfig } from "../config.ts";

export interface GuardRow {
	id: string;
	enabled: boolean;
	detail: string;
}

export interface GateCommandState {
	getConfig: () => GateConfig;
	getHealth: () => { healthy: boolean; detail: string };
	isEnabled: () => boolean;
	setEnabled: (on: boolean) => void;
	reload: () => Promise<void>;
	getPaths: () => StorePaths | null;
	getGlobalConfigFile: () => string;
	revokeSessionByPrefix: (prefix: string) => { ok: boolean; message: string };
	clearSession: () => void;
	sessionSize: () => number;
	retryState: () => { consecutiveBlocks: number; halted: boolean };
	getSessionConfig: () => import("../config.ts").GateConfig;
	getRulebooks: () => Array<{ name: string; file: string; sha: string; rules: number }>;
	toggleGuard: (id: string, on: boolean) => { ok: boolean; message: string };
	setProfile: (profile: "standard" | "strict" | "paranoid") => { ok: boolean; message: string };
}

export function registerGateCommand(pi: ExtensionAPI, state: GateCommandState): void {
	pi.registerCommand("gate", {
		description: "gate on|off / guards page / status / reload / grants",
		handler: async (args: string, ctx: ExtensionCommandContext) => {
			const sub = (args ?? "").trim().split(/\s+/)[0] ?? "";
			if (sub === "on" || sub === "off") {
				state.setEnabled(sub === "on");
				ctx.ui.notify(
					sub === "on" ? "gate: ON — guards and approvals active" : "gate: OFF — all tools pass through untouched",
					"info",
				);
				return;
			}
			if (sub === "guards") {
				await guardsPage(ctx, state);
				return;
			}
			if (sub === "reload") {
				await state.reload();
				ctx.ui.notify("gate: config reloaded", "info");
				return;
			}
			if (sub === "clear-session") {
				state.clearSession();
				ctx.ui.notify("gate: session grants cleared", "info");
				return;
			}
			if (sub.startsWith("revoke")) {
				const prefix = args.trim().split(/\s+/)[1] ?? "";
				const result = state.revokeSessionByPrefix(prefix);
				ctx.ui.notify(`gate: ${result.message}`, result.ok ? "info" : "warning");
				return;
			}
			await showStatus(ctx, state);
		},
	});
}

function guardLine(name: string, enabled: boolean, detail: string): string {
	return `  ${enabled ? "✓" : "○"} ${name}: ${detail}`;
}

async function showStatus(ctx: ExtensionCommandContext, state: GateCommandState): Promise<void> {
	if (!ctx.hasUI) {
		ctx.ui.notify("/gate requires UI mode", "error");
		return;
	}
	const config = state.getConfig();
	const health = state.getHealth();
	const paths = state.getPaths();
	const retry = state.retryState();

	const lines: string[] = [];
	lines.push(`Switch: ${state.isEnabled() ? "ON" : "OFF (pass-through)"} — /gate on|off toggles`);
	lines.push(`Health: ${health.healthy ? "OK" : `FAIL-CLOSED (${health.detail})`}`);
	lines.push(`Profile: ${config.profile}`);
	lines.push(`Retry: ${retry.consecutiveBlocks} consecutive blocks${retry.halted ? " — HALTED" : ""}`);
	lines.push(`Session grants: ${state.sessionSize()}`);
	if (paths) {
		lines.push(`Config (global layer): ${state.getGlobalConfigFile()}`);
		lines.push(`Grants: ${paths.globalPath}\n        ${paths.projectPath}`);
	}

	lines.push("");
	lines.push("Tool routing (allow | gate | deny):");
	const entries = Object.entries(config.tools).sort(([a], [b]) => (a === "default" ? -1 : b === "default" ? 1 : a.localeCompare(b)));
	for (const [tool, policy] of entries) {
		const marker = policy === "deny" ? "✗" : policy === "gate" ? "?" : "✓";
		const level = config.approval.levels[tool] ?? config.approval.levels.default;
		lines.push(`  ${marker} ${tool === "default" ? "(default)" : tool}: ${policy} / level ${level}`);
	}

	lines.push("");
	lines.push("Guards (order = execution order):");
	const g = config.guards;
	lines.push(guardLine("chain", g.chain.enabled, `mode=${g.chain.mode} pipes=${g.chain.allowPipes ? "allow" : "block"}`));
	lines.push(guardLine("nested", g.nested.enabled, `mode=${g.nested.mode} depth<=${g.nested.maxDepth}`));
	lines.push(guardLine("allowlist", g.allowlist.enabled, g.allowlist.enabled ? `${g.allowlist.allow.length} rules` : "off"));
	lines.push(guardLine("ssh", g.ssh.enabled, `transfer=${g.ssh.transfer} sshTools=${g.ssh.sshTools.join("/")}`));
	lines.push(guardLine("path", g.path.enabled, `${g.path.destructive.length} destructive cmds`));
	lines.push(guardLine("danger", g.danger.enabled, `deny=${g.danger.deny.length} confirm=${g.danger.confirm.length}`));
	lines.push(guardLine("secrets", g.secrets.enabled, `${g.secrets.patterns.length} patterns`));
	lines.push(guardLine("writeScope", g.writeScope.enabled, g.writeScope.enabled ? `${g.writeScope.scopes.length} scopes` : "off"));
	lines.push(guardLine("interactive", g.interactive.enabled, `${g.interactive.heads.length + g.interactive.replHeads.length} heads`));
	lines.push(guardLine("git", g.git.enabled, `protected=${g.git.protectedBranches.join("/")}`));
	lines.push(guardLine("selfConfig", g.selfConfig.enabled, "gate files are write-protected"));
	lines.push(guardLine("retry", config.retryGuard.enabled, `${config.retryGuard.maxConsecutiveBlocks} blocks → ${config.retryGuard.action}`));
	lines.push(`promptRules: ${config.promptRules.enabled ? "on" : "off (no system prompt changes)"}`);
	lines.push(`commandTools: ${config.commandTools.join(", ")}`);

	try {
		const p = state.getPaths();
		if (p) {
			const global = await readPolicyMigrated(p.globalPath, p.legacyGlobalPaths);
			lines.push("");
			lines.push(`Persistent grants: global=${global.grants.length}`);
		}
	} catch {
		lines.push("Persistent grants: (policy read failed)");
	}

	const action = await ctx.ui.select(lines.join("\n"), [
		"Close",
		state.isEnabled() ? "Turn OFF (pass-through)" : "Turn ON",
		"Reload config",
		"Clear session grants",
	]);
	if (action === "Turn OFF (pass-through)" || action === "Turn ON") {
		state.setEnabled(action === "Turn ON");
		ctx.ui.notify(`gate: ${state.isEnabled() ? "ON" : "OFF"}`, "info");
	} else if (action === "Reload config") {
		await state.reload();
		ctx.ui.notify("gate: config reloaded", "info");
	} else if (action === "Clear session grants") {
		state.clearSession();
		ctx.ui.notify("gate: session grants cleared", "info");
	}
}


// ---------- /gate guards: per-guard toggles + posture presets ----------

const GUARD_ORDER: Array<{ key: string; label: string }> = [
	{ key: "chain", label: "chain — single command per call" },
	{ key: "nested", label: "nested — unwrap / deny hidden payloads" },
	{ key: "allowlist", label: "allowlist — strict scope layer" },
	{ key: "ssh", label: "ssh — block direct ssh in local bash" },
	{ key: "path", label: "path — absolute paths for destructive cmds" },
	{ key: "danger", label: "danger — deny/confirm lists" },
	{ key: "secrets", label: "secrets — credential paths (hard)" },
	{ key: "writeScope", label: "writeScope — write radius whitelist" },
	{ key: "interactive", label: "interactive — no REPL/UI programs" },
	{ key: "git", label: "git — protected branches" },
	{ key: "selfConfig", label: "selfConfig — gate files write-protected (hard)" },
];

const GUARD_DETAILS: Record<string, (c: any) => string> = {
	chain: (c) => `mode=${c.mode}`,
	nested: (c) => `mode=${c.mode}`,
	allowlist: (c) => `${c.allow?.length ?? 0} rules`,
	ssh: (c) => `transfer=${c.transfer}`,
	path: (c) => "absolute paths",
	danger: (c) => `deny=${c.deny?.length ?? 0} confirm=${c.confirm?.length ?? 0}`,
	secrets: (c) => `${c.patterns?.length ?? 0} patterns`,
	writeScope: (c) => `${c.scopes?.length ?? 0} scopes`,
	interactive: (c) => "REPL/UI block",
	git: (c) => `protected=${c.protectedBranches?.join("/") ?? ""}`,
	selfConfig: (_c) => "always-on channel guard",
};

async function guardsPage(ctx: ExtensionCommandContext, state: GateCommandState): Promise<void> {
	if (!ctx.hasUI) {
		ctx.ui.notify("/gate guards requires UI mode", "error");
		return;
	}
	const sessionConfig = state.getSessionConfig();
	const effective: Record<string, boolean> = {};
	for (const { key } of GUARD_ORDER) {
		effective[key] = (sessionConfig.guards as any)[key]?.enabled !== false;
	}
	const rulebooks = state.getRulebooks();

	const lines: string[] = [];
	lines.push("Gate guards — session toggles (reload resets to config; persist via gate_policy)");
	lines.push(`Rulebooks loaded: ${rulebooks.length === 0 ? "none" : rulebooks.map((r) => `${r.name}(${r.rules}r)`).join(", ")}`);
	lines.push("");
	for (const { key, label } of GUARD_ORDER) {
		lines.push(`  ${effective[key] ? "[x]" : "[ ]"} ${key} — ${label} · ${GUARD_DETAILS[key]((sessionConfig.guards as any)[key])}`);
	}
	lines.push("");
	lines.push(`Effective profile: ${sessionConfig.profile}`);

	const action = await ctx.ui.select(lines.join("\n"), [
		"Toggle a guard…",
		"Preset: Daily (standard — cc-safety-net-like)",
		"Preset: Ops (strict + allowlist)",
		"Preset: Paranoid",
		"Close",
	]);

	if (action === "Toggle a guard…") {
		const options = GUARD_ORDER.map(({ key, label }) => `${effective[key] ? "[x]" : "[ ]"} ${key} — ${label}`);
		const pick = await ctx.ui.select("Toggle which guard? (session scope)", [...options, "Cancel"]);
		if (pick && pick !== "Cancel") {
			const key = pick.slice(4).split(" —")[0].trim();
			const result = state.toggleGuard(key, !effective[key]);
			ctx.ui.notify(`gate: ${result.message}`, result.ok ? "info" : "warning");
		}
		await guardsPage(ctx, state);
		return;
	}
	if (action === "Preset: Daily (standard — cc-safety-net-like)") {
		state.setProfile("standard");
		ctx.ui.notify("gate: Daily posture — standard profile", "info");
		await guardsPage(ctx, state);
		return;
	}
	if (action === "Preset: Ops (strict + allowlist)") {
		const result = state.setProfile("strict");
		if (rulebooks.length > 0) {
			state.toggleGuard("allowlist", true);
			ctx.ui.notify(`gate: Ops posture — strict + ${rulebooks.reduce((n, r) => n + r.rules, 0)} allowlist rules`, "info");
		} else {
			ctx.ui.notify(`gate: ${result.message}; allowlist NOT enabled (no rulebooks configured)`, "warning");
		}
		await guardsPage(ctx, state);
		return;
	}
	if (action === "Preset: Paranoid") {
		state.setProfile("paranoid");
		state.toggleGuard("allowlist", rulebooks.length > 0);
		ctx.ui.notify("gate: Paranoid posture", "info");
		await guardsPage(ctx, state);
		return;
	}
}
