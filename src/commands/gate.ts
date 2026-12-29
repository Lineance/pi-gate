import type { ExtensionAPI, ExtensionCommandContext } from "@earendil-works/pi-coding-agent";
import type { GateConfig, GateProfile, ToolPolicy } from "../config.ts";

export interface GateCommandState {
	getHealth: () => { healthy: boolean; detail: string };
	isEnabled: () => boolean;
	setEnabled: (on: boolean) => void;
	/** Footer item follows every mutation (active / off / FAIL-CLOSED). */
	refreshStatus: (ui: ExtensionCommandContext["ui"]) => void;
	setToolPolicy: (tool: string, policy: ToolPolicy) => { ok: boolean; message: string };
	toggleGuard: (id: string, on: boolean) => { ok: boolean; message: string };
	setProfile: (profile: GateProfile) => { ok: boolean; message: string };
	reload: () => Promise<void>;
	getSessionConfig: () => GateConfig;
	revokeSessionByPrefix: (prefix: string) => { ok: boolean; message: string };
	clearSession: () => void;
	sessionSize: () => number;
	retryState: () => { consecutiveBlocks: number; halted: boolean };
}

/** Packed rows: selecting a row acts on every item on it. */
const TOOL_ROWS: string[][] = [
	["bash", "ssh_bash"],
	["ssh_write", "ssh_edit", "write", "edit"],
	["default"],
];
const GUARD_ROWS: string[][] = [
	["chain", "nested", "allowlist", "ssh"],
	["path", "danger", "secrets", "writeScope"],
	["interactive", "git", "selfConfig", "retry"],
];

const POSTURES: GateProfile[] = ["standard", "strict", "paranoid"];
const TOOL_CYCLE: ToolPolicy[] = ["allow", "gate", "deny"];

const nextPolicy = (p: ToolPolicy): ToolPolicy => TOOL_CYCLE[(TOOL_CYCLE.indexOf(p) + 1) % TOOL_CYCLE.length];

/**
 * /gate — one compact panel. Rows pack several items; selecting a row cycles
 * every tool on it (allow→gate→deny) or flips every guard on it (●on ○off).
 * Session scope; footer status follows; Close/Esc exits.
 */
async function controlPanel(ctx: ExtensionCommandContext, state: GateCommandState): Promise<void> {
	if (!ctx.hasUI) {
		ctx.ui.notify("/gate requires UI mode", "error");
		return;
	}
	for (;;) {
		const config = state.getSessionConfig();
		const health = state.getHealth();
		const retry = state.retryState();
		const dot = (on: boolean): string => (on ? "●" : "○");
		const guardOn = (key: string): boolean =>
			key === "retry" ? config.retryGuard.enabled : (config.guards as Record<string, { enabled?: boolean }>)[key]?.enabled !== false;

		const header = [
			`gate ${dot(state.isEnabled())} · ${config.profile} · grants ${state.sessionSize()} · blocks ${retry.consecutiveBlocks}${retry.halted ? " HALTED" : ""}`,
			...(health.healthy ? [] : [`FAIL-CLOSED: ${health.detail}`]),
			"pick a row: tools cycle · guards flip · esc close",
		].join("\n");

		const options: string[] = [];
		const actions: Array<() => void | Promise<void>> = [];

		options.push(state.isEnabled() ? "● ON → ○ OFF" : "○ OFF → ● ON");
		actions.push(() => state.setEnabled(!state.isEnabled()));

		const postureNext = POSTURES[(POSTURES.indexOf(config.profile) + 1) % POSTURES.length];
		options.push(`posture ${config.profile} → ${postureNext}`);
		actions.push(() => state.setProfile(postureNext));

		for (const row of TOOL_ROWS) {
			options.push(row.map((t) => `${t}=${config.tools[t] ?? "allow"}`).join(" "));
			actions.push(() => {
				for (const tool of row) {
					const result = state.setToolPolicy(tool, nextPolicy(config.tools[tool] ?? "allow"));
					if (!result.ok) ctx.ui.notify(result.message, "warning");
				}
			});
		}

		for (const row of GUARD_ROWS) {
			options.push(row.map((k) => `${dot(guardOn(k))}${k}`).join(" "));
			actions.push(() => {
				for (const key of row) {
					const result = state.toggleGuard(key, !guardOn(key));
					if (!result.ok) ctx.ui.notify(result.message, "warning");
				}
			});
		}

		options.push("reload");
		actions.push(async () => {
			await state.reload();
			ctx.ui.notify("gate: config reloaded (toggles kept)", "info");
		});

		options.push(`clear grants`);
		actions.push(() => {
			state.clearSession();
			ctx.ui.notify("gate: session grants cleared", "info");
		});

		options.push("close");
		actions.push(() => {});

		const pick = await ctx.ui.select(header, options);
		if (pick === undefined || pick === "close") return;
		const idx = options.indexOf(pick);
		if (idx >= 0) await actions[idx]();
		state.refreshStatus(ctx.ui);
	}
}

export function registerGateCommand(pi: ExtensionAPI, state: GateCommandState): void {
	pi.registerCommand("gate", {
		description: "gate — interactive panel; /gate on|off|reload|clear-session|revoke <prefix>",
		handler: async (args: string, ctx: ExtensionCommandContext) => {
			const sub = (args ?? "").trim().split(/\s+/)[0] ?? "";
			if (sub === "on" || sub === "off") {
				state.setEnabled(sub === "on");
				state.refreshStatus(ctx.ui);
				ctx.ui.notify(
					sub === "on" ? "gate: ON — guards and approvals active" : "gate: OFF — all tools pass through untouched",
					"info",
				);
				return;
			}
			if (sub === "reload") {
				await state.reload();
				state.refreshStatus(ctx.ui);
				ctx.ui.notify("gate: config reloaded (session toggles kept)", "info");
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
			await controlPanel(ctx, state);
		},
	});
}
