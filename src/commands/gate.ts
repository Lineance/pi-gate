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

const GUARD_KEYS = [
	"chain", "nested", "allowlist", "ssh", "path", "danger",
	"secrets", "writeScope", "interactive", "git", "selfConfig",
] as const;

const POSTURES: GateProfile[] = ["standard", "strict", "paranoid"];
const TOOL_CYCLE: ToolPolicy[] = ["allow", "gate", "deny"];

const nextPolicy = (p: ToolPolicy): ToolPolicy => TOOL_CYCLE[(TOOL_CYCLE.indexOf(p) + 1) % TOOL_CYCLE.length];

/**
 * /gate — one interactive panel: master switch, posture, per-tool routing
 * (allow→gate→deny cycle), per-guard toggles, reload, grant reset. Every
 * change is session scope (persist via gate_policy) and refreshes the
 * footer status. Selecting Close (or Esc) exits.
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

		const headerLines = [
			`gate ${state.isEnabled() ? "ON" : "OFF"} · posture ${config.profile} · grants ${state.sessionSize()} · retry ${retry.consecutiveBlocks}${retry.halted ? " — HALTED" : ""}`,
			...(health.healthy ? [] : [`FAIL-CLOSED: ${health.detail}`]),
		];

		const options: string[] = [];
		const actions: Array<() => void | Promise<void>> = [];

		options.push(state.isEnabled() ? "gate: ON → turn OFF (pass-through)" : "gate: OFF → turn ON");
		actions.push(() => state.setEnabled(!state.isEnabled()));

		const postureNext = POSTURES[(POSTURES.indexOf(config.profile) + 1) % POSTURES.length];
		options.push(`posture: ${config.profile} → ${postureNext}`);
		actions.push(() => state.setProfile(postureNext));

		const tools = Object.entries(config.tools).sort(([a], [b]) =>
			a === "default" ? -1 : b === "default" ? 1 : a.localeCompare(b),
		);
		for (const [tool, policy] of tools) {
			const next = nextPolicy(policy);
			options.push(`tool ${tool === "default" ? "(default)" : tool}: ${policy} → ${next}`);
			actions.push(() => {
				const result = state.setToolPolicy(tool, next);
				if (!result.ok) ctx.ui.notify(result.message, "warning");
			});
		}

		for (const key of GUARD_KEYS) {
			const on = (config.guards as Record<string, { enabled?: boolean }>)[key]?.enabled !== false;
			options.push(`${on ? "✓" : "○"} guard ${key}: ${on ? "on → off" : "off → on"}`);
			actions.push(() => {
				const result = state.toggleGuard(key, !on);
				if (!result.ok) ctx.ui.notify(result.message, "warning");
			});
		}
		const retryOn = config.retryGuard.enabled;
		options.push(`${retryOn ? "✓" : "○"} guard retry: ${retryOn ? "on → off" : "off → on"}`);
		actions.push(() => {
			const result = state.toggleGuard("retry", !retryOn);
			if (!result.ok) ctx.ui.notify(result.message, "warning");
		});

		options.push("reload config");
		actions.push(async () => {
			await state.reload();
			ctx.ui.notify("gate: config reloaded (session toggles kept)", "info");
		});

		options.push(`clear session grants (${state.sessionSize()})`);
		actions.push(() => {
			state.clearSession();
			ctx.ui.notify("gate: session grants cleared", "info");
		});

		options.push("close");
		actions.push(() => {});

		const pick = await ctx.ui.select(headerLines.join("\n"), options);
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
