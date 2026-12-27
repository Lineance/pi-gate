import type { ExtensionAPI, ExtensionCommandContext } from "@earendil-works/pi-coding-agent";
import { readPolicy } from "../policy/store.ts";
import type { StorePaths } from "../policy/store.ts";

export interface OpsGateCommandState {
	getConfig: () => import("../config.ts").OpsGateConfig;
	getHealth: () => { healthy: boolean; detail: string };
	reload: () => Promise<void>;
	getPaths: () => StorePaths | null;
	revokeSessionByPrefix: (prefix: string) => { ok: boolean; message: string };
	clearSession: () => void;
	sessionSize: () => number;
}

export function registerOpsGateCommand(pi: ExtensionAPI, state: OpsGateCommandState): void {
	pi.registerCommand("ops-gate", {
		description: "ops-gate status / reload / grants management",
		handler: async (args: string, ctx: ExtensionCommandContext) => {
			const sub = (args ?? "").trim().split(/\s+/)[0] ?? "";
			if (sub === "reload") {
				await state.reload();
				ctx.ui.notify("ops-gate: config reloaded", "info");
				return;
			}
			if (sub === "clear-session") {
				state.clearSession();
				ctx.ui.notify("ops-gate: session grants cleared", "info");
				return;
			}
			if (sub.startsWith("revoke")) {
				const prefix = args.trim().split(/\s+/)[1] ?? "";
				const result = state.revokeSessionByPrefix(prefix);
				ctx.ui.notify(`ops-gate: ${result.message}`, result.ok ? "info" : "warning");
				return;
			}
			await showStatus(ctx, state);
		},
	});
}

async function showStatus(ctx: ExtensionCommandContext, state: OpsGateCommandState): Promise<void> {
	if (!ctx.hasUI) {
		ctx.ui.notify("/ops-gate requires UI mode", "error");
		return;
	}
	const config = state.getConfig();
	const health = state.getHealth();
	const paths = state.getPaths();

	const lines: string[] = [];
	lines.push(`Health: ${health.healthy ? "OK" : `FAIL-CLOSED (${health.detail})`}`);
	lines.push(`Session grants: ${state.sessionSize()}`);
	if (paths) lines.push(`Policy store: ${paths.globalPath}${paths.projectPath ? `\nProject store: ${paths.projectPath}` : ""}`);

	lines.push("");
	lines.push("Tool routing (allow | gate | deny):");
	const entries = Object.entries(config.tools).sort(([a], [b]) => (a === "default" ? -1 : b === "default" ? 1 : a.localeCompare(b)));
	for (const [tool, policy] of entries) {
		const marker = policy === "deny" ? "✗" : policy === "gate" ? "?" : "✓";
		lines.push(`  ${marker} ${tool === "default" ? "(default)" : tool}: ${policy}`);
	}

	lines.push("");
	lines.push(`chainGuard: mode=${config.chainGuard.mode} pipes=${config.chainGuard.allowPipes ? "allow" : "block"}`);
	lines.push(`pathGuard: ${config.pathGuard.enabled ? "on" : "off"} (${config.pathGuard.destructive.length} destructive cmds)`);
	lines.push(`dangerGuard: ${config.dangerGuard.enabled ? "on" : "off"} deny=${config.dangerGuard.deny.length} confirm=${config.dangerGuard.confirm.length}`);
	lines.push(`sshGuard: ${config.sshGuard.enabled ? "on" : "off"}    promptRules: ${config.promptRules.enabled ? "on" : "off"}`);
	lines.push(`commandTools: ${config.commandTools.join(", ")}`);
	lines.push(`absolutePathTools: ${config.absolutePathTools.join(", ")}`);

	try {
		const paths2 = state.getPaths();
		if (paths2) {
			const global = await readPolicy(paths2.globalPath);
			lines.push("");
			lines.push(`Persistent grants: global=${global.grants.length}`);
		}
	} catch {
		lines.push("Persistent grants: (policy read failed)");
	}

	const action = await ctx.ui.select(lines.join("\n"), ["Close", "Reload config", "Clear session grants"]);
	if (action === "Reload config") {
		await state.reload();
		ctx.ui.notify("ops-gate: config reloaded", "info");
	} else if (action === "Clear session grants") {
		state.clearSession();
		ctx.ui.notify("ops-gate: session grants cleared", "info");
	}
}
