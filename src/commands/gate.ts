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

/** Packed visual rows for the TUI panel: one selectable token per tool/guard. */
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

// ---------- panel model (pure, unit-tested without pi-tui) ----------

export interface PanelToken {
	text: string;
	apply: () => void | Promise<void>;
}

/** The one-line state header above the grid. */
export function buildHeader(state: GateCommandState): string[] {
	const config = state.getSessionConfig();
	const retry = state.retryState();
	const dot = (on: boolean): string => (on ? "●" : "○");
	const lines = [
		`gate ${dot(state.isEnabled())} · ${config.profile} · grants ${state.sessionSize()} · blocks ${retry.consecutiveBlocks}${retry.halted ? " HALTED" : ""}`,
	];
	const health = state.getHealth();
	if (!health.healthy) lines.push(`FAIL-CLOSED: ${health.detail}`);
	return lines;
}

/**
 * The token grid: tools show `name=policy` (Enter cycles that tool),
 * guards show ●/○ (Enter flips that guard), plus master/posture/action rows.
 */
export function buildPanelRows(
	state: GateCommandState,
	hooks: { onFail: (message: string) => void; onReloaded: () => void },
): PanelToken[][] {
	const config = state.getSessionConfig();
	const dot = (on: boolean): string => (on ? "●" : "○");
	const guardOn = (key: string): boolean =>
		key === "retry" ? config.retryGuard.enabled : (config.guards as Record<string, { enabled?: boolean }>)[key]?.enabled !== false;
	const wrap = (result: { ok: boolean; message: string }): void => {
		if (!result.ok) onFail(result.message);
	};

	const rows: PanelToken[][] = [];

	rows.push([
		state.isEnabled()
			? { text: "● ON → ○ OFF", apply: () => state.setEnabled(false) }
			: { text: "○ OFF → ● ON", apply: () => state.setEnabled(true) },
	]);

	const postureNext = POSTURES[(POSTURES.indexOf(config.profile) + 1) % POSTURES.length];
	rows.push([{ text: `posture ${config.profile} → ${postureNext}`, apply: () => wrap(state.setProfile(postureNext)) }]);

	for (const row of TOOL_ROWS) {
		rows.push(
			row.map((tool) => ({
				text: `${tool}=${config.tools[tool] ?? "allow"}`,
				apply: () => wrap(state.setToolPolicy(tool, nextPolicy(config.tools[tool] ?? "allow"))),
			})),
		);
	}

	for (const row of GUARD_ROWS) {
		rows.push(
			row.map((key) => ({
				text: `${dot(guardOn(key))}${key}`,
				apply: () => wrap(state.toggleGuard(key, !guardOn(key))),
			})),
		);
	}

	rows.push([
		{
			text: "reload",
			apply: async () => {
				await state.reload();
				hooks.onReloaded();
			},
		},
		{ text: "clear grants", apply: () => state.clearSession() },
		{ text: "close", apply: () => {} },
	]);

	return rows;
}

// ---------- custom TUI component ----------

export interface PanelDeps {
	tui: { requestRender(): void };
	theme: { fg(token: string, text: string): string; bold(text: string): string; dim(text: string): string };
	keybindings: { matches(data: string, id: string): boolean };
	keys: { matchesKey(data: string, keyId: string): boolean };
	truncate: (line: string, width: number) => string;
	done: () => void;
	getRows: () => PanelToken[][];
	getHeader: () => string[];
	onApply: () => void;
}

/**
 * Grid panel: ←→ move within a row (wrapping to the next/previous row),
 * ↑↓ change rows, Enter applies the highlighted token, Esc closes.
 */
export function createPanelComponent(deps: PanelDeps) {
	let row = 0;
	let col = 0;
	let cache: { width: number; lines: string[] } | undefined;
	const invalidate = (): void => {
		cache = undefined;
	};

	return {
		invalidate,
		render(width: number): string[] {
			if (cache && cache.width === width) return cache.lines;
			const rows = deps.getRows();
			row = Math.max(0, Math.min(row, rows.length - 1));
			col = Math.max(0, Math.min(col, rows[row].length - 1));
			const lines: string[] = [...deps.getHeader()];
			rows.forEach((tokens, r) => {
				const line = tokens
					.map((token, i) =>
						r === row && i === col
							? deps.theme.fg("accent", deps.theme.bold(`▸${token.text}◂`))
							: ` ${token.text} `,
					)
					.join(" ");
				lines.push(deps.truncate(line, width));
			});
			lines.push(deps.truncate(deps.theme.dim("←→ item ↑↓ row enter apply esc close"), width));
			cache = { width, lines };
			return lines;
		},
		handleInput(data: string): void {
			const rows = deps.getRows();
			row = Math.max(0, Math.min(row, rows.length - 1));
			col = Math.max(0, Math.min(col, rows[row].length - 1));
			let handled = false;
			if (deps.keys.matchesKey(data, "left")) {
				if (col > 0) col--;
				else if (row > 0) {
					row--;
					col = rows[row].length - 1;
				}
				handled = true;
			} else if (deps.keys.matchesKey(data, "right")) {
				if (col < rows[row].length - 1) col++;
				else if (row < rows.length - 1) {
					row++;
					col = 0;
				}
				handled = true;
			} else if (deps.keys.matchesKey(data, "up")) {
				row = Math.max(0, row - 1);
				col = Math.max(0, Math.min(col, rows[row].length - 1));
				handled = true;
			} else if (deps.keys.matchesKey(data, "down")) {
				row = Math.min(rows.length - 1, row + 1);
				col = Math.max(0, Math.min(col, rows[row].length - 1));
				handled = true;
			} else if (deps.keybindings.matches(data, "tui.select.confirm")) {
				const token = rows[row][col];
				void Promise.resolve(token.apply())
					.catch(() => {})
					.then(() => deps.onApply());
				invalidate();
				deps.tui.requestRender();
				return;
			} else if (deps.keybindings.matches(data, "tui.select.cancel")) {
				deps.done();
				return;
			} else {
				return;
			}
			if (handled) {
				invalidate();
				deps.tui.requestRender();
			}
		},
	};
}

// ---------- pi-tui lazy loader (virtual module; undefined outside the pi host) ----------

interface PiTuiKeys {
	matchesKey: (data: string, keyId: string) => boolean;
	truncate: (line: string, width: number) => string;
}

let piTuiPromise: Promise<PiTuiKeys | undefined> | undefined;

function loadPiTui(): Promise<PiTuiKeys | undefined> {
	piTuiPromise ??= import("@earendil-works/pi-tui")
		.then((m) => ({
			matchesKey: (data: string, keyId: string) => m.matchesKey(data, keyId as Parameters<typeof m.matchesKey>[1]),
			truncate: (line: string, width: number) => m.truncateToWidth(line, width),
		}))
		.catch(() => undefined);
	return piTuiPromise;
}

// ---------- entrypoints ----------

/** Interactive TUI: the custom grid panel. */
async function customPanel(ctx: ExtensionCommandContext, state: GateCommandState): Promise<void> {
	const keys = await loadPiTui();
	if (!keys) return selectPanel(ctx, state);
	const notifyFail = (message: string): void => {
		if (message) ctx.ui.notify(message, "warning");
	};
	const hooks = {
		onFail: notifyFail,
		onReloaded: () => ctx.ui.notify("gate: config reloaded (toggles kept)", "info"),
	};
	await ctx.ui.custom<void>(
		(tui, theme, keybindings, done) =>
			createPanelComponent({
				tui,
				theme: theme as unknown as PanelDeps["theme"],
				keybindings: keybindings as unknown as PanelDeps["keybindings"],
				keys,
				truncate: keys.truncate,
				done: () => done(undefined),
				getRows: () => buildPanelRows(state, hooks),
				getHeader: () => buildHeader(state),
				onApply: () => state.refreshStatus(ctx.ui),
			}),
		{ blocked: { kind: "question", message: "/gate" } },
	);
}

/** Non-TUI fallback (RPC mode): granular one-item-per-line select loop. */
async function selectPanel(ctx: ExtensionCommandContext, state: GateCommandState): Promise<void> {
	for (;;) {
		const config = state.getSessionConfig();
		const options: string[] = [];
		const actions: Array<() => void | Promise<void>> = [];

		options.push(state.isEnabled() ? "gate: ON → OFF" : "gate: OFF → ON");
		actions.push(() => state.setEnabled(!state.isEnabled()));

		const postureNext = POSTURES[(POSTURES.indexOf(config.profile) + 1) % POSTURES.length];
		options.push(`posture ${config.profile} → ${postureNext}`);
		actions.push(() => state.setProfile(postureNext));

		for (const tool of Object.keys(config.tools)) {
			const policy = config.tools[tool] ?? "allow";
			options.push(`tool ${tool}: ${policy} → ${nextPolicy(policy)}`);
			actions.push(() => state.setToolPolicy(tool, nextPolicy(policy)));
		}

		const guardKeys = [...GUARD_ROWS.flat()];
		for (const key of guardKeys) {
			const on = key === "retry" ? config.retryGuard.enabled : (config.guards as Record<string, { enabled?: boolean }>)[key]?.enabled !== false;
			options.push(`guard ${key}: ${on ? "on → off" : "off → on"}`);
			actions.push(() => state.toggleGuard(key, !on));
		}

		options.push("reload");
		actions.push(async () => {
			await state.reload();
			ctx.ui.notify("gate: config reloaded (toggles kept)", "info");
		});
		options.push("clear grants");
		actions.push(() => {
			state.clearSession();
			ctx.ui.notify("gate: session grants cleared", "info");
		});
		options.push("close");
		actions.push(() => {});

		const pick = await ctx.ui.select(buildHeader(state).join("\n"), options);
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
				ctx.ui.notify("gate: config reloaded (toggles kept)", "info");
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
			if (ctx.mode === "tui") {
				await customPanel(ctx, state);
			} else {
				await selectPanel(ctx, state);
			}
		},
	});
}
