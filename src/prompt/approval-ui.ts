import type { ExtensionContext } from "@earendil-works/pi-coding-agent";
import type { ApprovalLevel } from "../config.ts";

export type ApprovalDecision = "allow_once" | "allow_session" | "allow_project" | "deny";

export interface ApprovalView {
	toolName: string;
	domain: string;
	target?: string;
	command?: string;
	inputPreview: string;
	patterns: string[];
	reusableUnsafe: boolean;
	level: ApprovalLevel;
	/** Render the command with pi's syntax highlighter (approvalUi.highlight, default on). */
	highlight?: boolean;
}

const OPT_ONCE = "1. Allow Once";
const OPT_SESSION = "2. Allow for this session";
const OPT_PROJECT = "3. Allow for this Project";
const OPT_DENY = "4. Deny";

type HighlightFn = (code: string, lang?: string) => string[];

let highlighterPromise: Promise<HighlightFn | undefined> | undefined;

/**
 * Load pi's bundled syntax highlighter (virtual module — resolved by the pi
 * host's jiti loader). Outside the host (unit tests, plain node) this resolves
 * undefined and the command renders plain.
 */
function loadHighlighter(): Promise<HighlightFn | undefined> {
	highlighterPromise ??= import("@earendil-works/pi-coding-agent")
		.then((m) => (typeof m.highlightCode === "function" ? (m.highlightCode as HighlightFn) : undefined))
		.catch(() => undefined);
	return highlighterPromise;
}

/** Pure: the prompt's Command line — ANSI-highlighted when a highlighter is available. */
export function commandLine(command: string, highlighter?: HighlightFn): string {
	if (!highlighter) return `Command: ${command}`;
	return `Command: ${highlighter(command, "bash").join("\n")}`;
}

/** Pure: prompt options for a level (reusableUnsafe caps to Once/Deny). */
export function optionsForLevel(level: ApprovalLevel, reusableUnsafe: boolean): string[] {
	if (reusableUnsafe) return [OPT_ONCE, OPT_DENY];
	switch (level) {
		case "once":
			return [OPT_ONCE, OPT_DENY];
		case "session":
			return [OPT_ONCE, OPT_SESSION, OPT_DENY];
		case "project":
			return [OPT_ONCE, OPT_SESSION, OPT_PROJECT, OPT_DENY];
		case "auto":
			return [OPT_ONCE, OPT_SESSION, OPT_DENY];
	}
}

function domainLabel(domain: string): string {
	if (domain === "ssh") return "SSH command";
	if (domain === "bash") return "Bash command";
	return "Tool call";
}

/**
 * Generalized approval prompt: command tools show target + command + reusable
 * patterns; plain tools show tool name + input preview. Options are capped by
 * the per-tool approval level.
 */
export async function promptApproval(ctx: ExtensionContext, view: ApprovalView): Promise<ApprovalDecision> {
	if (!ctx.hasUI) return "deny";

	const lines: string[] = [];
	const isCommand = view.domain === "ssh" || view.domain === "bash";
	lines.push(`${domainLabel(view.domain)} requires approval`);
	if (isCommand && view.target) lines.push(`Target: ${view.target}`);
	lines.push(`Tool: ${view.toolName}`);
	if (isCommand && view.command && view.highlight !== false) {
		lines.push(commandLine(view.command, await loadHighlighter()));
	} else {
		lines.push(`Command: ${view.command ?? view.inputPreview}`);
	}
	if (view.patterns.length > 0) {
		const shown = view.patterns.slice(0, 8).map((p) => `"${p}"`).join(", ");
		const extra = view.patterns.length > 8 ? `, +${view.patterns.length - 8} more` : "";
		lines.push(`Patterns to approve: ${shown}${extra}`);
	}
	if (view.reusableUnsafe) {
		lines.push("Note: reusable approvals are unavailable — Allow Once only.");
	}
	lines.push(`Approval level for ${view.toolName}: ${view.level}`);

	const selected = await ctx.ui.select(lines.join("\n"), optionsForLevel(view.level, view.reusableUnsafe));
	if (!selected) return "deny";
	if (selected === OPT_ONCE) return "allow_once";
	if (selected === OPT_SESSION) return "allow_session";
	if (selected === OPT_PROJECT) return "allow_project";
	return "deny";
}
