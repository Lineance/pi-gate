import type { ExtensionContext } from "@earendil-works/pi-coding-agent";
import type { ApprovalLevel } from "../config.ts";

export type ApprovalDecision = "allow_once" | "allow_session" | "allow_project" | "deny";

export interface ApprovalPromptResult {
	decision: ApprovalDecision;
	/** User's typed feedback when denying via "Deny — explain what's wrong". */
	feedback?: string;
}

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

const OPT_ONCE = "Allow Once";
const OPT_SESSION = "Allow for this session";
const OPT_PROJECT = "Allow for this Project";
const OPT_DENY_FEEDBACK = "Deny — explain what's wrong";
const OPT_DENY = "Deny";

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

/** Pure: prompt options for a level (reusableUnsafe caps grants to Once; deny options always include feedback). */
export function optionsForLevel(level: ApprovalLevel, reusableUnsafe: boolean): string[] {
	const denyTail = [OPT_DENY_FEEDBACK, OPT_DENY];
	if (reusableUnsafe) return [OPT_ONCE, ...denyTail];
	switch (level) {
		case "once":
			return [OPT_ONCE, ...denyTail];
		case "session":
			return [OPT_ONCE, OPT_SESSION, ...denyTail];
		case "project":
			return [OPT_ONCE, OPT_SESSION, OPT_PROJECT, ...denyTail];
		case "auto":
			return [OPT_ONCE, OPT_SESSION, ...denyTail];
	}
}

function numbered(options: string[]): string[] {
	return options.map((o, i) => `${i + 1}. ${o}`);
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
export async function promptApproval(ctx: ExtensionContext, view: ApprovalView): Promise<ApprovalPromptResult> {
	if (!ctx.hasUI) return { decision: "deny" };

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

	const options = optionsForLevel(view.level, view.reusableUnsafe);
	const selected = await ctx.ui.select(lines.join("\n"), numbered(options));
	if (!selected) return { decision: "deny" };
	const choice = options[numbered(options).indexOf(selected)] ?? OPT_DENY;
	if (choice === OPT_ONCE) return { decision: "allow_once" };
	if (choice === OPT_SESSION) return { decision: "allow_session" };
	if (choice === OPT_PROJECT) return { decision: "allow_project" };
	if (choice === OPT_DENY_FEEDBACK) {
		const raw = await ctx.ui.input(
			"What's the problem?",
			'Describe the issue — e.g. "don\'t touch main, use a feature branch"',
		);
		const feedback = raw?.trim();
		if (!feedback) return { decision: "deny" };
		// Hard cap: the text travels verbatim into the block reason and the audit log.
		return { decision: "deny", feedback: feedback.slice(0, 500) };
	}
	return { decision: "deny" };
}
