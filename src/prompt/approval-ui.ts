import type { ExtensionContext } from "@earendil-works/pi-coding-agent";
import type { ApprovalConfig } from "../config.ts";

export type ApprovalDecision = "allow_once" | "allow_session" | "allow_project" | "deny";

export interface ApprovalView {
	toolName: string;
	domain: string;
	target?: string;
	command?: string;
	inputPreview: string;
	patterns: string[];
	reusableUnsafe: boolean;
	scopes: ApprovalConfig["scopes"];
}

const OPT_ONCE = "1. Allow Once";
const OPT_SESSION = "2. Allow for this session";
const OPT_PROJECT = "3. Allow for this Project";
const OPT_DENY = "4. Deny";

function domainLabel(domain: string): string {
	if (domain === "ssh") return "SSH command";
	if (domain === "bash") return "Bash command";
	return `Tool call`;
}

/**
 * Generalized approval prompt: works for command tools (shows target + command +
 * reusable patterns) and plain tools (shows tool name + input preview).
 * Non-interactive contexts are rejected by the caller (fail-closed).
 */
export async function promptApproval(ctx: ExtensionContext, view: ApprovalView): Promise<ApprovalDecision> {
	if (!ctx.hasUI) return "deny";

	const lines: string[] = [];
	const isCommand = view.domain === "ssh" || view.domain === "bash";
	lines.push(`${domainLabel(view.domain)} requires approval`);
	if (isCommand && view.target) lines.push(`Target: ${view.target}`);
	lines.push(`Tool: ${view.toolName}`);
	lines.push(`Command: ${view.command ?? view.inputPreview}`);
	if (view.patterns.length > 0) {
		const shown = view.patterns.slice(0, 8).map((p) => `"${p}"`).join(", ");
		const extra = view.patterns.length > 8 ? `, +${view.patterns.length - 8} more` : "";
		lines.push(`Patterns to approve: ${shown}${extra}`);
	}
	if (view.reusableUnsafe) {
		lines.push("Note: reusable approvals are unavailable for this call — Allow Once only.");
	}

	const options: string[] = [OPT_ONCE];
	if (!view.reusableUnsafe) {
		if (view.scopes.includes("session")) options.push(OPT_SESSION);
		if (view.scopes.includes("project")) options.push(OPT_PROJECT);
	}
	options.push(OPT_DENY);

	const selected = await ctx.ui.select(lines.join("\n"), options);
	if (!selected) return "deny";
	if (selected === OPT_ONCE) return "allow_once";
	if (selected === OPT_SESSION) return "allow_session";
	if (selected === OPT_PROJECT) return "allow_project";
	return "deny";
}
