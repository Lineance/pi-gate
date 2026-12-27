import type { GuardReason } from "./gate/registry.ts";

function titleCase(id: string): string {
	return id
		.split(/[-_]/)
		.map((p) => (p ? p[0].toUpperCase() + p.slice(1) : p))
		.join("");
}

/**
 * Single-violation English block text. Every sentence <= 15 words.
 * Hard-boundary guards attach `scope`; the closing line always routes the
 * agent to the user instead of retrying variants.
 */
export function formatGuardReason(reason: GuardReason): string {
	const title = reason.title ?? titleCase(reason.guard);
	const lines: string[] = [];
	lines.push(`Blocked by Gate ${title}.`);
	lines.push(`Violation: ${reason.violation}.`);
	if (reason.scope) {
		lines.push(`Scope (complete, do not work around it): ${reason.scope}.`);
		lines.push("Grants and retries cannot extend this scope.");
	}
	lines.push(`Hint: ${reason.hint}`);
	if (!/report|ask the user/i.test(reason.hint)) {
		lines.push("If you cannot comply, stop and report to the user instead of retrying.");
	}
	return lines.join("\n");
}

/**
 * Aggregated multi-violation text: one numbered list, every guard's finding
 * visible at once so the agent fixes everything in a single retry.
 */
export function formatGuardReasons(reasons: GuardReason[]): string {
	if (reasons.length === 1) return formatGuardReason(reasons[0]);
	const lines: string[] = [`Blocked by Gate: ${reasons.length} violations.`];
	reasons.forEach((r, i) => {
		const title = r.title ?? titleCase(r.guard);
		let item = `${i + 1}. [${title}] ${r.violation}.`;
		if (r.scope) item += ` Scope: ${r.scope}.`;
		item += ` Hint: ${r.hint}`;
		lines.push(item);
	});
	lines.push("Fix all listed violations. If you cannot, stop and report to the user.");
	return lines.join("\n");
}

export const HINTS = {
	oneCommandPerCall: "Run one command per tool call.",
	useSshTools: (tools: string[]) => `Use the ${tools.join("/")} tool(s) for remote work.`,
	absolutePaths: (heads: string) => `Use absolute paths (${heads}).`,
	forbidden: "This command is forbidden by policy; do not retry.",
	runDirectly: "Run the command directly without a shell wrapper.",
	reportToUser: "Stop and report to the user.",
	askUserHowToProceed: "Do not retry variants. Ask the user how to proceed.",
};
