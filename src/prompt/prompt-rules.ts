import type { GateConfig } from "../config.ts";

/**
 * Prompt rules are BOUND to guard state (audit request): each enabled guard
 * contributes its fragment; disabled guards contribute nothing. A custom
 * `promptRules.text` overrides the whole composition; `mode: "off"` disables
 * injection entirely.
 */
export function composePromptRules(config: GateConfig): string | null {
	if (config.promptRules.mode === "off") return null;
	const custom = config.promptRules.text?.trim();
	if (custom) return `[gate policy]\n${custom}`;

	const g = config.guards;
	const fragments: string[] = [];

	if (g.chain.enabled && g.chain.mode !== "off") {
		fragments.push("Run one command per tool call. No chaining, substitution, subshells, control flow, or heredocs.");
	}
	if (g.nested.enabled) {
		fragments.push("Never hide commands inside bash -c or interpreter one-liners.");
	}
	if (g.allowlist.enabled) {
		fragments.push("Only commands in the project allowlist are permitted.");
	}
	if (g.ssh.enabled) {
		fragments.push("Remote work goes through the ssh_* tools with an explicit host.");
		fragments.push("Never call ssh or scp inside local bash for remote execution.");
	}
	if (g.path.enabled) {
		fragments.push("Use absolute paths for destructive commands. Never ./ ../ $VAR or bare globs.");
	}
	if (g.secrets.enabled) {
		fragments.push("Never read, move, or copy credential files. Ask the user.");
	}
	if (g.writeScope.enabled) {
		fragments.push("Keep every write inside the project write scopes.");
	}
	if (g.interactive.enabled) {
		fragments.push("Use non-interactive flags only. Interactive programs are denied.");
	}
	if (g.danger.enabled) {
		fragments.push("Dangerous operations will ask for confirmation; do not bypass them.");
	}
	if (g.git.enabled) {
		fragments.push("Never force-push, rewrite history, or touch protected branches.");
	}
	if (g.selfConfig.enabled) {
		fragments.push("Policy files are protected; propose changes via the gate_policy tool only.");
	}

	if (fragments.length === 0) return null;
	return [`[gate policy]`, ...fragments.map((f, i) => `${i + 1}. ${f}`)].join("\n");
}

/** Status-panel helper: which agent-visible rules are currently injected. */
export function injectedRuleCount(config: GateConfig): number {
	const text = composePromptRules(config);
	if (!text) return 0;
	return Math.max(0, text.split("\n").length - 1);
}
