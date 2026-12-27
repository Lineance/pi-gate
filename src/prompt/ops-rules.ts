import type { OpsGateConfig } from "../config.ts";

export const BUILTIN_OPS_RULES = `[ops-gate policy]
1. Run one command per tool call. No chaining, substitution, subshells, control flow, or heredocs.
2. Pipes are allowed, but every pipeline segment is still inspected.
3. Use absolute paths for destructive commands. Never ./ ../ $VAR or bare globs.
4. Remote work goes through the ssh_* tools with an explicit host.
5. Never call ssh or scp inside local bash for remote execution.
6. If a command is rejected, do not retry variants. Stop and report to the user.`;

export function buildOpsRules(config: OpsGateConfig): string | null {
	if (!config.promptRules.enabled) return null;
	const custom = config.promptRules.text?.trim();
	if (custom) return `[ops-gate policy]\n${custom}`;
	return BUILTIN_OPS_RULES;
}
