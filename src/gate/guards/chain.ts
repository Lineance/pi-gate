import type { Guard, GuardContext, GuardTarget, GuardVerdict } from "../registry.ts";
import { formatChainViolations } from "../chain-guard.ts";
import { HINTS } from "../../reasons.ts";

/**
 * ChainGuard: the command must be exactly ONE simple command.
 * The AST verdict is precomputed by the pipeline (target.chain); this guard
 * turns it into a block/flag according to config mode.
 */
export class ChainGuard implements Guard {
	id = "chain";
	label = "ChainGuard";

	appliesTo(target: GuardTarget): boolean {
		return target.kind === "command";
	}

	check(target: GuardTarget, ctx: GuardContext): GuardVerdict {
		const cfg = ctx.config.guards.chain;
		if (!cfg.enabled) return { action: "pass" };
		if (target.kind !== "command" || !target.chain) return { action: "pass" };
		const chain = target.chain;
		if (chain.ok) return { action: "pass" };

		if (cfg.mode === "block") {
			return {
				action: "block",
				reason: {
					guard: this.id,
					title: this.label,
					violation: `not a single simple command — ${formatChainViolations(chain.violations)}`,
					hint: HINTS.oneCommandPerCall,
				},
			};
		}
		// downgrade mode: keep going, approval restricted to Allow Once.
		return { action: "flag", flags: { downgraded: true } };
	}
}
