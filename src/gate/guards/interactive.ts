import type { Guard, GuardContext, GuardTarget, GuardVerdict } from "../registry.ts";

/**
 * InteractiveGuard: commands that open an interactive UI hang a
 * non-interactive bash call until timeout, wasting a whole turn.
 *
 * - heads: always block (vim/top/less/ftp…) — use cat / non-interactive flags.
 * - replHeads: block only when invoked with zero args (bare REPL);
 *   `python script.py`, `mysql -e "..."` pass.
 */
export class InteractiveGuard implements Guard {
	id = "interactive";
	label = "InteractiveGuard";

	appliesTo(target: GuardTarget): boolean {
		return target.kind === "command";
	}

	check(target: GuardTarget, ctx: GuardContext): GuardVerdict {
		if (target.kind !== "command") return { action: "pass" };
		const cfg = ctx.config.guards.interactive;
		if (!cfg.enabled) return { action: "pass" };

		for (const seg of target.segments.segments) {
			if (cfg.heads.includes(seg.head)) {
				return {
					action: "block",
					reason: {
						guard: this.id,
					title: this.label,
						violation: `\`${seg.head}\` opens an interactive session`,
						hint: `Use non-interactive alternatives (cat, top -bn1, mysql -e).`,
					},
				};
			}
			if (cfg.replHeads.includes(seg.head) && seg.args.length === 0) {
				return {
					action: "block",
					reason: {
						guard: this.id,
					title: this.label,
						violation: `\`${seg.head}\` with no arguments opens a REPL`,
						hint: "Pass a script/flags, e.g. `mysql -e \"...\"` or `python script.py`.",
					},
				};
			}
		}
		return { action: "pass" };
	}
}
