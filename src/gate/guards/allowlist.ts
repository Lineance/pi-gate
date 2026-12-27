import type { AllowlistRule } from "../../config.ts";
import type { Guard, GuardContext, GuardTarget, GuardVerdict } from "../registry.ts";
import { globMatches, globToRegExp } from "../glob.ts";
import type { CommandSegment } from "../segments.ts";
import { isAbsolutePathArg, normalizePathArg } from "../../paths.ts";

export interface AllowlistMiss {
	segment: string;
	dimension: "head" | "sub" | "paths" | "targets" | "redirect" | "wrapped" | "unknown-command";
}

export interface AllowlistVerdict {
	ok: boolean;
	miss?: AllowlistMiss;
	/** Human summary of everything the project allowlist permits. */
	scopeSummary: string;
}

function firstToken(args: string[]): string | null {
	for (const a of args) {
		if (a === "--") return null;
		return a;
	}
	return null;
}

function ruleMatches(rule: AllowlistRule, seg: CommandSegment, target: { target?: string; redirect: boolean }): boolean {
	if (rule.redirect === false || rule.redirect === undefined) {
		if (target.redirect) return false;
	}
	if (rule.subs !== undefined) {
		// `subs` matches the FIRST token after the head — a subcommand
		// (`logs`) or a primary flag (`-h`), e.g. { head: "df", subs: ["-h"] }.
		const tok = firstToken(seg.args);
		if (tok === null || !rule.subs.includes(tok)) return false;
	}
	if (rule.paths !== undefined) {
		const pathArgs = seg.args.filter((a) => isAbsolutePathArg(a)).map((a) => normalizePathArg(a));
		for (const p of pathArgs) {
			if (!globMatches(p, rule.paths)) return false;
		}
	}
	if (rule.targets !== undefined) {
		const t = target.target ?? "";
		if (!t || !globMatches(t, rule.targets)) return false;
	}
	return true;
}

function scopeSummary(rules: AllowlistRule[], toolName: string): string {
	const perTool = rules.filter((r) => r.tools.includes(toolName));
	if (perTool.length === 0) return "nothing (empty allowlist)";
	return perTool
		.map((r) => {
			const head = r.head;
			const subs = r.subs && r.subs.length > 0 ? ` (${r.subs.join("/")})` : "";
			const via = r.tools.length === 1 ? `@${r.tools[0]}` : "";
			return `${head}${subs}${via}`;
		})
		.join(", ");
}

/**
 * AllowlistGuard: strict scope layer, off by default. When enabled, every
 * command segment must match a structured rule; a miss is a hard block with
 * the complete scope declaration. Grants cannot extend the scope — the hit
 * still flows through the rest of the chain and the approval flow.
 */
export class AllowlistGuard implements Guard {
	id = "allowlist";
	label = "AllowlistGuard";

	appliesTo(target: GuardTarget): boolean {
		return target.kind === "command";
	}

	check(target: GuardTarget, ctx: GuardContext): GuardVerdict {
		if (target.kind !== "command") return { action: "pass" };
		const cfg = ctx.config.guards.allowlist;
		if (!cfg.enabled) return { action: "pass" };

		const scope = scopeSummary(cfg.allow, target.toolName);

		if (!cfg.allowWrapped) {
			const wrapped = target.segments.segments.find((s) => s.wrapped === true);
			if (wrapped) {
				return {
					action: "block",
					reason: {
						guard: this.id,
					title: this.label,
						violation: `wrapped command (\`${wrapped.head} …\`) — wrappers are not allowed`,
						scope,
						hint: "Run the underlying command directly.",
					},
				};
			}
		}

		for (const seg of target.segments.segments) {
			const candidates = cfg.allow.filter((r) => r.tools.includes(target.toolName) && r.head === seg.head);
			const rule = candidates.find((r) => ruleMatches(r, seg, { target: target.target, redirect: target.segments.redirect }));
			if (rule) continue;

			let dimension: AllowlistMiss["dimension"] = "unknown-command";
			if (candidates.length > 0) {
				const withPaths = candidates.some((r) => r.paths !== undefined);
				const withTargets = candidates.some((r) => r.targets !== undefined);
				const subsOk = candidates.some((r) => {
					if (r.subs === undefined) return true;
					const tok = firstToken(seg.args);
					return tok !== null && r.subs.includes(tok);
				});
				if (!subsOk) dimension = "sub";
				else if (target.segments.redirect && candidates.every((r) => r.redirect !== true)) dimension = "redirect";
				else if (withTargets && !globMatches(target.target ?? "", candidates.flatMap((r) => r.targets ?? []))) dimension = "targets";
				else if (withPaths) dimension = "paths";
			}

			return {
				action: "block",
				reason: {
					guard: this.id,
					title: this.label,
					violation: `\`${[seg.head, ...seg.args].join(" ")}\` is not allowlisted for ${target.toolName} (${dimension})`,
					scope,
					hint: "If this command is genuinely required, ask the user to update the project allowlist.",
				},
			};
		}
		return { action: "pass" };
	}
}

/** Exported for tests: compile-time sanity that rule globs are valid. */
export function validateAllowlistRuleGlobs(rule: AllowlistRule): void {
	for (const g of rule.paths ?? []) globToRegExp(g);
	for (const g of rule.targets ?? []) globToRegExp(g);
}
