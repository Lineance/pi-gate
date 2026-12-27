import type { Guard, GuardContext, GuardTarget, GuardVerdict } from "../registry.ts";
import { globMatches, stripHostPrefix } from "../glob.ts";
import { isAbsolutePathArg, normalizePathArg } from "../../paths.ts";
import type { PathSection } from "../../config.ts";

function writeTargetsOfCommand(target: Extract<GuardTarget, { kind: "command" }>, pathCfg: PathSection): string[] {
	const targets: string[] = [];
	for (const seg of target.segments.segments) {
		if (!pathCfg.destructive.includes(seg.head)) continue;
		let operandsOnly = false;
		for (const arg of seg.args) {
			if (!operandsOnly && arg === "--") {
				operandsOnly = true;
				continue;
			}
			if (!operandsOnly && arg.startsWith("-")) continue;
			const stripped = stripHostPrefix(arg);
			if (isAbsolutePathArg(stripped)) targets.push(normalizePathArg(stripped));
		}
	}
	for (const r of target.segments.redirectTargets) {
		const stripped = stripHostPrefix(r);
		if (isAbsolutePathArg(stripped)) targets.push(normalizePathArg(stripped));
	}
	return targets;
}

/**
 * WriteScopeGuard: write-radius whitelist. When enabled, every write target
 * (destructive command operands + `>`/`>>` redirect destinations + remote
 * write-tool paths) must match a configured scope glob. Enabled with empty
 * scopes = write lockdown. Off by default.
 */
export class WriteScopeGuard implements Guard {
	id = "writeScope";
	label = "WriteScopeGuard";

	appliesTo(target: GuardTarget): boolean {
		return true;
	}

	check(target: GuardTarget, ctx: GuardContext): GuardVerdict {
		const cfg = ctx.config.guards.writeScope;
		if (!cfg.enabled) return { action: "pass" };

		let targets: string[] = [];
		if (target.kind === "command") {
			targets = writeTargetsOfCommand(target, ctx.config.guards.path);
		} else {
			const p = target.input.path;
			if (typeof p === "string") {
				const stripped = stripHostPrefix(p);
				if (isAbsolutePathArg(stripped)) targets.push(normalizePathArg(stripped));
			}
		}

		for (const t of targets) {
			if (!globMatches(t, cfg.scopes)) {
				return {
					action: "block",
					reason: {
						guard: this.id,
					title: this.label,
						violation: `\`${t}\` is outside the write scopes`,
						scope: cfg.scopes.length > 0 ? cfg.scopes.join(", ") : "nothing (write lockdown)",
						hint: "Keep writes inside the project write scopes.",
					},
				};
			}
		}
		return { action: "pass" };
	}
}
