import type { Guard, GuardContext, GuardTarget, GuardVerdict } from "../registry.ts";
import { globMatches, stripHostPrefix } from "../glob.ts";
import { normalizePathArg } from "../../paths.ts";
import { globSync, realpathSync } from "node:fs";

function basename(p: string): string {
	const i = Math.max(p.lastIndexOf("/"), p.lastIndexOf("\\"));
	return i >= 0 ? p.slice(i + 1) : p;
}

function isSecretPath(p: string, patterns: string[]): boolean {
	// Windows backslash forms (cat "C:\\Users\\x\\.ssh\\config") must match
	// the same forward-slash globs.
	const normalized = normalizePathArg(p);
	return globMatches(normalized, patterns) || globMatches(basename(normalized), patterns);
}

/**
 * Shell globs hide credential paths from string matching: `cat .?nv` never
 * mentions `.env`, yet bash expands it to exactly that at runtime. Expand
 * glob-carrying args against the working directory WITHOUT executing
 * anything, and check every hit.
 */
function argIsOrPointsAtSecret(arg: string, patterns: string[], cwd: string): boolean {
	if (isSecretPath(arg, patterns)) return true;
	if (!/[*?[]/.test(arg)) return false;
	try {
		for (const hit of globSync(normalizePathArg(arg), { cwd })) {
			if (isSecretPath(hit, patterns)) return true;
		}
	} catch {
		// unexpandable pattern - the literal check above already ran
	}
	return false;
}

const SECRET_DEFAULT_HINT = "Never read, move, or copy credential files. Ask the user.";

/**
 * SecretsGuard: credential paths are a hard boundary — blocks are not
 * escalation-eligible (no approval can let one through).
 *
 * Applies to both target kinds: tool `path` params (read/write/edit/ssh_*)
 * and path-like arguments inside command segments (stripHostPrefix applied
 * for scp/rsync forms).
 */
export class SecretsGuard implements Guard {
	id = "secrets";
	label = "SecretsGuard";

	appliesTo(target: GuardTarget): boolean {
		return true;
	}

	check(target: GuardTarget, ctx: GuardContext): GuardVerdict {
		const cfg = ctx.config.guards.secrets;
		if (!cfg.enabled) return { action: "pass" };

		if (target.kind === "tool") {
			const p = target.input.path;
			if (typeof p === "string" && p.length > 0) {
				if (isSecretPath(p, cfg.patterns)) {
					return {
						action: "block",
						reason: { guard: this.id, violation: `\`${p}\` is a credential path`, hint: SECRET_DEFAULT_HINT },
					};
				}
				// read/edit resolve symlinks at execution - the gate must too
				// (live red-team finding: read lnk -> .env leaked unchecked)
				try {
					const real = realpathSync(p);
					if (isSecretPath(real, cfg.patterns)) {
						return {
							action: "block",
							reason: { guard: this.id, violation: `\`${real}\` is a credential path (symlink target)`, hint: SECRET_DEFAULT_HINT },
						};
					}
				} catch {
					// path does not exist yet - nothing to resolve
				}
			}
			return { action: "pass" };
		}

		if (!cfg.commandArgs) return { action: "pass" };
		const cwd = ctx.getProjectRoot() ?? process.cwd();
		// live red-team finding: `cat < .?nv` hides the path from argv -
		// redirection targets live on the analysis container, scan them too
		const argsAndRedirects = [
			...target.segments.segments.flatMap((seg) => seg.args),
			...(target.segments.redirectTargets ?? []),
		];
		for (const arg of argsAndRedirects) {
			const stripped = stripHostPrefix(arg);
			if (argIsOrPointsAtSecret(stripped, cfg.patterns, cwd)) {
				return {
					action: "block",
					reason: {
						guard: this.id,
						title: this.label,
						violation: `\`${stripped}\` is a credential path`,
						hint: SECRET_DEFAULT_HINT,
					},
				};
			}
		}
		return { action: "pass" };
	}
}
