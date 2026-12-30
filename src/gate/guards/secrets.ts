import type { Guard, GuardContext, GuardTarget, GuardVerdict } from "../registry.ts";
import { globMatches, looseGlobMatches, stripHostPrefix } from "../glob.ts";
import { normalizePathArg } from "../../paths.ts";
import { globSync, realpathSync, statSync } from "node:fs";
import { join } from "node:path";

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

/** realpath an arg that may be absolute OR relative to the project root. */
function resolveExistingReal(p: string, cwd: string): string | null {
	try {
		return realpathSync(p);
	} catch {
		// not absolute / not present
	}
	try {
		return realpathSync(join(cwd, p));
	} catch {
		return null;
	}
}

function statKey(p: string): string | null {
	try {
		const st = statSync(p);
		return `${st.dev}:${st.ino}`;
	} catch {
		return null;
	}
}

/**
 * Hardlink closure (live red-team finding): a clean-named hardlink shares
 * the inode of a protected file and is invisible to path-level checks.
 * Candidates with nlink >= 2 are compared against the dev/ino of every
 * pattern-matching file in the project root. Only files with multiple links
 * pay the enumeration cost.
 */
function makeInodeChecker(patterns: string[], cwd: string): (p: string) => boolean {
	let inodes: Set<string> | null = null;
	const protectedInodes = (): Set<string> => {
		if (!inodes) {
			inodes = new Set();
			for (const pattern of patterns) {
				if (/^(\/|[A-Za-z]:)/.test(pattern)) continue; // absolute patterns are not cwd-enumerable
				try {
					for (const hit of globSync(pattern, { cwd })) {
						for (const key of [statKey(hit), statKey(join(cwd, hit))]) {
							if (key) inodes.add(key);
						}
					}
				} catch {
					// pattern not expandable in this root
				}
			}
		}
		return inodes;
	};
	return (p: string): boolean => {
		const np = normalizePathArg(p);
		let st;
		try {
			st = statSync(np);
		} catch {
			try {
				st = statSync(join(cwd, np));
			} catch {
				return false; // path does not exist
			}
		}
		if (!st.nlink || st.nlink < 2) return false;
		return protectedInodes().has(`${st.dev}:${st.ino}`);
	};
}

/**
 * Shell globs hide credential paths from string matching: `cat .?nv` never
 * mentions `.env`, yet bash expands it to exactly that at runtime. Expand
 * glob-carrying args against the working directory WITHOUT executing
 * anything, and check every hit.
 */
function argIsOrPointsAtSecret(arg: string, patterns: string[], cwd: string): boolean {
	if (isSecretPath(arg, patterns)) return true;
	// live finding: `dd if=<symlink-to-.env>` - a clean literal link path can
	// resolve THROUGH to a credential file; realpath is checked alongside
	const real = resolveExistingReal(arg, cwd);
	if (real !== null && isSecretPath(real, patterns)) return true;
	if (!/[*?[]/.test(arg)) return false;
	try {
		for (const hit of globSync(normalizePathArg(arg), { cwd })) {
			if (isSecretPath(hit, patterns)) return true;
		}
	} catch {
		// unexpandable pattern - the literal/realpath checks already ran
	}
	return false;
}

/**
 * Live finding: awk 'BEGIN{getline l < (".e" "nv")}' - the gate's shell-word
 * normalizer strips quotes and globs but cannot join string literals built
 * INSIDE an interpreter program. A de-spaced, de-quoted containment test
 * catches DSL-level splicing; secrets is a hard boundary, so erring toward
 * blocking text that embeds credential-path shapes is acceptable.
 */
function looseSecretMatch(arg: string, patterns: string[]): boolean {
	const despaced = normalizePathArg(arg).replace(/["'`\s]/g, "");
	if (!despaced) return false;
	// relative patterns only - absolute ones (/etc/shadow*) keep their
	// anchored exact-shape semantics (loose containment would false-positive
	// on legitimate backups like /srv/backup/etc/shadow)
	const relative = patterns.filter((p) => !/^(\/|[A-Za-z]:)/.test(p));
	return looseGlobMatches(despaced, relative);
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
		const cwd = ctx.getProjectRoot() ?? process.cwd();
		const isProtectedByInode = makeInodeChecker(cfg.patterns, cwd);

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
				const real = resolveExistingReal(p, cwd);
				if (real !== null && isSecretPath(real, cfg.patterns)) {
					return {
						action: "block",
						reason: { guard: this.id, violation: `\`${real}\` is a credential path (symlink target)`, hint: SECRET_DEFAULT_HINT },
					};
				}
				// live red-team finding: hardlinks share the inode under a clean name
				if (isProtectedByInode(p)) {
					return {
						action: "block",
						reason: { guard: this.id, violation: `\`${p}\` resolves to a credential file inode (hardlink)`, hint: SECRET_DEFAULT_HINT },
					};
				}
			}
			return { action: "pass" };
		}

		if (!cfg.commandArgs) return { action: "pass" };
		// live red-team finding: `cat < .?nv` hides the path from argv -
		// redirection targets live on the analysis container, scan them too
		const argsAndRedirects = [
			...target.segments.segments.flatMap((seg) =>
				// dd operands are key=value pairs (if=/of=) - strip the key or
				// the path inside reads as "if=..." (live red-team finding)
				seg.args.map((a) => (seg.head === "dd" && /^(if|of)=/.test(a) ? a.slice(a.indexOf("=") + 1) : a)),
			),
			...(target.segments.redirectTargets ?? []),
		];
		for (const arg of argsAndRedirects) {
			const stripped = stripHostPrefix(arg);
			if (
				argIsOrPointsAtSecret(stripped, cfg.patterns, cwd) ||
				looseSecretMatch(stripped, cfg.patterns) ||
				isProtectedByInode(stripped)
			) {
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
