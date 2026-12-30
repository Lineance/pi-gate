import type { Guard, GuardContext, GuardTarget, GuardVerdict } from "../registry.ts";
import { globMatches } from "../glob.ts";

function positionalArgs(args: string[]): string[] {
	const out: string[] = [];
	let operandsOnly = false;
	for (const a of args) {
		if (!operandsOnly && a === "--") {
			operandsOnly = true;
			continue;
		}
		if (!operandsOnly && a.startsWith("-")) continue;
		out.push(a);
	}
	return out;
}

function firstNonFlag(args: string[]): string | null {
	for (const a of args) {
		if (a === "--") break;
		if (!a.startsWith("-")) return a;
	}
	return null;
}

/**
 * H2: git global options carry values (`-C <path>`, `--git-dir=<x>`,
 * `-c k=v`, `--work-tree <x>`, `--exec-path[=<x>]`) and must be stripped
 * before the subcommand is resolved, else `git -C /repo push …` reads the
 * subcommand as the option value.
 */
const GIT_GLOBAL_WITH_VALUE = new Set(["-C", "--git-dir", "--work-tree", "--namespace", "--super-prefix"]);
const GIT_GLOBAL_PREFIXED = /^--(git-dir|work-tree|namespace|super-prefix|exec-path)=/;

function stripGitGlobals(args: string[]): string[] {
	const out: string[] = [];
	let skip = 0;
	for (const a of args) {
		if (skip > 0) {
			skip -= 1;
			continue;
		}
		if (GIT_GLOBAL_WITH_VALUE.has(a)) {
			skip = 1;
			continue;
		}
		if (GIT_GLOBAL_PREFIXED.test(a) || a === "--no-pager" || a === "-p" || a === "--paginate" || a === "-P" || a === "--no-pager") {
			// value-attached global or pager toggles — drop, no following value
			if (a === "--exec-path" || a === "--html-path" || a === "--man-path" || a === "--info-path") break; // terminal standalone options
			continue;
		}
		if (a === "-c") {
			skip = 1;
			continue;
		}
		if (a === "--") {
			operandsOnlyHack(out, args, args.indexOf(a));
			break;
		}
		out.push(a);
	}
	return out;

	function operandsOnlyHack(_o: string[], _a: string[], _i: number): void {}
}

/**
 * H2: short flag CLUSTERS carry force/delete chars (`-nf`, `-df`). Long
 * force variants (`--force`, `--force-with-lease`, `--force-if-includes`)
 * all overwrite remote refs. A `+` refspec prefix is force too.
 */
function pushForce(args: string[]): boolean {
	return args.some(
		(a) =>
			a === "--force" ||
			a === "--force-with-lease" ||
			a === "--force-if-includes" ||
			(/^-[A-Za-z]*f/.test(a) && !a.startsWith("--")),
	);
}

function pushDelete(args: string[]): boolean {
	return (
		args.includes("--delete") ||
		args.includes("--atomic-delete") ||
		args.some((a) => /^-[A-Za-z]*d/.test(a) && !a.startsWith("--"))
	);
}

/**
 * GitGuard: protected-branch and destructive-git-op patterns.
 *
 * Honest limitation: a pure policy layer cannot execute `git status`, so the
 * CURRENT branch is unknowable — matching is command-string based against
 * configured protected branch globs.
 */
export class GitGuard implements Guard {
	id = "git";
	label = "GitGuard";

	appliesTo(target: GuardTarget): boolean {
		return target.kind === "command";
	}

	check(target: GuardTarget, ctx: GuardContext): GuardVerdict {
		if (target.kind !== "command") return { action: "pass" };
		const cfg = ctx.config.guards.git;
		if (!cfg.enabled) return { action: "pass" };

		const gitSeg = target.segments.segments.find((s) => s.head === "git");
		if (!gitSeg) return { action: "pass" };

		const cleanArgs = stripGitGlobals(gitSeg.args);
		const sub = firstNonFlag(cleanArgs);
		if (!sub) return { action: "pass" };

		const protectedBranch = (branch: string | null): boolean =>
			branch !== null && globMatches(branch, cfg.protectedBranches);

		const forcePrompt = (): GuardVerdict => ({
			action: "flag",
			flags: { forcePrompt: true },
		});

		const block = (violation: string): GuardVerdict => ({
			action: "block",
			reason: {
				guard: this.id,
				title: this.label,
				violation,
				hint: `Protected branches: ${cfg.protectedBranches.join(", ")}. Ask the user if this is intended.`,
			},
		});

		if (sub === "push") {
			if (cleanArgs.includes("--mirror")) {
				return block("`git push --mirror` force-overwrites and deletes ALL remote branches, including protected ones");
			}
			const force = pushForce(cleanArgs);
			const deleting = pushDelete(cleanArgs);
			if (!force && !deleting) {
				// plain push, but a `+<refspec>` prefix is still force
				const plus = positionalArgs(cleanArgs).some((a) => a.startsWith("+"));
				return plus ? forcePrompt() : { action: "pass" };
			}
			const refspecs = positionalArgs(cleanArgs).filter((a) => a !== sub);
			const refspec = refspecs[refspecs.length - 1] ?? null;
			const targetBranch = refspec?.includes(":") ? refspec.split(":")[1] : refspec;
			if (protectedBranch(targetBranch)) {
				return block(`\`git push\` would ${deleting ? "delete" : "overwrite"} protected branch \`${targetBranch}\``);
			}
			return forcePrompt();
		}

		if (sub === "reset" && cleanArgs.includes("--hard")) return forcePrompt();
		if (sub === "clean" && cleanArgs.some((a) => /^-[A-Za-z]*f/.test(a) && !a.startsWith("--"))) return forcePrompt();
		if ((sub === "checkout" || sub === "restore") && cleanArgs.includes("--")) return forcePrompt();

		if (sub === "branch" && (cleanArgs.includes("-D") || cleanArgs.includes("--delete"))) {
			const names = positionalArgs(cleanArgs).filter((a) => a !== sub);
			const name = names[names.length - 1] ?? null;
			if (protectedBranch(name)) return block(`\`git branch -D\` would delete protected branch \`${name}\``);
			return forcePrompt();
		}

		if (sub === "filter-branch" || sub === "filter-repo") {
			return block(`\`git ${sub}\` rewrites history`);
		}

		return { action: "pass" };
	}
}
