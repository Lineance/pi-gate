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
 * GitGuard: protected-branch and destructive-git-op patterns.
 *
 * Honest limitation: a pure policy layer cannot execute `git status`, so the
 * CURRENT branch is unknowable — matching is command-string based against
 * configured protected branch globs. Refspec right side (`origin:main`)
 * counts as the target branch; bare `git push origin main` treats `main` as
 * the refspec target.
 *
 * - force/destructive op touching a protected branch → block
 * - force/destructive op with unknown target → forcePrompt
 * - history rewrite (filter-branch/filter-repo) → block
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

		const args = gitSeg.args;
		const sub = firstNonFlag(args);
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
			const force = args.includes("-f") || args.includes("--force");
			const deleting = args.includes("-d") || args.includes("--delete");
			if (!force && !deleting) return { action: "pass" };
			const refspecs = positionalArgs(args).filter((a) => a !== sub);
			const refspec = refspecs[refspecs.length - 1] ?? null;
			const targetBranch = refspec?.includes(":") ? refspec.split(":")[1] : refspec;
			if (protectedBranch(targetBranch)) {
				return block(`\`git ${sub}\` would ${deleting ? "delete" : "overwrite"} protected branch \`${targetBranch}\``);
			}
			if ((force || deleting) && targetBranch === null) return forcePrompt();
			return forcePrompt();
		}

		if (sub === "reset" && args.includes("--hard")) return forcePrompt();
		if (sub === "clean" && args.some((a) => /^-[a-zA-Z]*f/.test(a))) return forcePrompt();
		if ((sub === "checkout" || sub === "restore") && args.includes("--")) return forcePrompt();

		if (sub === "branch" && (args.includes("-D") || args.includes("--delete"))) {
			const names = positionalArgs(args).filter((a) => a !== sub && a !== "-D");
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
