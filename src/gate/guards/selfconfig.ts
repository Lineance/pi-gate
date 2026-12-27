import type { Guard, GuardContext, GuardTarget, GuardVerdict } from "../registry.ts";
import { stripHostPrefix } from "../glob.ts";

export interface SelfConfigSection {
	enabled: boolean;
}

/**
 * SelfConfigGuard: gate must not be editable behind its own approval flow.
 *
 * Any WRITE-capable operation that touches the gate's own files — config
 * (gate.json), grants, trust, audit log (current or legacy names) — is
 * blocked. The only sanctioned change channel is the gate_policy tool,
 * which always shows a preview and asks the user.
 *
 * Write-capable surfaces checked:
 * - command: destructive-head operands, `>`/`>>` redirect targets,
 *   `sed -i`/`--in-place` operands (in any segment, host prefixes stripped)
 * - tool: write/edit/ssh_write/ssh_edit `path` params
 * Reads stay free: `cat .pi/gate.json` is fine.
 */
export class SelfConfigGuard implements Guard {
	id = "selfConfig";
	label = "SelfConfigGuard";

	/** Suffix match depth keeps this cheap while avoiding bare-basename false hits. */
	private static SUFFIX_SEGMENTS = 3;

	appliesTo(target: GuardTarget): boolean {
		return true;
	}

	check(target: GuardTarget, ctx: GuardContext): GuardVerdict {
		const cfg = ctx.config.guards.selfConfig;
		if (!cfg.enabled) return { action: "pass" };
		const protectedPaths = ctx.getProtectedPaths();
		if (protectedPaths.length === 0) return { action: "pass" };

		const suffixes = protectedPaths.map((p) => this.suffix(p));
		const hit = (candidate: string): string | null => {
			const clean = stripHostPrefix(candidate).toLowerCase();
			if (clean.length === 0) return null;
			for (const suffix of suffixes) {
				if (clean.endsWith(suffix)) return candidate;
			}
			return null;
		};

		const checkArgs = (segmentHead: string, args: string[]): string | null => {
			for (const arg of args) {
				const found = hit(arg);
				if (found) return found;
			}
			return null;
		};

		if (target.kind === "tool") {
			const p = target.input.path;
			if (typeof p === "string") {
				const found = hit(p);
				if (found) return this.block(found, target.toolName);
			}
			return { action: "pass" };
		}

		for (const seg of target.segments.segments) {
			const destructive = ctx.config.guards.path.destructive.includes(seg.head);
			const sedInPlace = seg.head === "sed" && seg.args.some((a) => a === "-i" || a === "--in-place");
			const editorsWrite = ["tee"].includes(seg.head);
			if (!destructive && !sedInPlace && !editorsWrite) continue;
			let operandsOnly = false;
			const operands: string[] = [];
			for (const arg of seg.args) {
				if (!operandsOnly && arg === "--") {
					operandsOnly = true;
					continue;
				}
				if (!operandsOnly && arg.startsWith("-") && !sedInPlace) continue;
				operands.push(arg);
			}
			const found = checkArgs(seg.head, operands);
			if (found) return this.block(found, seg.head);
		}

		for (const redirect of target.segments.redirectTargets) {
			const found = hit(redirect);
			if (found) return this.block(found, "redirect");
		}
		return { action: "pass" };
	}

	private suffix(p: string): string {
		const clean = stripHostPrefix(p).toLowerCase().replace(/[\\/]+$/, "");
		const parts = clean.split(/[\\/]/).filter(Boolean);
		return parts.slice(-SelfConfigGuard.SUFFIX_SEGMENTS).join("/");
	}

	private block(found: string, where: string): GuardVerdict {
		return {
			action: "block",
			reason: {
				guard: this.id,
				title: this.label,
				violation: `\`${found}\` is a protected gate file (write via \`${where}\`)`,
				hint: "Use the gate_policy tool to change policy. It previews and asks the user.",
			},
		};
	}
}
