import type { Guard, GuardContext, GuardTarget, GuardVerdict } from "../registry.ts";
import type { SegmentAnalysis } from "../segments.ts";
import type { DangerSection } from "../../config.ts";

export interface DangerVerdict {
	blocked: string | null;
	forcePrompt: boolean;
}

/**
 * Shell launchers smuggle uninspectable payloads past the AST guards
 * (`bash -c "a && b"` looks like one simple command). Blocking them keeps
 * the guard-chain guarantee: what you approve is what runs.
 */
const SHELL_LAUNCHERS = new Set([
	"sh", "bash", "dash", "zsh", "ksh", "eval", "source", ".",
	// M2: indirect execution channels — payloads/operands opaque to the chain
	"xargs", "su", "doas", "setsid", "watch",
]);

// M7: compile each pattern once; config-declared regexes never recompile per call.
const regexCache = new Map<string, RegExp | null>();
function compilePattern(source: string): RegExp | null {
	let re = regexCache.get(source);
	if (re === undefined) {
		try {
			re = new RegExp(source);
		} catch {
			re = null;
		}
		regexCache.set(source, re);
	}
	return re;
}

export function dangerCheck(command: string, analysis: SegmentAnalysis, config: DangerSection): DangerVerdict {
	if (!config.enabled) return { blocked: null, forcePrompt: false };

	const patterns = config.denyPatterns
		.map((source) => compilePattern(source))
		.filter((re): re is RegExp => re !== null);

	for (const pattern of patterns) {
		if (pattern.test(command)) {
			return { blocked: `matches deny pattern /${pattern.source}/`, forcePrompt: false };
		}
	}

	for (const segment of analysis.segments) {
		if (config.deny.includes(segment.head)) {
			return { blocked: `\`${segment.head}\` is deny-listed`, forcePrompt: false };
		}
		if (SHELL_LAUNCHERS.has(segment.head)) {
			return { blocked: `\`${segment.head}\` hides its payload from inspection`, forcePrompt: false };
		}
		// live red-team finding: `ls -A | tar -cf - -T - | tar -xOf -` - the
		// file list travels on stdin, so argv carries no path tokens at all.
		// Same opaque-payload class as xargs.
		if (segment.head === "tar" || segment.head === "bsdtar") {
			const STDIN_FILE = new Set(["-", "/dev/stdin", "/proc/self/fd/0"]);
			let stdinList = false;
			for (let i = 0; i < segment.args.length; i++) {
				const a = segment.args[i];
				const attached = /^(--files-from|-T)=(.*)$/.exec(a);
				if (attached && STDIN_FILE.has(attached[2])) {
					return { blocked: "`tar -T -` reads its file list from stdin - touched paths are opaque", forcePrompt: false };
				}
				if ((a === "-T" || a === "--files-from") && STDIN_FILE.has(segment.args[i + 1] ?? "")) {
					return { blocked: "`tar -T -` reads its file list from stdin - touched paths are opaque", forcePrompt: false };
				}
			}
		}
	}

	const forcePrompt = analysis.segments.some((segment) => config.confirm.includes(segment.head));
	return { blocked: null, forcePrompt };
}

/** DangerGuard: deny hard-blocks; confirm list forces a prompt even with grants. */
export class DangerGuard implements Guard {
	id = "danger";
	label = "DangerGuard";

	appliesTo(target: GuardTarget): boolean {
		return target.kind === "command";
	}

	check(target: GuardTarget, ctx: GuardContext): GuardVerdict {
		if (target.kind !== "command") return { action: "pass" };
		const result = dangerCheck(target.command, target.segments, ctx.config.guards.danger);
		if (result.blocked) {
			return {
				action: "block",
				reason: { guard: this.id, violation: result.blocked, hint: "This command is forbidden by policy; do not retry." },
			};
		}
		if (result.forcePrompt) {
			return { action: "flag", flags: { forcePrompt: true } };
		}
		return { action: "pass" };
	}
}
