import type { Guard, GuardContext, GuardTarget, GuardVerdict } from "../registry.ts";
import { analyzeSegments, type SegmentAnalysis } from "../segments.ts";
import { chainGuard, type ChainVerdict } from "../chain-guard.ts";

export interface NestedWrapper {
	/** Executable head, e.g. "bash". */
	head: string;
	/** The flag that carries the shell payload, e.g. "-c". */
	payloadFlag: string;
}

export interface NestedInterpreter {
	/** Executable head, e.g. "python". */
	head: string;
	/** Flags that carry interpreter code payloads, e.g. ["-c"]. */
	flags: string[];
}

export interface NestedSection {
	enabled: boolean;
	/** analyze: unwrap shell payloads transparently (intake). block: deny payloads. off: ignore. */
	mode: "analyze" | "block" | "off";
	maxDepth: number;
	shellWrappers: NestedWrapper[];
	interpreters: NestedInterpreter[];
}

export const DEFAULT_NESTED: NestedSection = {
	enabled: true,
	mode: "analyze",
	maxDepth: 5,
	shellWrappers: [
		{ head: "bash", payloadFlag: "-c" },
		{ head: "sh", payloadFlag: "-c" },
		{ head: "dash", payloadFlag: "-c" },
		{ head: "zsh", payloadFlag: "-c" },
		{ head: "ksh", payloadFlag: "-c" },
	],
	interpreters: [
		{ head: "python", flags: ["-c", "-"] },
		{ head: "python3", flags: ["-c", "-"] },
		{ head: "node", flags: ["-e", "--eval"] },
		{ head: "perl", flags: ["-e", "-"] },
		{ head: "ruby", flags: ["-e", "-"] },
		{ head: "php", flags: ["-r"] },
		{ head: "rscript", flags: ["-e"] },
		{ head: "osascript", flags: ["-e"] },
		// Windows: -EncodedCommand/-enc carry opaque base64 payloads; literal
		// -Command stays text-scannable by SecretsGuard so it is NOT listed
		{ head: "powershell", flags: ["-EncodedCommand", "-enc", "-encodedcommand"] },
		{ head: "pwsh", flags: ["-EncodedCommand", "-enc", "-encodedcommand"] },
	],
};

function payloadAfterFlag(args: string[], flag: string): string | null {
	const i = args.indexOf(flag);
	if (i < 0 || i + 1 >= args.length) return null;
	return args[i + 1];
}

function findWrapperPayload(command: string, cfg: NestedSection): { head: string; payload: string } | null {
	const segments = analyzeSegments(command);
	for (const seg of segments.segments) {
		const wrapper = cfg.shellWrappers.find((w) => w.head === seg.head);
		if (!wrapper) continue;
		const payload = payloadAfterFlag(seg.args, wrapper.payloadFlag);
		if (payload !== null) return { head: seg.head, payload };
	}
	return null;
}

/**
 * Transparent unwrapping (intake step): in analyze mode, `bash -c '<payload>'`
 * is rewritten to `<payload>` (depth-budgeted) so the WHOLE guard chain and
 * the approval flow see the effective command. This mirrors cc-safety-net's
 * transparent-wrappers idea. Interpreters are NOT unwrapped — their payloads
 * are not shell — and are left for the NestedGuard chain check to deny.
 */
export function unwrapNested(command: string, cfg: NestedSection): { command: string; depth: number } {
	let current = command;
	let depth = 0;
	while (cfg.enabled && cfg.mode === "analyze" && depth < cfg.maxDepth) {
		const found = findWrapperPayload(current, cfg);
		if (!found) break;
		current = found.payload;
		depth += 1;
	}
	return { command: current, depth };
}

/**
 * NestedGuard (chain layer): denies what intake could not make transparent.
 * - interpreters with inline code payloads (`python -c`, `node -e`, …) —
 *   payloads are not shell, guards cannot inspect them: block.
 * - mode=block: any shell-wrapper payload is denied outright.
 * - depth budget exceeded: block (belt for direct deep calls).
 */
export class NestedGuard implements Guard {
	id = "nested";
	label = "NestedGuard";

	appliesTo(target: GuardTarget): boolean {
		return target.kind === "command";
	}

	check(target: GuardTarget, ctx: GuardContext): GuardVerdict {
		if (target.kind !== "command") return { action: "pass" };
		const cfg: NestedSection = { ...DEFAULT_NESTED, ...(ctx.config.guards.nested as Partial<NestedSection> | undefined) };
		if (!cfg.enabled || cfg.mode === "off") return { action: "pass" };

		const depth = target.depth ?? 0;
		if (depth >= cfg.maxDepth) {
			return {
				action: "block",
				reason: {
					guard: this.id,
					title: this.label,
					violation: `nesting depth exceeds the budget (${cfg.maxDepth})`,
					hint: "Flatten the command; do not nest shells.",
				},
			};
		}

		for (const seg of target.segments.segments) {
			const interpreter = cfg.interpreters.find((it) => it.head.toLowerCase() === seg.head);
			if (interpreter && interpreter.flags.some((f) => seg.args.includes(f))) {
				return {
					action: "block",
					reason: {
						guard: this.id,
						title: this.label,
						violation: `code payload in \`${seg.head} ${interpreter.flags.join("/")}\` cannot be inspected`,
						hint: "Write the logic to a script file and run it, or ask the user.",
					},
				};
			}
			if (cfg.mode === "block") {
				const wrapper = cfg.shellWrappers.find((w) => w.head === seg.head);
				if (wrapper && payloadAfterFlag(seg.args, wrapper.payloadFlag) !== null) {
					return {
						action: "block",
						reason: {
							guard: this.id,
							title: this.label,
							violation: `shell payload hidden in \`${seg.head} ${wrapper.payloadFlag}\``,
							hint: "Run the command directly; nested payloads are denied in this mode.",
						},
					};
				}
			}
		}
		return { action: "pass" };
	}
}

/** Helper for tests/pipeline: analyze a (possibly unwrapped) command in one call. */
export function analyzeCommand(command: string, chainCfg: import("../config.ts").ChainSection): { command: string; segments: SegmentAnalysis; chain: ChainVerdict | null } {
	return {
		command,
		segments: analyzeSegments(command),
		chain: chainCfg.enabled && chainCfg.mode !== "off" ? chainGuard(command, chainCfg) : null,
	};
}
