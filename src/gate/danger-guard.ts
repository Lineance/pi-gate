import type { DangerGuardConfig } from "../config.ts";
import type { SegmentAnalysis } from "./segments.ts";

export interface DangerVerdict {
	/** Hard block: deny list / deny patterns / uninspectable shell launchers. */
	blocked: { reason: string } | null;
	/** Force the approval prompt even when a grant would match. */
	forcePrompt: boolean;
}

/**
 * Shell launchers that would smuggle uninspectable content past the AST guards
 * (`bash -c "a && b"` looks like one simple command to the parser). Blocking
 * them keeps the guard chain's guarantee: what you approve is what runs.
 */
const SHELL_LAUNCHERS = new Set(["sh", "bash", "dash", "zsh", "ksh", "eval", "source", "."]);

export function dangerGuard(command: string, analysis: SegmentAnalysis, config: DangerGuardConfig): DangerVerdict {
	if (!config.enabled) return { blocked: null, forcePrompt: false };

	const patterns = config.denyPatterns.map((source) => {
		try {
			return new RegExp(source);
		} catch {
			return null;
		}
	}).filter((re): re is RegExp => re !== null);

	for (const pattern of patterns) {
		if (pattern.test(command)) {
			return { blocked: { reason: `dangerGuard: matches deny pattern /${pattern.source}/` }, forcePrompt: false };
		}
	}

	for (const segment of analysis.segments) {
		if (config.deny.includes(segment.head)) {
			return { blocked: { reason: `dangerGuard: "${segment.head}" is deny-listed` }, forcePrompt: false };
		}
		if (SHELL_LAUNCHERS.has(segment.head)) {
			return {
				blocked: { reason: `dangerGuard: "${segment.head}" launches a nested shell; its content cannot be inspected` },
				forcePrompt: false,
			};
		}
	}

	const forcePrompt = analysis.segments.some((segment) => config.confirm.includes(segment.head));
	return { blocked: null, forcePrompt };
}
