import { walkShellAst } from "../shell/parser/ast-walk.ts";
import { parseShell } from "../shell/parser/parse.ts";
import { extractLiteralCommandNodeParts } from "../shell/parser/command-node.ts";
import { resolveHeadFromLiterals } from "../shell/parser/resolve-head.ts";
import { STANDARD_WRAPPERS as WRAPPERS } from "../shell/parser/wrappers.ts";

export interface CommandSegment {
	/** Resolved executable head (wrappers like sudo/env stepped through). */
	head: string;
	/** Suffix arguments after the head (literal text; raw text when `raw`). */
	args: string[];
	/**
	 * true when args came from raw word texts because the AST contained
	 * non-literal parts (variables, globs). Callers must treat the segment
	 * as partially blind; the analysis-level `uncertain` flag covers it.
	 */
	raw?: boolean;
}

export interface SegmentAnalysis {
	segments: CommandSegment[];
	/** true when any part of the AST could not be resolved to literals (fail-closed signal). */
	uncertain: boolean;
}

function stripQuotes(text: string): string {
	if (text.length >= 2) {
		const first = text[0];
		const last = text[text.length - 1];
		if ((first === '"' && last === '"') || (first === "'" && last === "'")) return text.slice(1, -1);
	}
	return text;
}

/**
 * Extract every command segment (head + args) from a command string.
 * Downstream guards (path/danger) scan ALL segments — including pipeline stages —
 * so `curl x | sh` is caught even when ChainGuard allows pipes.
 *
 * Uncertainty (non-literal args like $VAR or globs, unknown nodes) is reported
 * rather than guessed. Non-literal segments are salvaged with their head and raw
 * argument texts (`raw: true`) so danger/path scanning keeps working.
 */
export function analyzeSegments(command: string): SegmentAnalysis {
	const parsed = parseShell(command);
	if (parsed.certainty !== "resolved" || !parsed.ast) {
		return { segments: [], uncertain: true };
	}

	const segments: CommandSegment[] = [];
	let uncertain = false;

	walkShellAst(parsed.ast, {
		onCommand(node) {
			const extracted = extractLiteralCommandNodeParts(node);
			if (extracted.complete) {
				const resolved = resolveHeadFromLiterals(extracted.headText, extracted.suffixLiterals, WRAPPERS);
				if (!resolved.complete) {
					// Wrapper stepping failed mid-way — use the head as written.
					uncertain = true;
					segments.push({ head: extracted.headText.toLowerCase(), args: extracted.suffixLiterals, raw: true });
					return;
				}
				segments.push({
					head: resolved.head.toLowerCase(),
					args: extracted.suffixLiterals.slice(resolved.argIndex),
				});
				return;
			}
			// Incomplete extraction (non-literal arg): salvage head + raw args.
			uncertain = true;
			const headRaw = node?.name?.type === "Word" && typeof node.name.text === "string" ? node.name.text : "";
			if (!headRaw) return;
			const suffix = Array.isArray(node?.suffix) ? node.suffix : [];
			const rawArgs = suffix
				.filter((w: any) => w?.type === "Word" && typeof w.text === "string")
				.map((w: any) => stripQuotes(w.text as string));
			segments.push({ head: stripQuotes(headRaw).toLowerCase(), args: rawArgs, raw: true });
		},
		onFunction() {
			uncertain = true;
		},
		onUnknown() {
			uncertain = true;
		},
	});

	return { segments, uncertain };
}
