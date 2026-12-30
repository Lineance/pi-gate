import { walkShellAst } from "../shell/parser/ast-walk.ts";
import { parseShell } from "../shell/parser/parse.ts";
import { extractLiteralCommandNodeParts } from "../shell/parser/command-node.ts";
import { resolveHeadFromLiterals } from "../shell/parser/resolve-head.ts";
import { normalizeExecutableToken } from "../shell/parser/tokens.ts";
import { STANDARD_WRAPPERS } from "../shell/parser/wrappers.ts";

export interface CommandSegment {
	/** Resolved executable head (wrappers like sudo/env stepped through). */
	head: string;
	/** Suffix arguments after the head (literal text; raw text when `raw`). */
	args: string[];
	/**
	 * true when args came from raw word texts because the AST contained
	 * non-literal parts (variables, globs). Partially blind; covered by
	 * analysis-level `uncertain`.
	 */
	raw?: boolean;
	/** true when the command as written starts with a wrapper (sudo/env/…). */
	wrapped?: boolean;
}

export interface SegmentAnalysis {
	segments: CommandSegment[];
	/** true when any part of the AST could not be resolved to literals. */
	uncertain: boolean;
	/** true when the command contains an outbound redirect (`>` `>>` `>`|). */
	redirect: boolean;
	/** Redirect target file texts (raw). */
	redirectTargets: string[];
}

function stripQuotes(text: string): string {
	if (text.length >= 2) {
		const first = text[0];
		const last = text[text.length - 1];
		if ((first === '"' && last === '"') || (first === "'" && last === "'")) return text.slice(1, -1);
	}
	return text;
}

const OUTBOUND_REDIRECT_OPS = new Set(["great", "dgreat", "clobber"]);
// `< file` is inbound and must not flip the outbound redirect flag, but the
// target still needs scanning: `cat < .?nv` hides the path from argv.
const INBOUND_REDIRECT_OPS = new Set(["less"]);

/**
 * Extract every command segment (head + args) from a command string.
 * Downstream guards scan ALL segments — including pipeline stages — so
 * `curl x | sh` is caught even when ChainGuard allows pipes.
 *
 * Uncertainty (non-literal args like $VAR or globs, unknown nodes) is reported
 * rather than guessed. Non-literal segments are salvaged with their head and
 * raw argument texts (`raw: true`) so scanning keeps working.
 */
export function analyzeSegments(command: string): SegmentAnalysis {
	const parsed = parseShell(command);
	if (parsed.certainty !== "resolved" || !parsed.ast) {
		return { segments: [], uncertain: true, redirect: false, redirectTargets: [] };
	}

	const segments: CommandSegment[] = [];
	const redirectTargets: string[] = [];
	let uncertain = false;
	let redirect = false;

	walkShellAst(parsed.ast, {
		onNode(node: any, type: string) {
			if (type === "Redirect") {
				const opType = String(node?.op?.type ?? node?.operator?.type ?? "");
				if (OUTBOUND_REDIRECT_OPS.has(opType)) {
					redirect = true;
					const file = node?.file;
					if (file?.type === "Word" && typeof file.text === "string") {
						redirectTargets.push(stripQuotes(file.text));
					} else if (file) {
						uncertain = true;
					}
				} else if (INBOUND_REDIRECT_OPS.has(opType)) {
					const file = node?.file;
					if (file?.type === "Word" && typeof file.text === "string") {
						redirectTargets.push(stripQuotes(file.text));
					} else if (file) {
						uncertain = true;
					}
				}
				return;
			}
		},
		onCommand(node: any) {
			const extracted = extractLiteralCommandNodeParts(node);
			if (extracted.complete) {
				const resolved = resolveHeadFromLiterals(extracted.headText, extracted.suffixLiterals, STANDARD_WRAPPERS);
				if (!resolved.complete) {
					uncertain = true;
					segments.push({
						head: extracted.headText.toLowerCase(),
						args: extracted.suffixLiterals,
						raw: true,
						wrapped: STANDARD_WRAPPERS.has(normalizeExecutableToken(extracted.headText)),
					});
					return;
				}
				segments.push({
					head: resolved.head.toLowerCase(),
					args: extracted.suffixLiterals.slice(resolved.argIndex),
					wrapped: STANDARD_WRAPPERS.has(normalizeExecutableToken(extracted.headText)),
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

	return { segments, uncertain, redirect, redirectTargets };
}
