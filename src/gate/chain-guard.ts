import { walkShellAst } from "../shell/parser/ast-walk.ts";
import { parseShell } from "../shell/parser/parse.ts";

export type ChainViolationKind =
	| "uncertain"
	| "unknown_node"
	| "multiple_statements"
	| "and_list"
	| "or_list"
	| "pipeline"
	| "background"
	| "subshell"
	| "control_flow"
	| "function_definition"
	| "command_substitution"
	| "arithmetic_expansion"
	| "heredoc";

export interface ChainViolation {
	kind: ChainViolationKind;
	detail?: string;
}

export interface ChainVerdict {
	ok: boolean;
	violations: ChainViolation[];
	commandCount: number;
}

export interface ChainGuardConfig {
	mode: "block" | "downgrade" | "off";
	allowPipes: boolean;
	allowArithmetic: boolean;
	allowHeredoc: boolean;
}

export const DEFAULT_CHAIN_CONFIG: ChainGuardConfig = {
	mode: "block",
	allowPipes: true,
	allowArithmetic: false,
	allowHeredoc: false,
};

const CONTROL_FLOW_TYPES = new Set(["If", "For", "While", "Until", "Case", "CaseItem"]);

function operatorKind(node: any): ChainViolationKind | null {
	// bash-parser uses `op: "and" | "or"` (some versions `operator: "&&" | "||"`).
	const op = String(node.op ?? node.operator ?? "");
	if (op === "and" || op === "&&") return "and_list";
	if (op === "or" || op === "||") return "or_list";
	return null;
}

/**
 * ChainGuard: decide whether a command string is exactly ONE simple command.
 *
 * Layer 1: parseShell() — bash-parser AST; uncertainty => fail-closed.
 * Layer 2: walkShellAst() with the onNode hook — structural nodes are violations,
 *          Command nodes are counted.
 * Layer 3: verdict — ok iff commandCount === 1 and no violations.
 *
 * Note: allowPipes only exempts the Pipeline structure itself; every segment of a
 * pipeline is still visible to downstream guards (path/danger) because they scan
 * all Command nodes of the same AST.
 */
export function chainGuard(command: string, config: ChainGuardConfig = DEFAULT_CHAIN_CONFIG): ChainVerdict {
	const parsed = parseShell(command);
	if (parsed.certainty !== "resolved" || !parsed.ast) {
		return {
			ok: false,
			violations: [{ kind: "uncertain", detail: parsed.error ?? "bash_parser_unavailable" }],
			commandCount: 0,
		};
	}

	const violations: ChainViolation[] = [];
	let commandCount = 0;

	walkShellAst(parsed.ast, {
		onNode(node: any, type: string) {
			switch (type) {
				case "Script":
				case "CompoundList": {
					// H3: brace groups ({ a; b; }) are CompoundLists — they execute in the
					// current shell exactly like `;` chains and must be flagged too.
					// Pipeline internals count as ONE statement (governed by the Pipeline rule).
					if (Array.isArray(node?.commands) && node.commands.length > 1) {
						violations.push({ kind: "multiple_statements", detail: `${node.commands.length} statements` });
					}
					return;
				}
				case "LogicalExpression": {
					const kind = operatorKind(node);
					if (kind) violations.push({ kind });
					return;
				}
				case "Pipeline": {
					// bash-parser represents background jobs (`cmd &`) as a Script with
					// the async flag; plain pipelines arrive here.
					if (!config.allowPipes) violations.push({ kind: "pipeline" });
					return;
				}
				case "Subshell":
					violations.push({ kind: "subshell" });
					return;
				case "CommandExpansion":
					violations.push({ kind: "command_substitution" });
					return;
				case "dless":
				case "dlessdash":
					// bash-parser represents heredoc operators as suffix words (type dless), not Redirects.
					if (!config.allowHeredoc) violations.push({ kind: "heredoc" });
					return;
				case "ArithmeticExpansion":
					if (!config.allowArithmetic) violations.push({ kind: "arithmetic_expansion" });
					return;
				default:
					if (CONTROL_FLOW_TYPES.has(type)) violations.push({ kind: "control_flow", detail: type });
					return;
			}
		},
		onCommand(node: any) {
			commandCount += 1;
			if (node?.async === true) violations.push({ kind: "background" });
		},
		onFunction() {
			violations.push({ kind: "function_definition" });
		},
		onUnknown(type) {
			violations.push({ kind: "unknown_node", detail: type });
		},
	});

	// Zero executable commands (empty / assignment-only input) — nothing approvable.
	if (commandCount === 0 && violations.length === 0) violations.push({ kind: "unknown_node", detail: "no command found" });

	return { ok: violations.length === 0 && commandCount >= 1, violations, commandCount };
}

/** Human-readable summary of violations, suitable for block reasons and prompts. */
export function formatChainViolations(violations: ChainViolation[]): string {
	const labels: Record<ChainViolationKind, string> = {
		uncertain: "unparseable/uncertain syntax (fail-closed)",
		unknown_node: "unknown syntax node",
		multiple_statements: "multiple statements (; / newline)",
		and_list: "&& chaining",
		or_list: "|| chaining",
		pipeline: "pipe (|)",
		background: "background execution (&)",
		subshell: "subshell ( ... )",
		control_flow: "control flow (if/for/while/until/case)",
		function_definition: "function definition",
		command_substitution: "command substitution ($() / backticks)",
		arithmetic_expansion: "arithmetic expansion ($(( )))",
		heredoc: "heredoc (<<)",
	};
	const seen = new Set<string>();
	const parts: string[] = [];
	for (const v of violations) {
		const label = labels[v.kind] ?? v.kind;
		const text = v.detail ? `${label} (${v.detail})` : label;
		if (!seen.has(text)) {
			seen.add(text);
			parts.push(text);
		}
	}
	return parts.join(", ");
}
