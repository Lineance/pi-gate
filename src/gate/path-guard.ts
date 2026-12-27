import type { PathGuardConfig } from "../config.ts";
import type { CommandSegment } from "./segments.ts";

export interface PathViolation {
	segment: string;
	arg: string;
	reason: "relative_path" | "unresolved_variable" | "unquoted_glob";
}

function isFlag(arg: string): boolean {
	return arg.startsWith("-");
}

/**
 * Scan one segment's args for path-like operands of a destructive command.
 * Flags are skipped; everything after `--` is treated as an operand.
 *
 * Rules (ops anti-footgun core):
 *  - relative paths (`./x`, `../x`, bare names) => violation: cwd-ambiguous,
 *    especially over ssh where cwd = remote home
 *  - `$var` / unexpanded references => violation: cannot be reviewed
 *  - unquoted globs (`*`, `?`, `[`) => violation: expands before rm sees it
 *  - absolute paths and `~/...` (allowTilde) pass
 */
export function pathGuardSegment(segment: CommandSegment, config: PathGuardConfig): PathViolation[] {
	if (!config.enabled || !config.destructive.includes(segment.head)) return [];

	const violations: PathViolation[] = [];
	let operandsOnly = false;
	for (const arg of segment.args) {
		if (!operandsOnly && arg === "--") {
			operandsOnly = true;
			continue;
		}
		if (!operandsOnly && isFlag(arg)) continue;
		// Heuristic: skip things that are clearly not paths (numbers, lone symbols).
		if (/^[0-9]+$/.test(arg) || arg === "+" || arg === "-") continue;

		if (arg.includes("$")) {
			violations.push({ segment: segment.head, arg, reason: "unresolved_variable" });
			continue;
		}
		if (/[*?\[]/.test(arg)) {
			violations.push({ segment: segment.head, arg, reason: "unquoted_glob" });
			continue;
		}
		if (arg.startsWith("/")) continue;
		if (config.allowTilde && (arg === "~" || arg.startsWith("~/"))) continue;
		violations.push({ segment: segment.head, arg, reason: "relative_path" });
	}
	return violations;
}

export function formatPathViolations(violations: PathViolation[]): string {
	return violations.map((v) => `${v.segment} ${v.arg}: ${v.reason.replace(/_/g, " ")}`).join("; ");
}

/**
 * Tool-input path check for remote file tools (ssh_write/ssh_edit): relative
 * remote paths resolve against the remote home directory — ambiguous by
 * construction, so they must be absolute (or `~/...`).
 */
export function pathGuardToolInput(
	toolName: string,
	inputPath: unknown,
	absolutePathTools: string[],
	allowTilde: boolean,
): PathViolation | null {
	if (!absolutePathTools.includes(toolName)) return null;
	const path = String(inputPath ?? "");
	if (path.length === 0) return null;
	if (path.startsWith("/")) return null;
	if (allowTilde && (path === "~" || path.startsWith("~/"))) return null;
	return { segment: toolName, arg: path, reason: "relative_path" };
}
