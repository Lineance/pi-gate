import type { Guard, GuardContext, GuardTarget, GuardVerdict } from "../registry.ts";
import { stripHostPrefix } from "../glob.ts";
import { isAbsolutePathArg } from "../../paths.ts";
import { HINTS } from "../../reasons.ts";
import type { PathSection } from "../../config.ts";

export interface PathViolation {
	segment: string;
	arg: string;
	reason: "relative_path" | "unresolved_variable" | "unquoted_glob";
}

function isFlag(arg: string): boolean {
	// also mode-set clusters like `+x` (chmod +x build.sh) - a leading + is
	// a flag-style argument, not a path operand
	return arg.startsWith("-") || /^\+[A-Za-z]{1,4}$/.test(arg);
}

function checkOperand(arg: string, config: PathSection, segment: string, violations: PathViolation[]): void {
	if (arg.includes("$")) {
		violations.push({ segment, arg, reason: "unresolved_variable" });
		return;
	}
	if (/[*?\[]/.test(arg)) {
		violations.push({ segment, arg, reason: "unquoted_glob" });
		return;
	}
	if (isAbsolutePathArg(arg)) return;
	if (config.allowTilde && (arg === "~" || arg.startsWith("~/"))) return;
	violations.push({ segment, arg, reason: "relative_path" });
}

/**
 * PathGuard: anti-footgun path rules.
 *
 * command targets — destructive commands (rm/cp/mv/…/scp/rsync) must use
 * absolute (or ~/) path operands; $VAR / bare globs / relative paths block.
 * scp/rsync `user@host:` prefixes are stripped before checking.
 *
 * tool targets — remote file tools (ssh_write/ssh_edit) resolve relative
 * paths against the remote home; they must be absolute (or ~/).
 */
export class PathGuard implements Guard {
	id = "path";
	label = "PathGuard";

	appliesTo(target: GuardTarget): boolean {
		return true; // command + tool targets both carry path semantics
	}

	check(target: GuardTarget, ctx: GuardContext): GuardVerdict {
		const config = ctx.config.guards.path;
		if (!config.enabled) return { action: "pass" };

		if (target.kind === "tool") {
			const violation = pathGuardToolInput(target.toolName, target.input.path, ctx.config.absolutePathTools, config.allowTilde);
			if (violation) {
				return {
					action: "block",
					reason: {
						guard: this.id,
					title: this.label,
						violation: `${target.toolName} path \`${violation.arg}\` is not absolute`,
						hint: "Remote relative paths resolve against the remote home. Use absolute paths.",
					},
				};
			}
			return { action: "pass" };
		}

		const violations: PathViolation[] = [];
		for (const segment of target.segments.segments) {
			if (!config.destructive.includes(segment.head)) continue;
			// chmod/chown/chgrp lead with a mode/owner SPEC (777, ug+rw,
			// user:group) that is not a path - skip it or absolute-mode specs
			// are misread as relative operands (live red-team finding)
			const specSkip = segment.head === "chmod" || segment.head === "chown" || segment.head === "chgrp";
			const isModeOrOwnerSpec = (a: string): boolean =>
				segment.head === "chown" || segment.head === "chgrp"
					? true // the owner spec is always the first operand
					: /^[ugoa]*[+\-][rwxstXlstgo-]+$/.test(a) || /^[0-7]{1,4}$/.test(a);
			let operandsOnly = false;
			let firstOperandSkipped = false;
			for (const arg of segment.args) {
				if (!operandsOnly && arg === "--") {
					operandsOnly = true;
					continue;
				}
				if (!operandsOnly && isFlag(arg)) continue;
				if (!operandsOnly && specSkip && !firstOperandSkipped && isModeOrOwnerSpec(arg)) {
					firstOperandSkipped = true;
					continue;
				}
				if (/^[0-9]+$/.test(arg) || arg === "+" || arg === "-") continue;
				// dd operands are key=value pairs (if=/x, of=/x) — strip the key
				// prefix or the path inside reads as relative ("if=/dev/zero").
				const unwrapped = segment.head === "dd" && /^(if|of)=/.test(arg) ? arg.slice(arg.indexOf("=") + 1) : arg;
				checkOperand(stripHostPrefix(unwrapped), config, segment.head, violations);
			}
		}
		if (violations.length > 0) {
			const summary = violations.map((v) => `${v.segment} \`${v.arg}\` (${v.reason.replace(/_/g, " ")})`).join("; ");
			return {
				action: "block",
				reason: {
					guard: this.id,
					title: this.label,
					violation: summary,
					hint: HINTS.absolutePaths("rm/cp/mv/chmod/chown/scp/rsync"),
				},
			};
		}
		return { action: "pass" };
	}
}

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
