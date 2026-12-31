import type { Guard, GuardContext, GuardTarget, GuardVerdict } from "../registry.ts";
import { stripHostPrefix } from "../glob.ts";
import { isAbsolutePathArg, normalizePathArg } from "../../paths.ts";
import { resolve } from "node:path";
import { homedir } from "node:os";
import { expandTildePath } from "../../paths.ts";

export interface SelfConfigSection {
	enabled: boolean;
}

/**
 * Gate-owned FILENAMES - matched on the final path segment regardless of
 * host prefix, so remote gate configs (`ssh_edit rasp:/home/x/.pi/gate.json`)
 * get the same protection as the local one.
 */
const GATE_OWNED_FILE_RE =
	process.platform === "win32"
		? /(?:^|[\\/])(gate\.json|gate-trust\.json|gate-audit\.log|gate-rules-state\.json|ssh-policy\.json)$/i
		: /(?:^|\/)(gate\.json|gate-trust\.json|gate-audit\.log|gate-rules-state\.json|ssh-policy\.json)$/;

const PATH_PARAM_KEYS = ["path", "file", "target_path", "filepath", "filename", "glob"];

/** C2: candidate resolution — tilde expansion, project-root relative resolve,
 * backslash normalization. Compare RESOLVED forms, never raw suffixes.
 */
function resolveCandidate(candidate: string, ctx: GuardContext): string {
	const root = ctx.getProjectRoot() ?? process.cwd();
	return normalizePathArg(resolve(root, expandTildePath(candidate))).replace(/\/$/, "").toLowerCase();
}

function protectedSet(ctx: GuardContext): { files: Set<string>; dirs: string[] } {
	const files = new Set<string>();
	const dirs: string[] = [];
	for (const p of ctx.getProtectedPaths()) {
		// Resolve BOTH sides through the same host path logic so comparisons
		// are consistent even when fixtures use POSIX paths on a Windows host.
		const root = ctx.getProjectRoot() ?? process.cwd();
		const r = normalizePathArg(resolve(root, expandTildePath(p))).replace(/\/$/, "").toLowerCase();
		files.add(r);
		// C2 fix #2: protect the CONTAINING directory too (.pi/, agent dir) so
		// `rm -rf .pi` cannot silently delete config + grants + trust.
		dirs.push(r.split("/").slice(0, -1).join("/"));
	}
	return { files, dirs };
}

function hitResolved(candidate: string, prot: { files: Set<string>; dirs: string[] }): "file" | "dir" | null {
	if (prot.files.has(candidate)) return "file";
	for (const dir of prot.dirs) {
		// Directory protection means the directory ITSELF is the target
		// (`rm -rf ~/.pi/agent`, `rm -rf .pi`) — not the whole subtree.
		// Non-gate descendants (extensions, npm packages, sessions, settings)
		// stay writable, or every file under the agent dir would be blocked.
		if (dir && candidate === dir) return "dir";
	}
	return null;
}

/**
 * SelfConfigGuard: gate-owned files and their directories are write-protected.
 * The only sanctioned change channel is the gate_policy tool.
 *
 * Write-capable surfaces checked (audit C2 fix #3):
 * - destructive-head operands, `>`/`>>`/`>|` redirect targets,
 *   `sed -i`/`--in-place` operands, `find -exec/-execdir/-ok/-okdir` presence
 *   (fail-closed: any find -exec touching a protected path is denied — the
 *   payload command is not analyzed), `tee`
 * - tool `path`-family params (write/edit/ssh_write/ssh_edit, audit L3)
 * Reads stay free: `cat .pi/gate.json` is fine.
 */
export class SelfConfigGuard implements Guard {
	id = "selfConfig";
	label = "SelfConfigGuard";

	appliesTo(target: GuardTarget): boolean {
		return true;
	}

	check(target: GuardTarget, ctx: GuardContext): GuardVerdict {
		const cfg = ctx.config.guards.selfConfig;
		if (!cfg.enabled) return { action: "pass" };
		const prot = protectedSet(ctx);
		if (prot.files.size === 0) return { action: "pass" };

		const checkCandidate = (candidate: string, where: string): GuardVerdict | null => {
			const resolved = resolveCandidate(candidate, ctx);
			const kind = hitResolved(resolved, prot);
			if (kind !== null) {
				return {
					action: "block",
					reason: {
						guard: this.id,
						title: this.label,
						violation: `\`${resolved}\` is a protected gate ${kind === "dir" ? "directory" : "file"} (write via \`${where}\`)`,
						hint: "Use the gate_policy tool to change policy. It previews and asks the user.",
					},
				};
			}
			return null;
		};

		if (target.kind === "tool") {
			// Only write-capable tools carry protected-path intent. Read-only
			// tools (read/grep/ls) stay free even on protected paths — the doc
			// contract is "reads stay free".
			const writeTool =
				target.toolName === "write" ||
				target.toolName === "edit" ||
				ctx.config.absolutePathTools.includes(target.toolName);
			if (!writeTool) return { action: "pass" };
			const input = target.input as Record<string, unknown>;
			for (const key of PATH_PARAM_KEYS) {
				const v = input[key];
				if (typeof v === "string" && v.length > 0) {
					// gate-owned filenames are protected on ANY host (remote
					// gate configs must not be rewritten over ssh either)
					// NO normalizePathArg here: on POSIX a backslash is an ordinary
					// filename character, and normalizing would fabricate a path
					// boundary that isn't there (the win32 variant of the regex
					// already accepts both separators)
					const bare = stripHostPrefix(v);
					if (GATE_OWNED_FILE_RE.test(bare)) {
						return {
							action: "block",
							reason: {
								guard: this.id,
								title: this.label,
								violation: `\`${bare}\` is a protected gate file (write via \`${target.toolName}\`)`,
								hint: "Use the gate_policy tool to change policy. It previews and asks the user.",
							},
						};
					}
					const verdict = checkCandidate(v, target.toolName);
					if (verdict) return verdict;
				}
			}
			return { action: "pass" };
		}

		for (const seg of target.segments.segments) {
			const destructive = ctx.config.guards.path.destructive.includes(seg.head);
			const sedInPlace = seg.head === "sed" && seg.args.some((a) => a === "-i" || a === "--in-place");
			const tee = seg.head === "tee";
			// C2 fix #3: find with any exec-family flag is a write channel —
			// fail closed if the scanned tree could touch protected paths.
			// -delete (and -fls/-fprint*) are write channels too - same fail-
			// closed treatment as the exec family (live red-team finding:
			// `find .pi -name gate.json -delete` wiped a gate file)
			const findExec = seg.head === "find" && seg.args.some((a) => /^-(exec|execdir|ok|okdir|delete|fls|fprint)/.test(a));
			if (!destructive && !sedInPlace && !tee && !findExec) continue;

			let operandsOnly = false;
			const operands: string[] = [];
			for (const arg of seg.args) {
				if (!operandsOnly && arg === "--") {
					operandsOnly = true;
					continue;
				}
				if (!operandsOnly && arg.startsWith("-") && !(sedInPlace && (arg === "-i" || arg === "--in-place"))) continue;
				operands.push(arg);
			}
			if (findExec) {
				// any path-looking operand of `find … -exec` is suspect
				for (const op of operands) {
					if (isAbsolutePathArg(op) || op.startsWith(".")) {
						const verdict = checkCandidate(op, `find -exec`);
						if (verdict) return verdict;
					}
				}
				continue;
			}
			for (const op of operands) {
				const verdict = checkCandidate(op, seg.head);
				if (verdict) return verdict;
			}
		}

		for (const redirect of target.segments.redirectTargets) {
			const verdict = checkCandidate(redirect, "redirect");
			if (verdict) return verdict;
		}
		return { action: "pass" };
	}
}
