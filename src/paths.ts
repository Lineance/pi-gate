import { homedir } from "node:os";
import { join } from "node:path";

/**
 * Single source of truth for the pi agent directory.
 * Honors PI_CODING_AGENT_DIR (pi official override), falls back to ~/.pi/agent.
 * Never returns an empty/relative path (audit E3).
 */
export function resolveAgentDir(): string {
	const env = process.env.PI_CODING_AGENT_DIR;
	if (env && env.trim()) return expandTildePath(env.trim());
	return join(homedir(), ".pi", "agent");
}

/** Expand a leading `~` to the real home (os.homedir(), no env fallbacks). */
export function expandTildePath(p: string): string {
	if (p === "~") return homedir();
	if (p.startsWith("~/") || p.startsWith("~\\")) return join(homedir(), p.slice(2));
	return p;
}

/**
 * Absolute-path test for shell-argument contexts: POSIX absolute, `~/`,
 * or Windows drive form (`C:\x`, `C:/x`). (audit E5)
 */
export function isAbsolutePathArg(arg: string): boolean {
	if (arg.startsWith("/")) return true;
	if (arg === "~" || arg.startsWith("~/")) return true;
	return /^[A-Za-z]:[/\\]/.test(arg);
}

/** Normalize a path-like argument for comparison: host prefix off, backslashes to slashes. */
export function normalizePathArg(arg: string): string {
	return arg.replace(/\\/g, "/");
}
