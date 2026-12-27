/**
 * Shared glob helpers. `*` matches within one path segment (does NOT cross
 * `/`), `?` matches one char; `**` crosses segments. Matching is
 * case-insensitive on Windows only (M4: POSIX filesystems are case-sensitive,
 * so case variants must NOT match on Linux).
 */

const CASE_INSENSITIVE = process.platform === "win32";

export function globToRegExp(glob: string): RegExp {
	const escaped = glob
		.replace(/[.+^${}()|[\]\\]/g, "\\$&")
		.replace(/\*\*/g, "\u0000")
		.replace(/\*/g, "[^/]*")
		.replace(/\u0000/g, ".*")
		.replace(/\?/g, ".");
	return new RegExp(`^${escaped}$`, CASE_INSENSITIVE ? "i" : "");
}

export function globMatches(value: string, globs: string[]): boolean {
	return globs.some((g) => globToRegExp(g).test(value));
}

/**
 * L4: strip a `user@host:` / `host:` remote prefix, but keep Windows drive
 * paths (`C:\x`, `C:/x`) — a single-letter prefix before `:` is a drive.
 */
export function stripHostPrefix(arg: string): string {
	if (/^[A-Za-z]:/.test(arg)) return arg;
	const i = arg.indexOf(":");
	if (i > 0 && !arg.slice(0, i).includes("/")) return arg.slice(i + 1).replace(/^:/, "");
	return arg;
}
