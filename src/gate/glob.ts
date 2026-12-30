/**
 * Shared glob helpers. `*` matches within one path segment (does NOT cross
 * `/`), `?` matches one char; `**` crosses segments. Matching is
 * case-insensitive on Windows only (M4: POSIX filesystems are case-sensitive,
 * so case variants must NOT match on Linux).
 */

const CASE_INSENSITIVE = process.platform === "win32";

/** Shared glob→regex translation. Exported so the file stays unambiguously
 * ESM (node strip-types does not apply to ambiguous CJS-detected .ts). */
export function translateGlob(glob: string): string {
	return glob
		.replace(/[.+^${}()|[\]\\]/g, "\\$&")
		.replace(/\*\*/g, "\u0000")
		.replace(/\*/g, "[^/]*")
		.replace(/\u0000/g, ".*")
		.replace(/\?/g, ".");
}

export function globToRegExp(glob: string): RegExp {
	// `dir/**` also covers the directory itself: `cp -r ~/.gnupg x` and
	// `rm -rf ~/.gnupg` carry the bare dir as operand, no trailing content.
	const dirGlob = /\/\*\*$/.test(glob);
	const body = glob.replace(/\/\*\*$/, "");
	const escaped = translateGlob(body);
	// Absolute patterns (/etc/shadow*, C:/x) anchor at the string start;
	// relative patterns (.ssh/**, .env*, id_rsa*) match at any path-segment
	// boundary — otherwise `.ssh/**` only matched paths literally starting
	// with `.ssh/` and every nested credential dir leaked.
	const anchored = /^(\/|[A-Za-z]:)/.test(glob);
	const prefix = anchored ? "^" : "^(?:.*\\/)?";
	const tail = dirGlob ? "(?:\\/.*)?$" : "$";
	return new RegExp(`${prefix}${escaped}${tail}`, CASE_INSENSITIVE ? "i" : "");
}

/**
 * Loose containment variant: the translated pattern appears ANYWHERE in the
 * (de-spaced, de-quoted) value with no anchors. Used for de-spaced/de-quoted
 * command text where DSL-level string splicing hides exact-shape matches
 * (`".e" "nv"` inside an awk program). Secrets is a hard boundary - erring
 * toward blocking text that embeds credential-path shapes is acceptable.
 */
export function looseGlobMatches(value: string, globs: string[]): boolean {
	return globs.some((g) => new RegExp(translateGlob(g), CASE_INSENSITIVE ? "i" : "").test(value));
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
