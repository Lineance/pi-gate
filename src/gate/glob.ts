/** Shared glob helpers. `*` matches any chars (including `/`), `?` one char. */

export function globToRegExp(glob: string): RegExp {
	const escaped = glob
		.replace(/[.+^${}()|[\]\\]/g, "\\$&")
		.replace(/\*\*/g, "\u0000")
		.replace(/\*/g, "[^/]*")
		.replace(/\u0000/g, ".*")
		.replace(/\?/g, ".");
	return new RegExp(`^${escaped}$`, "i");
}

export function globMatches(value: string, globs: string[]): boolean {
	return globs.some((g) => globToRegExp(g).test(value));
}

/**
 * Strip a `user@host:` / `host:` / `host::` remote prefix from a path-ish
 * argument (scp/rsync form). Only strips when the part before `:` has no `/`
 * (so plain `./x:y` paths survive untouched).
 */
export function stripHostPrefix(arg: string): string {
	const i = arg.indexOf(":");
	if (i > 0 && !arg.slice(0, i).includes("/")) return arg.slice(i + 1).replace(/^:/, "");
	return arg;
}
