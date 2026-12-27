/**
 * Redact secret-looking material before it lands in audit logs.
 * Conservative value masking: bearer/basic headers, key/value pairs,
 * well-known token shapes, and basic-auth URLs.
 */

const BEARER_BASIC = /\b(bearer|basic)(\s+)([^\s"',;]+)/gi;

const SECRET_KEY_NAMES = "[A-Za-z0-9_-]*(?:api[_-]?key|apikey|token|secret|password|passwd|pwd|passphrase|authorization|credential[s]?|session[_-]?id|private[_-]?key|access[_-]?key)[A-Za-z0-9_-]*";
// M1: \b fails when the key is embedded (AWS_SECRET_ACCESS_KEY) — use a
// non-word boundary instead, and accept JSON-style quoted keys.
const KEY_VALUE = new RegExp(`((?:^|[^A-Za-z0-9_])["']?${SECRET_KEY_NAMES}["']?\\s*(:|=)\\s*)("[^"\\s]*"|'[^'\\s]*'|[^\\s,;]+)`, "gi");
// M1: password-carrying short flags (sshpass -p, mysql -p, openssl -pass, ...)
const PASSWORD_FLAG = /(-{1,2}p(?:ass(?:word|wd))?|-P)\s+([^\s"',;]+)/g;

const KNOWN_TOKENS = /\b(sk-[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{30,}|glpat-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b/g;

const BASIC_AUTH_URL = /(\/\/)[A-Za-z0-9._%+-]+:[^@\s]+@/g;

export function redactSecrets(input: string): string {
	let out = input;
	out = out.replace(BEARER_BASIC, "$1$2***");
	out = out.replace(PASSWORD_FLAG, "$1 ***");
	out = out.replace(KEY_VALUE, (_m, pre: string) => `${pre}***`);
	out = out.replace(KNOWN_TOKENS, "***");
	out = out.replace(BASIC_AUTH_URL, "$1***:***@");
	return out;
}

export function redactValue(value: unknown): unknown {
	if (typeof value === "string") return redactSecrets(value);
	return value;
}

export function redactEntry(entry: Record<string, unknown>): Record<string, unknown> {
	const out: Record<string, unknown> = {};
	for (const [k, v] of Object.entries(entry)) out[k] = redactValue(v);
	return out;
}
