import { createHash } from "node:crypto";
import type { AllowlistRule } from "../config.ts";
import { globToRegExp } from "../gate/glob.ts";

export interface RulebookTest {
	/** Command string fed through the guard chain + allowlist. */
	command: string;
	/** Which command tool (default: first rule's tool). */
	tool?: string;
	expect: "allowed" | "blocked";
}

/**
 * Rulebook v1 (cc-safety-net-inspired, trimmed): an allowlist rule package
 * that carries its own fixture corpus. On load: schema-validated, every
 * fixture is executed through the real chain+allowlist semantics, and ANY
 * mismatch rejects the rulebook (fail-closed).
 */
export interface Rulebook {
	rulebook_version: 1;
	name: string;
	version?: string;
	description?: string;
	allow: AllowlistRule[];
	tests?: RulebookTest[];
}

export function assertRulebook(raw: unknown): Rulebook {
	if (typeof raw !== "object" || raw === null) throw new Error("rulebook must be an object");
	const rb = raw as Record<string, unknown>;
	if (rb.rulebook_version !== 1) throw new Error(`rulebook_version must be 1, got: ${String(rb.rulebook_version)}`);
	if (typeof rb.name !== "string" || rb.name.length === 0) throw new Error("rulebook.name must be a non-empty string");

	const allow = rb.allow;
	if (!Array.isArray(allow)) throw new Error("rulebook.allow must be an array");
	for (const rule of allow) {
		const r = rule as Record<string, unknown>;
		if (!Array.isArray(r.tools) || r.tools.length === 0 || !r.tools.every((t) => typeof t === "string")) {
			throw new Error(`rulebook rule "${String(r.head)}": tools must be a non-empty string array`);
		}
		if (typeof r.head !== "string" || r.head.length === 0) {
			throw new Error("rulebook rule.head must be a non-empty string");
		}
		for (const key of ["subs", "paths", "targets"] as const) {
			const list = r[key];
			if (list !== undefined) {
				if (!Array.isArray(list) || !list.every((x) => typeof x === "string")) {
					throw new Error(`rulebook rule "${String(r.head)}": ${key} must be string[]`);
				}
				for (const g of list as string[]) globToRegExp(g);
			}
		}
	}

	const tests = rb.tests ?? [];
	if (!Array.isArray(tests)) throw new Error("rulebook.tests must be an array");
	for (const t of tests) {
		const tt = t as Record<string, unknown>;
		if (typeof tt.command !== "string" || tt.command.length === 0) throw new Error("rulebook test.command required");
		if (tt.expect !== "allowed" && tt.expect !== "blocked") {
			throw new Error(`rulebook test.expect must be "allowed"|"blocked", got: ${String(tt.expect)}`);
		}
	}

	return {
		rulebook_version: 1,
		name: rb.name,
		version: typeof rb.version === "string" ? rb.version : undefined,
		description: typeof rb.description === "string" ? rb.description : undefined,
		allow: allow as AllowlistRule[],
		tests: tests as RulebookTest[],
	};
}

export function rulebookSha256(content: string): string {
	return createHash("sha256").update(content).digest("hex").slice(0, 16);
}

export function allowRulesFromRulebooks(books: Rulebook[]): AllowlistRule[] {
	const out: AllowlistRule[] = [];
	for (const b of books) out.push(...b.allow);
	return out;
}

// ---------- fixture runner (real chain + allowlist semantics) ----------

import { analyzeSegments } from "../gate/segments.ts";
import { chainGuard, type ChainGuardConfig } from "../gate/chain-guard.ts";
import { AllowlistGuard } from "../gate/guards/allowlist.ts";

export interface FixtureFailure {
	command: string;
	expect: string;
	got: string;
}

/**
 * Run a rulebook's fixture corpus through REAL chain+allowlist semantics.
 * Returns failures (empty = rulebook is consistent).
 */
export function runRulebookFixtureTests(book: Rulebook, chainCfg: ChainGuardConfig): FixtureFailure[] {
	const failures: FixtureFailure[] = [];
	const guard = new AllowlistGuard();
	const ctx = {
		config: {
			...({} as any),
			guards: { allowlist: { enabled: true, allow: book.allow, allowWrapped: false } },
		},
		getActiveTools: () => [],
		audit: async () => {},
		getProtectedPaths: () => [],
		getProjectRoot: () => process.cwd(),
	} as any;

	for (const t of book.tests ?? []) {
		const tool = t.tool ?? book.allow[0]?.tools[0] ?? "bash";
		const segments = analyzeSegments(t.command);
		const chain = chainGuard(t.command, chainCfg);
		const target = {
			kind: "command" as const,
			toolName: tool,
			domain: tool.startsWith("ssh_") ? ("ssh" as const) : ("local" as const),
			command: t.command,
			segments,
			chain,
			depth: 0,
		};
		let got: "allowed" | "blocked" = "allowed";
		if (!chain.ok) got = "blocked";
		else {
			const verdict = guard.check(target, ctx);
			if (verdict.action === "block") got = "blocked";
		}
		if (got !== t.expect) {
			failures.push({ command: t.command, expect: t.expect, got });
		}
	}
	return failures;
}
