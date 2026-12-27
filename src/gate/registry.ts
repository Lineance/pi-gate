import type { GateConfig } from "../config.ts";
import type { SegmentAnalysis } from "./segments.ts";
import type { ChainVerdict } from "./chain-guard.ts";

/** Structured block reason. Formatted by formatGuardReason(s) (reasons.ts). */
export interface GuardReason {
	guard: string;
	/** Display title (defaults to titleCase(guard)). */
	title?: string;
	violation: string;
	/** Allowlist-style guards may attach the complete allowed scope. */
	scope?: string;
	hint: string;
}

export interface GuardFlags {
	forcePrompt?: boolean;
	reusableUnsafe?: boolean;
	downgraded?: boolean;
}

export type GuardVerdict =
	| { action: "pass" }
	| { action: "flag"; flags: GuardFlags }
	| { action: "block"; reason: GuardReason };

export type GuardTarget =
	| {
			kind: "command";
			toolName: string;
			domain: "local" | "ssh";
			target?: string;
			command: string;
			segments: SegmentAnalysis;
			chain: ChainVerdict | null;
			/** Nesting depth (NestedGuard recursion). */
			depth?: number;
	  }
	| { kind: "tool"; toolName: string; input: Record<string, unknown>; depth?: number };

export interface GuardContext {
	config: GateConfig;
	/** Live active tool names — registration-state detection (e.g. ssh_bash). */
	getActiveTools: () => string[];
	audit: (entry: Record<string, unknown>) => Promise<void>;
	/** Absolute paths of gate-owned files (config/grants/trust/audit). */
	getProtectedPaths: () => string[];
	/** Project root for resolving relative write targets. */
	getProjectRoot: () => string | null;
}

export interface Guard {
	id: string;
	label: string;
	appliesTo(target: GuardTarget): boolean;
	check(target: GuardTarget, ctx: GuardContext): GuardVerdict | Promise<GuardVerdict>;
}

export interface ChainOutcome {
	/** Aggregated reason (priority-ordered multi-violation text) when blocked. */
	block?: GuardReason;
	/** All collected blocks, priority-ordered (registry order). */
	blocks: GuardReason[];
	flags: GuardFlags;
}

/**
 * Guard pipeline — PARALLEL EVALUATION, AGGREGATED REPORTING.
 *
 * Invariants:
 * 1. Every applicable guard runs to completion (no short-circuit): the agent
 *    sees ALL violations in one turn, fixing them in a single retry.
 * 2. Any block ⇒ the call is blocked; `blocks` is priority-ordered by
 *    registration order, and `block` carries the aggregated multi-violation
 *    text for display.
 * 3. Flags merge with OR semantics.
 * 4. A guard that throws is fail-closed: recorded as a block.
 */
export class GuardRegistry {
	#guards: Guard[] = [];

	register(guard: Guard): void {
		if (this.#guards.some((g) => g.id === guard.id)) {
			throw new Error(`guard id already registered: ${guard.id}`);
		}
		this.#guards.push(guard);
	}

	list(): string[] {
		return this.#guards.map((g) => g.id);
	}

	async run(target: GuardTarget, ctx: GuardContext): Promise<ChainOutcome> {
		const flags: GuardFlags = {};
		const blocks: GuardReason[] = [];
		const applicable = this.#guards.filter((g) => g.appliesTo(target));

		await Promise.all(
			applicable.map(async (guard) => {
				let verdict: GuardVerdict;
				try {
					verdict = await guard.check(target, ctx);
				} catch (e) {
					blocks.push({
						guard: guard.id,
						title: guard.label,
						violation: "guard crashed (fail-closed)",
						hint: e instanceof Error ? e.message : String(e),
					});
					return;
				}
				if (verdict.action === "block") {
					blocks.push({ title: guard.label, ...verdict.reason });
				} else if (verdict.action === "flag") {
					for (const [k, v] of Object.entries(verdict.flags)) {
						if (v === true) (flags as Record<string, boolean>)[k] = true;
					}
				}
			}),
		);

		if (blocks.length > 0) {
			return { block: blocks[0], blocks, flags };
		}
		return { blocks: [], flags };
	}
}
