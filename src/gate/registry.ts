import type { OpsGateConfig } from "../config.ts";
import type { SegmentAnalysis } from "./segments.ts";
import type { ChainVerdict } from "./chain-guard.ts";

/** Structured block reason. Formatted by formatGuardReason() (reasons.ts). */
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
	  }
	| { kind: "tool"; toolName: string; input: Record<string, unknown> };

export interface GuardContext {
	config: OpsGateConfig;
	/** Live active tool names — registration-state detection (e.g. ssh_bash). */
	getActiveTools: () => string[];
	audit: (entry: Record<string, unknown>) => Promise<void>;
}

export interface Guard {
	id: string;
	label: string;
	appliesTo(target: GuardTarget): boolean;
	check(target: GuardTarget, ctx: GuardContext): GuardVerdict | Promise<GuardVerdict>;
}

export interface ChainOutcome {
	block?: GuardReason;
	flags: GuardFlags;
}

/**
 * Linear guard pipeline. Invariants:
 * 1. Guards run unconditionally in registration order (the order is security
 *    semantics and lives in code, not config).
 * 2. `block` is the ONLY early exit — no guard can exempt a command from
 *    later guards or from the approval flow.
 * 3. A guard that throws is fail-closed: treated as a block.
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
		for (const guard of this.#guards) {
			if (!guard.appliesTo(target)) continue;
			let verdict: GuardVerdict;
			try {
				verdict = await guard.check(target, ctx);
			} catch (e) {
				return {
					block: {
						guard: guard.id,
						violation: "guard crashed (fail-closed)",
						hint: e instanceof Error ? e.message : String(e),
					},
					flags,
				};
			}
			if (verdict.action === "block") return { block: verdict.reason, flags };
			if (verdict.action === "flag") {
				for (const [k, v] of Object.entries(verdict.flags)) {
					if (v === true) (flags as Record<string, boolean>)[k] = true;
				}
			}
		}
		return { flags };
	}
}
