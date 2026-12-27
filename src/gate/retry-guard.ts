import type { GuardReason, GuardTarget, ChainOutcome, GuardContext } from "./registry.ts";
import type { RetryGuardConfig } from "../config.ts";

export interface RetryState {
	consecutiveBlocks: number;
	halted: boolean;
}

export interface RetryWrapped {
	outcome: ChainOutcome;
	justHalted: boolean;
}

/**
 * RetryGuard — NOT a chain guard. It wraps the whole GuardRegistry:
 * any block increments a counter; N consecutive blocks (default 3) sets
 * `halted`, after which every tool call this turn is blocked with a
 * "report to the user" reason. Optional ctx.abort() truly ends the run.
 *
 * Reset conditions: a passing tool call (counter only), a new user message
 * (before_agent_start), /ops-gate on, session boundaries.
 */
export class RetryGuard {
	#state: RetryState = { consecutiveBlocks: 0, halted: false };

	#cfg: () => RetryGuardConfig;

	constructor(getConfig: () => RetryGuardConfig) {
		this.#cfg = getConfig;
	}

	get state(): Readonly<RetryState> {
		return this.#state;
	}

	onUserTurn(): void {
		this.reset();
	}

	reset(): void {
		this.#state = { consecutiveBlocks: 0, halted: false };
	}

	isHalted(): boolean {
		return this.#cfg().enabled && this.#state.halted;
	}

	/** Blocked reason used while halted — same for every tool call. */
	haltedReason(): GuardReason {
		const cfg = this.#cfg();
		return {
			guard: "retry",
			title: "RetryGuard",
			violation: `halted after ${cfg.maxConsecutiveBlocks} consecutive blocks`,
			hint: "Stop calling tools. Report status to the user.",
		};
	}

	async wrap(
		_target: GuardTarget,
		runChain: () => Promise<ChainOutcome>,
		_ctx: GuardContext,
	): Promise<RetryWrapped> {
		const cfg = this.#cfg();
		if (cfg.enabled && this.#state.halted) {
			return { outcome: { block: this.haltedReason(), flags: {} }, justHalted: false };
		}

		const outcome = await runChain();

		let justHalted = false;
		if (outcome.block) {
			if (cfg.enabled) {
				this.#state.consecutiveBlocks += 1;
				if (this.#state.consecutiveBlocks >= cfg.maxConsecutiveBlocks && !this.#state.halted) {
					this.#state.halted = true;
					justHalted = true;
				}
			}
		} else {
			this.#state.consecutiveBlocks = 0;
		}
		return { outcome, justHalted };
	}
}
