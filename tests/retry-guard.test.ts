import { test } from "node:test";
import assert from "node:assert/strict";
import { RetryGuard } from "../src/gate/retry-guard.ts";
import { DEFAULT_CONFIG } from "../src/config.ts";

function makeRetry(overrides: Partial<{ enabled: boolean; maxConsecutiveBlocks: number; action: string }> = {}) {
	const cfg = { ...DEFAULT_CONFIG.retryGuard, ...overrides };
	return new RetryGuard(() => cfg);
}

const blockOutcome = { block: { guard: "x", violation: "v", hint: "h" }, flags: {} };
const passOutcome = { flags: {} };
const target = { kind: "tool" as const, toolName: "bash", input: {} };
const ctxStub = {} as any;

async function blockTimes(retry: RetryGuard, n: number) {
	let last;
	for (let i = 0; i < n; i++) {
		last = await retry.wrap(target, async () => blockOutcome, ctxStub);
	}
	return last!;
}

test("three consecutive blocks halt", async () => {
	const retry = makeRetry();
	await blockTimes(retry, 2);
	const third = await retry.wrap(target, async () => blockOutcome, ctxStub);
	assert.equal(third.justHalted, true);
	assert.equal(retry.isHalted(), true);
});

test("halted wraps block everything with a report-to-user reason", async () => {
	const retry = makeRetry();
	await blockTimes(retry, 3);
	assert.equal(retry.isHalted(), true);
	const wrapped = await retry.wrap(target, async () => passOutcome, ctxStub);
	assert.equal(wrapped.outcome.block?.guard, "retry");
	assert.match(wrapped.outcome.block!.hint, /report/i);
	assert.equal(wrapped.justHalted, false);
});

test("a pass resets the consecutive counter", async () => {
	const retry = makeRetry();
	await blockTimes(retry, 2);
	await retry.wrap(target, async () => passOutcome, ctxStub);
	assert.equal(retry.state.consecutiveBlocks, 0);
	assert.equal(retry.isHalted(), false);
});

test("onUserTurn clears halt and counter", async () => {
	const retry = makeRetry();
	await blockTimes(retry, 3);
	assert.equal(retry.isHalted(), true);
	retry.onUserTurn();
	assert.equal(retry.isHalted(), false);
	assert.equal(retry.state.consecutiveBlocks, 0);
});

test("disabled retry never halts", async () => {
	const retry = makeRetry({ enabled: false });
	await blockTimes(retry, 10);
	assert.equal(retry.isHalted(), false);
});
