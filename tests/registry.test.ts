import { test } from "node:test";
import assert from "node:assert/strict";
import { GuardRegistry, type Guard, type GuardTarget } from "../src/gate/registry.ts";
import { DEFAULT_CONFIG } from "../src/config.ts";

const ctx = {
	config: DEFAULT_CONFIG,
	getActiveTools: () => ["bash"],
	audit: async () => {},
};

const passGuard: Guard = { id: "pass", label: "P", appliesTo: () => true, check: () => ({ action: "pass" }) };
const flagGuard: Guard = { id: "flag", label: "F", appliesTo: () => true, check: () => ({ action: "flag", flags: { forcePrompt: true } }) };
const toolTarget: GuardTarget = { kind: "tool", toolName: "bash", input: {} };

test("linear order: first block wins", async () => {
	const registry = new GuardRegistry();
	registry.register(passGuard);
	registry.register({
		id: "blocker1",
		label: "B1",
		appliesTo: () => true,
		check: () => ({ action: "block", reason: { guard: "blocker1", violation: "v1", hint: "h1" } }),
	});
	registry.register({
		id: "blocker2",
		label: "B2",
		appliesTo: () => true,
		check: () => ({ action: "block", reason: { guard: "blocker2", violation: "v2", hint: "h2" } }),
	});
	const outcome = await registry.run(toolTarget, ctx);
	assert.equal(outcome.block?.guard, "blocker1");
});

test("flags merge with OR semantics", async () => {
	const registry = new GuardRegistry();
	registry.register(flagGuard);
	const outcome = await registry.run(toolTarget, ctx);
	assert.equal(outcome.block, undefined);
	assert.equal(outcome.flags.forcePrompt, true);
});

test("crashing guard fails closed as a block", async () => {
	const registry = new GuardRegistry();
	registry.register({
		id: "boom",
		label: "Boom",
		appliesTo: () => true,
		check: () => {
			throw new Error("exploded");
		},
	});
	const outcome = await registry.run(toolTarget, ctx);
	assert.equal(outcome.block?.guard, "boom");
	assert.match(outcome.block!.hint, /exploded/);
});

test("appliesTo false skips without counting", async () => {
	const registry = new GuardRegistry();
	registry.register({ id: "skip", label: "S", appliesTo: () => false, check: () => ({ action: "block", reason: { guard: "skip", violation: "v", hint: "h" } }) });
	const outcome = await registry.run(toolTarget, ctx);
	assert.equal(outcome.block, undefined);
});

test("duplicate guard id rejected", () => {
	const registry = new GuardRegistry();
	registry.register(passGuard);
	assert.throws(() => registry.register(passGuard), /already registered/);
});
