import { test } from "node:test";
import assert from "node:assert/strict";
import {
	DEFAULT_CONFIG,
	loadOpsGateConfig,
	simulateConfig,
	globalConfigPath,
	projectConfigPath,
} from "../src/config.ts";
import { mkdtempSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

function withEnv(home: string, fn: () => Promise<void>) {
	return async () => {
		const prev = process.env.HOME;
		const prevProfile = process.env.USERPROFILE;
		process.env.HOME = home;
		process.env.USERPROFILE = home;
		try {
			await fn();
		} finally {
			process.env.HOME = prev;
			process.env.USERPROFILE = prevProfile;
		}
	};
}

function makeSandbox(): string {
	const dir = mkdtempSync(join(tmpdir(), "ops-gate-test-"));
	mkdirSync(join(dir, ".pi", "agent"), { recursive: true });
	mkdirSync(join(dir, "proj", ".pi"), { recursive: true });
	return dir;
}

test("defaults: v2 shape, enabled on, promptRules off, allowlist off", async () => {
	const dir = makeSandbox();
	await withEnv(dir, async () => {
		const loaded = await loadOpsGateConfig(join(dir, "proj"));
		assert.equal(loaded.config.version, 2);
		assert.equal(loaded.config.enabled, true);
		assert.equal(loaded.config.promptRules.enabled, false);
		assert.equal(loaded.config.guards.allowlist.enabled, false);
		assert.equal(loaded.config.guards.chain.mode, "block");
		assert.equal(loaded.config.retryGuard.maxConsecutiveBlocks, 3);
		assert.equal(loaded.config.retryGuard.action, "abort");
		assert.equal(loaded.config.approval.levels.default, "session");
		assert.equal(loaded.sources.project, null);
	})();
});

test("project config overrides global, deep merged", async () => {
	const dir = makeSandbox();
	writeFileSync(join(dir, ".pi", "agent", "ops-gate.json"), JSON.stringify({
		tools: { bash: "gate", web_fetch: "deny" },
		guards: { chain: { allowPipes: false }, danger: { confirm: ["systemctl"] } },
	}));
	writeFileSync(join(dir, "proj", ".pi", "ops-gate.json"), JSON.stringify({
		tools: { bash: "allow", extra_tool: "deny" },
		guards: { chain: { mode: "downgrade" } },
		approval: { levels: { default: "once" } },
	}));
	await withEnv(dir, async () => {
		const loaded = await loadOpsGateConfig(join(dir, "proj"));
		const c = loaded.config;
		assert.equal(c.tools.bash, "allow");
		assert.equal(c.tools.web_fetch, "deny");
		assert.equal(c.guards.chain.mode, "downgrade");
		assert.equal(c.guards.chain.allowPipes, false);
		assert.deepEqual(c.danger_alias_test === undefined ? c.guards.danger.confirm : [], ["systemctl"]);
		assert.equal(c.approval.levels.default, "once");
	})();
});

test("invalid policy value throws", async () => {
	const dir = makeSandbox();
	writeFileSync(join(dir, ".pi", "agent", "ops-gate.json"), JSON.stringify({ tools: { bash: "sometimes" } }));
	await withEnv(dir, async () => {
		await assert.rejects(() => loadOpsGateConfig(join(dir, "proj")), /allow\|gate\|deny/);
	})();
});

test("invalid JSON throws", async () => {
	const dir = makeSandbox();
	writeFileSync(join(dir, ".pi", "agent", "ops-gate.json"), "{ not json");
	await withEnv(dir, async () => {
		await assert.rejects(() => loadOpsGateConfig(join(dir, "proj")), /invalid JSON/);
	})();
});

test("allowlist rule tool outside commandTools throws", () => {
	assert.throws(
		() => simulateConfig(null, { guards: { allowlist: { allow: [{ tools: ["kubectl"], head: "x" }] } } }),
		/not in commandTools/,
	);
});

test("invalid approval level throws", () => {
	assert.throws(() => simulateConfig(null, { approval: { levels: { default: "yolo" } } }), /once\|session\|project\|auto/);
});

test("invalid retry action throws", () => {
	assert.throws(() => simulateConfig(null, { retryGuard: { action: "explode" } }), /abort\|halt\|notify/);
});

test("invalid danger regex throws", () => {
	assert.throws(() => simulateConfig(null, { guards: { danger: { denyPatterns: ["([unclosed"] } } }), /invalid regex/);
});

test("enabled:false loads fine (runtime pass-through)", async () => {
	const dir = makeSandbox();
	writeFileSync(join(dir, ".pi", "agent", "ops-gate.json"), JSON.stringify({ enabled: false }));
	await withEnv(dir, async () => {
		const loaded = await loadOpsGateConfig(join(dir, "proj"));
		assert.equal(loaded.config.enabled, false);
		assert.equal(loaded.config.tools.default, "allow");
	})();
});

test("paths exported", () => {
	assert.ok(globalConfigPath().includes("ops-gate.json"));
	assert.ok(projectConfigPath("/x").includes(".pi"));
});

test("loadOpsGateConfig globalPath override replaces the global layer", async () => {
	const dir = makeSandbox();
	// default global config would enable bash gate; override dir disables the gate entirely
	writeFileSync(join(dir, ".pi", "agent", "ops-gate.json"), JSON.stringify({ tools: { bash: "gate" } }));
	const profileDir = join(dir, "profile");
	mkdirSync(profileDir, { recursive: true });
	writeFileSync(join(profileDir, "ops-gate.json"), JSON.stringify({ enabled: false, tools: { bash: "allow" } }));
	await withEnv(dir, async () => {
		const loaded = await loadOpsGateConfig(join(dir, "proj"), { globalPath: join(profileDir, "ops-gate.json") });
		assert.equal(loaded.config.enabled, false);          // override layer wins
		assert.equal(loaded.config.tools.bash, "allow");     // override wins over default global
		assert.equal(loaded.sources.global, join(profileDir, "ops-gate.json"));
	});
});
