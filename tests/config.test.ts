import { test } from "node:test";
import assert from "node:assert/strict";
import { loadOpsGateConfig, DEFAULT_CONFIG, globalConfigPath, projectConfigPath } from "../src/config.ts";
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

test("no config files => defaults pass validation", async () => {
	const dir = makeSandbox();
	await withEnv(dir, async () => {
		const loaded = await loadOpsGateConfig(join(dir, "proj"));
		assert.equal(loaded.config.version, 1);
		assert.equal(loaded.config.tools.default, "allow");
		assert.equal(loaded.config.chainGuard.mode, "block");
		assert.equal(loaded.sources.project, null);
	})();
});

test("project config overrides global, deep merged", async () => {
	const dir = makeSandbox();
	writeFileSync(join(dir, ".pi", "agent", "ops-gate.json"), JSON.stringify({
		tools: { bash: "gate", web_fetch: "deny" },
		chainGuard: { allowPipes: false },
		dangerGuard: { confirm: ["systemctl"] },
	}));
	writeFileSync(join(dir, "proj", ".pi", "ops-gate.json"), JSON.stringify({
		tools: { bash: "allow", extra_tool: "deny" },
		chainGuard: { mode: "downgrade" },
	}));
	await withEnv(dir, async () => {
		const loaded = await loadOpsGateConfig(join(dir, "proj"));
		const c = loaded.config;
		assert.equal(c.tools.bash, "allow");            // project override
		assert.equal(c.tools.web_fetch, "deny");         // global kept
		assert.equal(c.tools.extra_tool, "deny");        // project addition
		assert.equal(c.chainGuard.mode, "downgrade");    // project override
		assert.equal(c.chainGuard.allowPipes, false);    // global kept (deep merge)
		assert.deepEqual(c.dangerGuard.confirm, ["systemctl"]); // array replace
		assert.equal(loaded.sources.project, projectConfigPath(join(dir, "proj")));
	})();
});

test("defaults: enabled master switch on, promptRules off", async () => {
	const dir = makeSandbox();
	await withEnv(dir, async () => {
		const loaded = await loadOpsGateConfig(join(dir, "proj"));
		assert.equal(loaded.config.enabled, true);
		assert.equal(loaded.config.promptRules.enabled, false);
	})();
});

test("enabled:false in config loads fine (runtime pass-through)", async () => {
	const dir = makeSandbox();
	writeFileSync(join(dir, ".pi", "agent", "ops-gate.json"), JSON.stringify({ enabled: false }));
	await withEnv(dir, async () => {
		const loaded = await loadOpsGateConfig(join(dir, "proj"));
		assert.equal(loaded.config.enabled, false);
		// everything else still validates
		assert.equal(loaded.config.tools.default, "allow");
	})();
});

test("invalid policy value throws (fail-closed at startup)", async () => {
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

test("invalid deny pattern regex throws", async () => {
	const dir = makeSandbox();
	writeFileSync(join(dir, ".pi", "agent", "ops-gate.json"), JSON.stringify({ dangerGuard: { denyPatterns: ["([unclosed"] } }));
	await withEnv(dir, async () => {
		await assert.rejects(() => loadOpsGateConfig(join(dir, "proj")), /invalid regex/);
	})();
});

test("default config itself is valid", () => {
	// loadOpsGateConfig with no files validates DEFAULT_CONFIG via merge path.
	assert.ok(DEFAULT_CONFIG.tools);
	assert.equal(globalConfigPath().includes("ops-gate.json"), true);
});
