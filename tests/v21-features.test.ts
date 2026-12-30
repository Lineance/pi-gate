import { test } from "node:test";
import assert from "node:assert/strict";
import { NestedGuard, unwrapNested, DEFAULT_NESTED } from "../src/gate/guards/nested.ts";
import { SelfConfigGuard } from "../src/gate/guards/selfconfig.ts";
import { analyzeSegments } from "../src/gate/segments.ts";
import { chainGuard, DEFAULT_CHAIN_CONFIG } from "../src/gate/chain-guard.ts";
import { DEFAULT_CONFIG } from "../src/config.ts";
import { redactSecrets } from "../src/audit/redact.ts";

const nested = new NestedGuard();
const selfConfig = new SelfConfigGuard();

function cmdTarget(command: string, depth = 0) {
	return {
		kind: "command" as const,
		toolName: "bash",
		domain: "local" as const,
		command,
		segments: analyzeSegments(command),
		chain: chainGuard(command, DEFAULT_CHAIN_CONFIG),
		depth,
	};
}

function ctx(guardOverrides: Record<string, unknown> = {}) {
	return {
		config: { ...DEFAULT_CONFIG, guards: { ...DEFAULT_CONFIG.guards, ...guardOverrides } as any },
		getActiveTools: () => ["ssh_bash"],
		audit: async () => {},
		getProtectedPaths: () => ["/home/u/.pi/agent/gate.json", "/srv/proj/.pi/gate.json", "/srv/proj/.pi/gate-grants.json"],
		getProjectRoot: () => "/srv/proj",
	} as any;
}

// ---------- unwrapNested ----------

test("unwrap: bash -c payload extracted", () => {
	const r = unwrapNested(`bash -c "systemctl status nginx"`, DEFAULT_NESTED);
	assert.equal(r.command, "systemctl status nginx");
	assert.equal(r.depth, 1);
});

test("unwrap: nested payloads unwrap recursively within budget", () => {
	const r = unwrapNested(`bash -c "bash -c \\"df -h\\""`, DEFAULT_NESTED);
	assert.equal(r.command, "df -h");
	assert.equal(r.depth, 2);
});

test("unwrap: file-based bash not unwrapped", () => {
	const r = unwrapNested("bash deploy.sh", DEFAULT_NESTED);
	assert.equal(r.command, "bash deploy.sh");
	assert.equal(r.depth, 0);
});

test("unwrap: mode=block does not unwrap", () => {
	const r = unwrapNested(`bash -c "df -h"`, { ...DEFAULT_NESTED, mode: "block" });
	assert.equal(r.command, `bash -c "df -h"`);
});

// ---------- NestedGuard ----------

test("nested: interpreter one-liner blocked", () => {
	const v = nested.check(cmdTarget(`python -c "import os; os.system('rm -rf /tmp/x')"`), ctx()) as any;
	assert.equal(v.action, "block");
	assert.match(v.reason.violation, /cannot be inspected/);
});

test("nested: node -e blocked; node script passes", () => {
	const bad = nested.check(cmdTarget(`node -e "require('fs').rmSync('/x',{recursive:true})"`), ctx()) as any;
	assert.equal(bad.action, "block");
	const ok = nested.check(cmdTarget("node /srv/app/jobs.js"), ctx()) as any;
	assert.equal(ok.action, "pass");
});

test("nested: mode=block denies shell wrapper payloads", () => {
	const v = nested.check(cmdTarget(`bash -c "df -h"`), ctx({ nested: { ...DEFAULT_NESTED, mode: "block" } })) as any;
	assert.equal(v.action, "block");
	assert.match(v.reason.violation, /hidden in/);
});

test("nested: mode=off passes everything", () => {
	const v = nested.check(cmdTarget(`python -c "x"`), ctx({ nested: { ...DEFAULT_NESTED, mode: "off" } })) as any;
	assert.equal(v.action, "pass");
});

test("nested: depth budget blocks runaway nesting", () => {
	const v = nested.check(cmdTarget("bash -c echo", 5), ctx()) as any;
	assert.equal(v.action, "block");
	assert.match(v.reason.violation, /nesting depth/);
});

// ---------- SelfConfigGuard ----------

const scCfg = DEFAULT_CONFIG.guards.selfConfig;

test("selfConfig: rm on config blocks", () => {
	const v = selfConfig.check(cmdTarget("rm -f /srv/proj/.pi/gate.json"), ctx(scCfg)) as any;
	assert.equal(v.action, "block");
	assert.match(v.reason.hint, /gate_policy/);
});

test("selfConfig: redirect overwrite blocks", () => {
	const v = selfConfig.check(cmdTarget(`echo '{"enabled":false}' > /srv/proj/.pi/gate.json`), ctx(scCfg)) as any;
	assert.equal(v.action, "block");
});

test("selfConfig: sed -i on grants blocks", () => {
	const v = selfConfig.check(cmdTarget("sed -i 's/true/false/' /srv/proj/.pi/gate-grants.json"), ctx(scCfg)) as any;
	assert.equal(v.action, "block");
});

test("selfConfig: write tool path blocks", () => {
	const v = selfConfig.check({ kind: "tool", toolName: "write", input: { path: "/srv/proj/.pi/gate.json" } }, ctx(scCfg)) as any;
	assert.equal(v.action, "block");
});

test("selfConfig: reading config is free", () => {
	const v = selfConfig.check(cmdTarget("cat /srv/proj/.pi/gate.json"), ctx(scCfg)) as any;
	assert.equal(v.action, "pass");
});

test("selfConfig: read-only tools stay free even on protected paths (regression)", () => {
	// regression: PATH_PARAM_KEYS were checked on EVERY tool, so the read tool
	// was blocked on gate.json despite "reads stay free"
	for (const toolName of ["read", "grep", "ls"]) {
		const v = selfConfig.check({ kind: "tool", toolName, input: { path: "/srv/proj/.pi/gate.json" } }, ctx(scCfg)) as any;
		assert.equal(v.action, "pass", toolName);
	}
	const sshEdit = selfConfig.check({ kind: "tool", toolName: "ssh_edit", input: { path: "/srv/proj/.pi/gate.json" } }, ctx(scCfg)) as any;
	assert.equal(sshEdit.action, "block");
});

test("selfConfig: unrelated writes pass", () => {
	const v = selfConfig.check(cmdTarget("rm -rf /tmp/cache"), ctx(scCfg)) as any;
	assert.equal(v.action, "pass");
});

test("selfConfig: disabled passes", () => {
	const v = selfConfig.check(cmdTarget("rm -f /srv/proj/.pi/gate.json"), ctx({ selfConfig: { ...scCfg, enabled: false } })) as any;
	assert.equal(v.action, "pass");
});

// ---------- redaction ----------

test("redact: key=value pairs masked", () => {
	const out = redactSecrets("curl -H 'Authorization: Bearer abc123' https://x");
	assert.ok(!out.includes("abc123"), `secret leaked: ${out}`);
	assert.ok(out.includes("***"));
	const out2 = redactSecrets("API_KEY=sk-abcdef123456789012345");
	assert.ok(!out2.includes("sk-abcdef"));
	assert.ok(out2.includes("API_KEY"));
});

test("redact: known token shapes masked", () => {
	assert.ok(!redactSecrets("export GITHUB_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz012345").includes("ghp_"));
	assert.ok(!redactSecrets("aws key AKIAIOSFODNN7EXAMPLE in log").includes("AKIAIOSFODNN7EXAMPLE"));
});

test("redact: ordinary commands untouched", () => {
	const cmd = "kubectl logs -n prod api-7d9f --tail=100";
	assert.equal(redactSecrets(cmd), cmd);
});

// ---------- aggregated reporting ----------

test("registry aggregates multiple violations in order", async () => {
	const { GuardRegistry } = await import("../src/gate/registry.ts");
	const registry = new GuardRegistry();
	registry.register(new SecretsGuardClass());
	registry.register(new SelfConfigGuard());
	const target = cmdTarget(`cp ~/.ssh/id_rsa /srv/proj/.pi/gate.json`);
	const outcome = await registry.run(target, ctx());
	assert.equal(outcome.blocks.length, 2);
	assert.equal(outcome.blocks[0].guard, "secrets");
	assert.equal(outcome.blocks[1].guard, "selfConfig");
	const text = (await import("../src/reasons.ts")).formatGuardReasons(outcome.blocks);
	assert.match(text, /2 violations/);
	assert.match(text, /credential path/);
	assert.match(text, /protected gate file/);
});

class SecretsGuardClass {
	id = "secrets";
	label = "SecretsGuard";
	appliesTo = () => true;
	check = () => ({
		action: "block" as const,
		reason: { guard: "secrets", title: "SecretsGuard", violation: "`id_rsa` is a credential path", hint: "Never move credentials." },
	});
}

// ---------- profile ----------

test("profile strict forces capability matrix", async () => {
	const { simulateConfig } = await import("../src/config.ts");
	const c = simulateConfig({ profile: "strict", guards: { chain: { allowPipes: true } } }, {});
	assert.equal(c.profile, "strict");
	assert.equal(c.guards.chain.allowPipes, false);   // profile wins over user override
	assert.equal(c.guards.ssh.transfer, "block");
	assert.equal(c.guards.nested.mode, "block");
	assert.equal(c.guards.secrets.enabled, true);
});

test("profile paranoid escalates further", async () => {
	const { simulateConfig } = await import("../src/config.ts");
	const c = simulateConfig({ profile: "paranoid" }, {});
	assert.equal(c.guards.chain.mode, "block");
	assert.equal(c.guards.secrets.commandArgs, true);
	assert.equal(c.guards.selfConfig.enabled, true);
});

test("profile standard leaves user config untouched", async () => {
	const { simulateConfig } = await import("../src/config.ts");
	const c = simulateConfig({ guards: { chain: { allowPipes: false } } }, {});
	assert.equal(c.profile, "standard");
	assert.equal(c.guards.chain.allowPipes, false);
});

test("invalid profile throws", async () => {
	const { simulateConfig } = await import("../src/config.ts");
	assert.throws(() => simulateConfig({ profile: "extreme" }, {}), /standard\|strict\|paranoid/);
});
