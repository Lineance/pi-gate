import { test } from "node:test";
import assert from "node:assert/strict";
import { AllowlistGuard } from "../src/gate/guards/allowlist.ts";
import { analyzeSegments } from "../src/gate/segments.ts";
import { chainGuard, DEFAULT_CHAIN_CONFIG } from "../src/gate/chain-guard.ts";
import { DEFAULT_CONFIG } from "../src/config.ts";

const guard = new AllowlistGuard();

function makeCtx(allow: unknown[], allowWrapped = false) {
	return {
		config: { ...DEFAULT_CONFIG, guards: { ...DEFAULT_CONFIG.guards, allowlist: { enabled: true, allow: allow as any, allowWrapped } } },
		getActiveTools: () => ["ssh_bash", "bash"],
		audit: async () => {},
	} as any;
}

function makeTarget(toolName: string, command: string, target?: string) {
	const segments = analyzeSegments(command);
	return {
		kind: "command" as const,
		toolName,
		domain: toolName.startsWith("ssh_") ? ("ssh" as const) : ("local" as const),
		target,
		command,
		segments,
		chain: chainGuard(command, DEFAULT_CHAIN_CONFIG),
	};
}

const RULES = [
	{ tools: ["ssh_bash"], head: "kubectl", subs: ["logs", "get", "top"] },
	{ tools: ["bash", "ssh_bash"], head: "df", subs: ["-h"] },
	{ tools: ["bash"], head: "tail", paths: ["/var/log/*"], redirect: true },
];

test("mode off: everything passes", () => {
	const ctx = makeCtx(RULES);
	const v = guard.check(makeTarget("ssh_bash", "rm -rf /"), { ...ctx, config: { ...ctx.config, guards: { ...ctx.config.guards, allowlist: { ...ctx.config.guards.allowlist, enabled: false } } } } as any);
	assert.equal((v as any).action, "pass");
});

test("hit: subcommand in subs passes", () => {
	const v = guard.check(makeTarget("ssh_bash", "kubectl logs -n prod api-7d9f"), makeCtx(RULES));
	assert.equal((v as any).action, "pass");
});

test("miss: disallowed subcommand blocks with scope declaration", () => {
	const v = guard.check(makeTarget("ssh_bash", "kubectl delete pod api-7d9f"), makeCtx(RULES)) as any;
	assert.equal(v.action, "block");
	assert.match(v.reason.violation, /not allowlisted/);
	assert.match(v.reason.scope, /kubectl \(logs\/get\/top\)/);
	assert.match(v.reason.violation, /sub/);
});

test("miss: unknown head blocks", () => {
	const v = guard.check(makeTarget("bash", "reboot"), makeCtx(RULES)) as any;
	assert.equal(v.action, "block");
	assert.match(v.reason.violation, /unknown-command/);
});

test("tool scoping: rule for ssh_bash does not cover bash", () => {
	const v = guard.check(makeTarget("bash", "kubectl logs x"), makeCtx(RULES)) as any;
	assert.equal(v.action, "block");
});

test("paths constraint: tail outside /var/log blocks", () => {
	const v = guard.check(makeTarget("bash", "tail -n 50 /etc/shadow"), makeCtx(RULES)) as any;
	assert.equal(v.action, "block");
	assert.match(v.reason.violation, /paths/);
});

test("paths constraint: tail inside /var/log passes even with redirect=true", () => {
	const v = guard.check(makeTarget("bash", "tail -n 50 /var/log/syslog > /tmp/x"), makeCtx(RULES)) as any;
	assert.equal((v as any).action, "pass");
});

test("redirect default-denied when rule omits redirect", () => {
	const rules = [{ tools: ["bash"], head: "tail", paths: ["/var/log/*"] }];
	const v = guard.check(makeTarget("bash", "tail -n 50 /var/log/syslog > /tmp/x"), makeCtx(rules)) as any;
	assert.equal(v.action, "block");
	assert.match(v.reason.violation, /redirect/);
});

test("targets constraint: ssh target must match glob", () => {
	const rules = [{ tools: ["ssh_bash"], head: "kubectl", targets: ["deploy@prod-*"] }];
	const ok = guard.check(makeTarget("ssh_bash", "kubectl get pods", "deploy@prod-1"), makeCtx(rules)) as any;
	assert.equal(ok.action, "pass");
	const bad = guard.check(makeTarget("ssh_bash", "kubectl get pods", "root@dev-box"), makeCtx(rules)) as any;
	assert.equal(bad.action, "block");
	assert.match(bad.reason.violation, /targets/);
});

test("wrapped commands rejected unless allowWrapped", () => {
	const ctx = makeCtx(RULES);
	const v1 = guard.check(makeTarget("bash", "sudo tail -n 50 /var/log/syslog"), ctx) as any;
	assert.equal(v1.action, "block");
	assert.match(v1.reason.violation, /wrapped/);
	const v2 = guard.check(makeTarget("bash", "sudo tail -n 50 /var/log/syslog"), makeCtx(RULES, true)) as any;
	assert.equal(v2.action, "pass");
});
