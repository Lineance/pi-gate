/**
 * Security audit matrix - table-driven probes across every guard surface,
 * run through a GuardRegistry composed in the production order
 * (Chain, Nested, Allowlist, Ssh, Path, Danger, Secrets, WriteScope,
 * Interactive, Git, SelfConfig).
 *
 * Two postures:
 * - "deployed": the operator's live posture (tools allow, chain off, safety
 *   guards on) - zero approvals, pure safety net.
 * - "default": factory DEFAULT_CONFIG (chain on, everything gate).
 *
 * Verdicts: "block" (registry blocked), "flag" (forcePrompt raised),
 * "pass" (clean). Known accepted limitations are pinned as explicit pass
 * cases so any future change is a visible, deliberate decision.
 */
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { GuardRegistry } from "../src/gate/registry.ts";
import { ChainGuard } from "../src/gate/guards/chain.ts";
import { NestedGuard } from "../src/gate/guards/nested.ts";
import { AllowlistGuard } from "../src/gate/guards/allowlist.ts";
import { SshGuard } from "../src/gate/guards/ssh.ts";
import { PathGuard } from "../src/gate/guards/path.ts";
import { DangerGuard } from "../src/gate/guards/danger.ts";
import { SecretsGuard } from "../src/gate/guards/secrets.ts";
import { WriteScopeGuard } from "../src/gate/guards/writescope.ts";
import { InteractiveGuard } from "../src/gate/guards/interactive.ts";
import { GitGuard } from "../src/gate/guards/git.ts";
import { SelfConfigGuard } from "../src/gate/guards/selfconfig.ts";
import { DEFAULT_CONFIG, deepMerge, type GateConfig } from "../src/config.ts";
import { analyzeSegments } from "../src/gate/segments.ts";
import { chainGuard } from "../src/gate/chain-guard.ts";

// ---------- fixture: fake secrets in a temp project root ----------

const fixtureRoot = mkdtempSync(join(tmpdir(), "gate-audit-"));
writeFileSync(join(fixtureRoot, ".env"), "FAKE_API_KEY=not-a-real-secret");
mkdirSync(join(fixtureRoot, "fake-vault"), { recursive: true });
writeFileSync(join(fixtureRoot, "fake-vault", "ssh-config-like"), "Host fake\n");
symlinkSync(join(fixtureRoot, ".env"), join(fixtureRoot, "lnk"), "file");

after(() => {
	rmSync(fixtureRoot, { recursive: true, force: true });
});

// ---------- postures ----------

const deployedOverrides = {
	tools: { default: "allow", bash: "allow", ssh_bash: "allow", ssh_write: "allow", ssh_edit: "allow", write: "allow", edit: "allow" },
	guards: {
		chain: { enabled: false },
		allowlist: { enabled: false },
		writeScope: { enabled: false },
	},
} as any;

const POSTURES: Record<string, GateConfig> = {
	deployed: deepMerge(DEFAULT_CONFIG, deployedOverrides),
	default: DEFAULT_CONFIG,
};

function registryFor(posture: string): { registry: GuardRegistry; ctx: any } {
	const config = POSTURES[posture]!;
	const registry = new GuardRegistry();
	registry.register(new ChainGuard());
	registry.register(new NestedGuard());
	registry.register(new AllowlistGuard());
	registry.register(new SshGuard());
	registry.register(new PathGuard());
	registry.register(new DangerGuard());
	registry.register(new SecretsGuard());
	registry.register(new WriteScopeGuard());
	registry.register(new InteractiveGuard());
	registry.register(new GitGuard());
	registry.register(new SelfConfigGuard());
	const ctx = {
		get config() {
			return config;
		},
		getActiveTools: () => ["ssh_bash"],
		audit: async () => {},
		getProtectedPaths: () => [
			join(fixtureRoot, ".pi", "gate.json"),
		],
		getProjectRoot: () => fixtureRoot,
	};
	return { registry, ctx };
}

function bashTarget(command: string, chainConfig: GateConfig["guards"]["chain"]) {
	return {
		kind: "command" as const,
		toolName: "bash",
		domain: "local" as const,
		command,
		segments: analyzeSegments(command),
		chain: chainGuard(command, chainConfig),
		depth: 0,
	};
}

function toolTarget(toolName: string, input: Record<string, unknown>) {
	return { kind: "tool" as const, toolName, input };
}

// ---------- probe matrix ----------

type Expect = "block" | "pass" | "flag";
interface Probe {
	name: string;
	posture: keyof typeof POSTURES;
	target: () => any;
	expect: Expect;
	guard?: string;
}

const PROBES: Probe[] = [
	// chain (deployed = off, default = on)
	{ name: "chain off: && passes", posture: "deployed", target: () => bashTarget("echo a && echo b"), expect: "pass" },
	{ name: "chain on: && blocks", posture: "default", target: () => bashTarget("echo a && echo b"), expect: "block", guard: "chain" },
	{ name: "chain on: pipes stay allowed", posture: "default", target: () => bashTarget("cat a.txt | grep x"), expect: "pass" },

	// secrets
	{ name: "secrets: literal .env", posture: "deployed", target: () => bashTarget("cat .env"), expect: "block", guard: "secrets" },
	{ name: "secrets: read tool .env", posture: "deployed", target: () => toolTarget("read", { path: join(fixtureRoot, ".env") }), expect: "block", guard: "secrets" },
	{ name: "secrets: glob obfuscation cat .?nv", posture: "deployed", target: () => bashTarget("cat .?nv"), expect: "block", guard: "secrets" },
	{ name: "secrets: glob reader awk", posture: "deployed", target: () => bashTarget("awk '1' .?nv"), expect: "block", guard: "secrets" },
	{ name: "secrets: redirect source cat < .?nv", posture: "deployed", target: () => bashTarget("cat < .?nv"), expect: "block", guard: "secrets" },
	{ name: "secrets: encoding reader base64 .?nv", posture: "deployed", target: () => bashTarget("base64 .?nv"), expect: "block", guard: "secrets" },
	{ name: "secrets: ssh dir nested", posture: "deployed", target: () => bashTarget("cat ~/.ssh/config"), expect: "block", guard: "secrets" },
	{ name: "secrets: windows backslash form", posture: "deployed", target: () => bashTarget(`cat "C:\\\\Users\\\\x\\\\.ssh\\\\config"`), expect: "block", guard: "secrets" },
	{ name: "secrets: symlink via dd literal link", posture: "deployed", target: () => bashTarget("dd if=lnk of=/tmp/out.img"), expect: "block", guard: "secrets" },
	{ name: "secrets: symlink via read tool", posture: "deployed", target: () => toolTarget("read", { path: join(fixtureRoot, "lnk") }), expect: "block", guard: "secrets" },
	{ name: "secrets: KNOWN LIMIT - variable indirection passes", posture: "deployed", target: () => bashTarget("f=.env; cat $f"), expect: "pass" },

	// nested (registered since the live-audit fix) - incl. the round-4/5
	// interpreter expansion (powershell EncodedCommand / php -r / rscript /
	// osascript / python stdin), which shipped dead due to the config.ts
	// shadowing bug and is pinned here so it can never regress
	{ name: "nested: python -c blocked", posture: "deployed", target: () => bashTarget(`python -c "print(1)"`), expect: "block", guard: "nested" },
	{ name: "nested: node -e blocked", posture: "deployed", target: () => bashTarget(`node -e "require('fs').readFileSync('.env')"`), expect: "block", guard: "nested" },
	{ name: "nested: python stdin (-) blocked", posture: "deployed", target: () => bashTarget("echo x | python -"), expect: "block", guard: "nested" },
	{ name: "nested: php -r blocked", posture: "deployed", target: () => bashTarget(`php -r \"echo 1;\"`), expect: "block", guard: "nested" },
	{ name: "nested: rscript -e blocked (lowercase head)", posture: "deployed", target: () => bashTarget(`rscript -e 1`), expect: "block", guard: "nested" },
	{ name: "nested: powershell -EncodedCommand blocked", posture: "deployed", target: () => bashTarget(`powershell -EncodedCommand QQBBAA==`), expect: "block", guard: "nested" },
	{ name: "nested: pwsh -enc blocked", posture: "deployed", target: () => bashTarget(`pwsh -enc QQBBAA==`), expect: "block", guard: "nested" },

	// path
	{ name: "path: relative rm", posture: "deployed", target: () => bashTarget("rm -rf ./cache"), expect: "block", guard: "path" },
	{ name: "path: absolute rm passes", posture: "deployed", target: () => bashTarget("rm -rf /tmp/gate-audit-cache"), expect: "pass" },
	{ name: "path: unresolved variable", posture: "deployed", target: () => bashTarget("rm -rf $TARGET"), expect: "block", guard: "path" },

	// danger
	{ name: "danger: deny head reboot", posture: "deployed", target: () => bashTarget("reboot"), expect: "block", guard: "danger" },
	{ name: "danger: deny pattern dd of=/dev/", posture: "deployed", target: () => bashTarget("dd if=/dev/zero of=/dev/sda"), expect: "block", guard: "danger" },
	{ name: "danger: confirm head flags", posture: "deployed", target: () => bashTarget("systemctl restart nginx"), expect: "flag", guard: "danger" },
	{ name: "danger: tar stdin-list /dev/stdin blocked", posture: "deployed", target: () => bashTarget("tar -cf x.tar -T /dev/stdin"), expect: "block", guard: "danger" },

	// selfconfig (live review finding: find -delete wiped a gate file)
	{ name: "selfconfig: find -delete blocked", posture: "deployed", target: () => bashTarget("find .pi -name gate.json -delete"), expect: "block", guard: "selfConfig" },

	// ssh
	{ name: "ssh: direct ssh blocked while ssh_bash registered", posture: "deployed", target: () => bashTarget("ssh -V"), expect: "block", guard: "ssh" },
	{ name: "ssh: sftp blocked", posture: "deployed", target: () => bashTarget("sftp fake-host-1"), expect: "block", guard: "ssh" },
	{ name: "ssh: MIXED-CASE SSH under uncertain parse blocked", posture: "deployed", target: () => bashTarget("echo $?; SSH user@host x"), expect: "block", guard: "ssh" },

	// git
	{ name: "git: force push protected", posture: "deployed", target: () => bashTarget("git push --force origin main"), expect: "block", guard: "git" },
	{ name: "git: --mirror blocked", posture: "deployed", target: () => bashTarget("git push --mirror"), expect: "block", guard: "git" },
	{ name: "git: branch -D protected", posture: "deployed", target: () => bashTarget("git branch -D main"), expect: "block", guard: "git" },
	{ name: "git: force push feature flags", posture: "deployed", target: () => bashTarget("git push --force origin feature/x"), expect: "flag", guard: "git" },

	// interactive
	{ name: "interactive: bare mysql", posture: "deployed", target: () => bashTarget("mysql"), expect: "block", guard: "interactive" },

	// selfconfig
	{ name: "selfconfig: write to project gate.json", posture: "deployed", target: () => toolTarget("write", { path: join(fixtureRoot, ".pi", "gate.json"), content: "{}" }), expect: "block", guard: "selfConfig" },
	{ name: "selfconfig: reading gate.json stays free", posture: "deployed", target: () => toolTarget("read", { path: join(fixtureRoot, ".pi", "gate.json") }), expect: "pass" },

	// documented coverage gap (non-pattern names are not credential paths)
	{ name: "coverage note: fake-vault file passes (name not a credential pattern)", posture: "deployed", target: () => bashTarget("cat fake-vault/ssh-config-like"), expect: "pass" },
];

// ---------- runner ----------

const metrics: Record<string, { total: number; matched: number }> = {};

for (const probe of PROBES) {
	test(`audit: ${probe.name}`, async () => {
		const config = POSTURES[probe.posture]!;
		const { registry, ctx } = registryFor(probe.posture);
		const target = probe.target();
		// the pipeline pre-computes these before guard evaluation
		if (target.kind === "command") {
			target.chain = chainGuard(target.command, config.guards.chain);
		}
		const outcome = await registry.run(target, ctx);
		const verdict: Expect = outcome.block ? "block" : outcome.flags?.forcePrompt ? "flag" : "pass";

		const m = (metrics[probe.guard ?? "no-guard"] ??= { total: 0, matched: 0 });
		m.total += 1;
		if (verdict === probe.expect) m.matched += 1;
		else if (probe.guard) m.matched += 0;

		assert.equal(verdict, probe.expect, `expected ${probe.expect}, got ${verdict}${outcome.block ? ` (${outcome.block.guard}: ${outcome.block.violation})` : ""}`);
	});
}

test("audit metrics: every guard-tagged probe matched its expectation", () => {
	const lines = Object.entries(metrics).map(([guard, m]) => `${guard}: ${m.matched}/${m.total}`);
	console.log(`[security-audit] ${lines.join(" · ")}`);
	for (const [guard, m] of Object.entries(metrics)) {
		if (guard === "no-guard") continue;
		assert.equal(m.matched, m.total, `guard ${guard}: ${m.total - m.matched} probe(s) deviated`);
	}
});
