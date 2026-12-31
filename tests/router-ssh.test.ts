import { test } from "node:test";
import assert from "node:assert/strict";
import { routeTool, commandDomain } from "../src/gate/router.ts";
import { SshGuard } from "../src/gate/guards/ssh.ts";
import { analyzeSegments } from "../src/gate/segments.ts";
import { chainGuard, DEFAULT_CHAIN_CONFIG } from "../src/gate/chain-guard.ts";
import { DEFAULT_CONFIG } from "../src/config.ts";

const tools = { default: "allow", bash: "gate", ssh_bash: "gate", web_fetch: "deny" };

test("explicit tool policy wins", () => {
	assert.equal(routeTool("bash", tools).policy, "gate");
	assert.equal(routeTool("web_fetch", tools).policy, "deny");
	assert.equal(routeTool("web_fetch", tools).source, "tool");
});

test("unlisted tools fall back to default", () => {
	const r = routeTool("grep", tools);
	assert.equal(r.policy, "allow");
	assert.equal(r.source, "default");
});

test("malformed config fails closed to gate", () => {
	assert.equal(routeTool("bash", { default: "banana" } as any).policy, "gate");
	assert.equal(routeTool("bash", {} as any).policy, "gate");
});

test("command domain: ssh_* is remote, others local", () => {
	assert.equal(commandDomain("ssh_bash"), "ssh");
	assert.equal(commandDomain("bash"), "local");
});

// ---------- SshGuard v2 ----------

const guard = new SshGuard();

function ctx(activeTools: string[]) {
	return {
		config: DEFAULT_CONFIG,
		getActiveTools: () => activeTools,
		audit: async () => {},
	} as any;
}

function localTarget(command: string) {
	return {
		kind: "command" as const,
		toolName: "bash",
		domain: "local" as const,
		command,
		segments: analyzeSegments(command),
		chain: chainGuard(command, DEFAULT_CHAIN_CONFIG),
	};
}

async function verdict(command: string, active = ["ssh_bash"]) {
	return await guard.check(localTarget(command), ctx(active)) as any;
}

test("execution channel blocked when ssh_bash is registered", async () => {
	assert.equal((await verdict("ssh user@host uptime")).action, "block");
	assert.equal((await verdict("sudo -- ssh user@host cmd")).action, "block");
	assert.equal((await verdict("\\ssh user@host")).action, "block");
	assert.equal((await verdict("sshpass -p x ssh host")).action, "block");
});

test("transfer channel: escaped \\scp passes SshGuard (later guards still apply)", async () => {
	assert.equal((await verdict("\\scp file host:/tmp")).action, "pass");
});

test("execution channel stands down when no ssh tool is registered", async () => {
	const v = await verdict("ssh user@host uptime", ["bash"]);
	assert.equal(v.action, "pass");
});

test("transfer stand-down: uncertain parse with allowed scp passes SshGuard (live finding)", async () => {
	// regression: this exact operator command was blocked - analyzeSegments
	// marked it uncertain (\$? in the trailing echo) and the legacy fallback
	// matcher is transfer-blind (scp matches the ssh-family keyword set)
	const cmd = 'scp "/d/MainFolder/Desktop/数字逻辑与计算机组成原理/PPT/DL&CO第2章.pdf" "rasp:/tmp/_scptest.pdf" && ls -la /tmp/_scptest.pdf 2>/dev/null; echo "local_exit=$?"';
	assert.equal(analyzeSegments(cmd).uncertain, true, "precondition: parse is uncertain");
	const v = await verdict(cmd);
	assert.equal(v.action, "pass", "allowed transfer stands down under uncertain parse");
});

test("transfer stand-down: execution channel still blocks under uncertain parse", async () => {
	const cmd = "echo $?; ssh user@host x";
	assert.equal(analyzeSegments(cmd).uncertain, true, "precondition: parse is uncertain");
	const v = await verdict(cmd);
	assert.equal(v.action, "block");
});

test("transfer stand-down: MIXED-CASE execution channel still blocks under uncertain parse", async () => {
	// regression (review finding): the stand-down executionChannel check was
	// case-sensitive, so 'SSH' slipped through where 'ssh' would have blocked
	const cmd = "echo $?; SSH user@host x";
	assert.equal(analyzeSegments(cmd).uncertain, true);
	const v = await verdict(cmd);
	assert.equal(v.action, "block");
});

test("transfer stand-down: transfer=block still blocks uncertain scp", async () => {
	const cfg = { ...DEFAULT_CONFIG, guards: { ...DEFAULT_CONFIG.guards, ssh: { ...DEFAULT_CONFIG.guards.ssh, transfer: "block" as const } } };
	const cmd = "echo $?; scp /tmp/a host:/tmp/b";
	const gctx = { config: cfg, getActiveTools: () => ["ssh_bash"], audit: async () => {} } as any;
	const t = { kind: "command" as const, toolName: "bash", domain: "local" as const, command: cmd, segments: analyzeSegments(cmd), chain: null };
	const v = await guard.check(t, gctx) as any;
	assert.equal(v.action, "block");
});

test("sftp blocked (interactive transfer)", async () => {
	const v = await verdict("sftp user@host");
	assert.equal(v.action, "block");
});

test("transfer channel (scp/rsync) passes SshGuard when transfer=gate", async () => {
	assert.equal((await verdict("scp backup.tar.gz deploy@prod-1:/var/backups/")).action, "pass");
	assert.equal((await verdict("rsync -av /srv/app deploy@prod-1:/srv/")).action, "pass");
});

test("transfer channel blocked when transfer=block", async () => {
	const cfg = { ...DEFAULT_CONFIG, guards: { ...DEFAULT_CONFIG.guards, ssh: { ...DEFAULT_CONFIG.guards.ssh, transfer: "block" as const } } };
	const v = await guard.check(localTarget("scp a host:/b"), {
		config: cfg,
		getActiveTools: () => ["ssh_bash"],
		audit: async () => {},
	} as any);
	assert.equal(v.action, "block");
});

test("non-ssh commands pass; parse failures fail closed (when registered)", async () => {
	assert.equal((await verdict("df -h")).action, "pass");
	// analyzer semantics: parse failure = cannot confirm absence of ssh = block
	const unc = await verdict("echo 'unterminated");
	assert.equal(unc.action, "block");
	const uncSsh = await verdict("echo 'unterminated ssh");
	assert.equal(uncSsh.action, "block");
});

test("ssh tools themselves are not local targets", () => {
	assert.equal(guard.appliesTo({ kind: "command", toolName: "ssh_bash", domain: "ssh", command: "x", segments: analyzeSegments("x"), chain: null }), false);
});
