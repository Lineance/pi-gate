import { test } from "node:test";
import assert from "node:assert/strict";
import { routeTool, commandDomain } from "../src/gate/router.ts";
import { sshGuard } from "../src/gate/ssh-guard.ts";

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
	assert.equal(commandDomain("ssh_write"), "ssh");
	assert.equal(commandDomain("bash"), "local");
});

test("sshGuard blocks ssh family in local bash (incl. wrappers)", () => {
	assert.equal(sshGuard("ssh user@host uptime", true).blocked, true);
	assert.equal(sshGuard("sudo -- ssh user@host", true).blocked, true);
	assert.equal(sshGuard("\\scp file host:/tmp", true).blocked, true);
	assert.equal(sshGuard("df -h", true).blocked, false);
});

test("sshGuard fail-closed on parse failure", () => {
	assert.equal(sshGuard("echo 'unterminated", true).blocked, true);
});

test("sshGuard disabled is a no-op", () => {
	assert.equal(sshGuard("ssh user@host", false).blocked, false);
});
