import { test } from "node:test";
import assert from "node:assert/strict";
import { chainGuard, formatChainViolations, DEFAULT_CHAIN_CONFIG } from "../src/gate/chain-guard.ts";

const cfg = DEFAULT_CHAIN_CONFIG;

test("single simple commands pass", () => {
	for (const cmd of ["df -h", "systemctl status nginx", "echo x > /tmp/f", "FOO=bar cmd --arg", "cat /var/log/syslog"]) {
		const v = chainGuard(cmd, cfg);
		assert.ok(v.ok, `${cmd} should pass, got: ${formatChainViolations(v.violations)}`);
	}
});

test("quoted separators do not trigger violations", () => {
	assert.ok(chainGuard('echo "a && b; c"', cfg).ok);
	assert.ok(chainGuard("grep 'error; timeout' log", cfg).ok);
});

test("statement separators block", () => {
	assert.equal(chainGuard("df -h; du -sh /", cfg).ok, false);
	assert.equal(chainGuard("a\nb", cfg).ok, false);
	assert.equal(chainGuard("cd /var && tail syslog", cfg).ok, false);
	assert.equal(chainGuard("a || b", cfg).ok, false);
});

test("background execution blocks", () => {
	const v = chainGuard("sleep 10 &", cfg);
	assert.equal(v.ok, false);
	assert.ok(v.violations.some((x) => x.kind === "background"));
});

test("pipes pass with allowPipes:true", () => {
	assert.ok(chainGuard("dmesg | grep -i err", cfg).ok);
});

test("pipes block with allowPipes:false", () => {
	const strict = { ...cfg, allowPipes: false };
	const v = chainGuard("dmesg | grep -i err", strict);
	assert.equal(v.ok, false);
	assert.ok(v.violations.some((x) => x.kind === "pipeline"));
});

test("subshell, control flow, functions block", () => {
	assert.equal(chainGuard("(cd /tmp; make)", cfg).ok, false);
	assert.equal(chainGuard("for i in 1 2; do echo $i; done", cfg).ok, false);
	assert.equal(chainGuard("if true; then echo; fi", cfg).ok, false);
	assert.equal(chainGuard("f() { echo; }", cfg).ok, false);
});

test("command substitution blocks (even inside quotes-in-args)", () => {
	const v = chainGuard("echo $(date)", cfg);
	assert.equal(v.ok, false);
	assert.ok(v.violations.some((x) => x.kind === "command_substitution"));
});

test("heredoc blocks; here-string fails closed via parse error", () => {
	assert.equal(chainGuard("cat <<EOF\nhi\nEOF", cfg).ok, false);
	assert.equal(chainGuard("cat <<< str", cfg).ok, false);
});

test("line continuations are single commands", () => {
	assert.ok(chainGuard("echo hello \\\nworld", cfg).ok);
});

test("unparseable input fails closed", () => {
	const v = chainGuard("echo 'unterminated", cfg);
	assert.equal(v.ok, false);
	assert.ok(v.violations.some((x) => x.kind === "uncertain"));
});

test("empty command fails", () => {
	assert.equal(chainGuard("", cfg).ok, false);
});

test("mode=off skips chain checking", () => {
	const off = { ...cfg, mode: "off" as const };
	// off mode still returns verdict; caller skips. Verdict itself remains accurate:
	assert.equal(chainGuard("a; b", off).ok, false);
});
