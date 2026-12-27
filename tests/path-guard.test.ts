import { test } from "node:test";
import assert from "node:assert/strict";
import { pathGuardSegment, pathGuardToolInput } from "../src/gate/path-guard.ts";
import { DEFAULT_CONFIG } from "../src/config.ts";

const pg = DEFAULT_CONFIG.pathGuard;

function seg(head: string, args: string[]) {
	return { head, args };
}

test("absolute paths pass", () => {
	assert.deepEqual(pathGuardSegment(seg("rm", ["-rf", "/tmp/cache"]), pg), []);
	assert.deepEqual(pathGuardSegment(seg("rm", ["-rf", "~/cache"]), pg), []);
});

test("relative paths block", () => {
	const v = pathGuardSegment(seg("rm", ["-rf", "./cache"]), pg);
	assert.equal(v.length, 1);
	assert.equal(v[0].reason, "relative_path");
	assert.ok(pathGuardSegment(seg("rm", ["../data"]), pg).length > 0);
	assert.ok(pathGuardSegment(seg("rm", ["cachedir"]), pg).some((x) => x.reason === "relative_path"));
});

test("variables and globs block", () => {
	assert.ok(pathGuardSegment(seg("rm", ["$TARGET"]), pg).some((x) => x.reason === "unresolved_variable"));
	assert.ok(pathGuardSegment(seg("rm", ["-rf", "/tmp/*"]), pg).some((x) => x.reason === "unquoted_glob"));
});

test("flags and numbers skipped; -- switches to operands", () => {
	assert.deepEqual(pathGuardSegment(seg("chmod", ["-R", "755", "/srv/app"]), pg), []);
	assert.deepEqual(pathGuardSegment(seg("chmod", ["--reference=/etc/a", "/srv/b"]), pg), []);
	assert.ok(pathGuardSegment(seg("dd", ["--", "relative.img"]), pg).length > 0);
});

test("non-destructive commands are not checked", () => {
	assert.deepEqual(pathGuardSegment(seg("tail", ["-n", "100", "syslog"]), pg), []);
	assert.deepEqual(pathGuardSegment(seg("grep", ["foo", "./bar"]), pg), []);
});

test("disabled guard is a no-op", () => {
	assert.deepEqual(pathGuardSegment(seg("rm", ["./x"]), { ...pg, enabled: false }), []);
});

test("remote file tool paths must be absolute", () => {
	assert.equal(pathGuardToolInput("ssh_write", "/etc/nginx/nginx.conf", DEFAULT_CONFIG.absolutePathTools, true), null);
	assert.equal(pathGuardToolInput("ssh_write", "~/x.conf", DEFAULT_CONFIG.absolutePathTools, true), null);
	const v = pathGuardToolInput("ssh_edit", "nginx/nginx.conf", DEFAULT_CONFIG.absolutePathTools, true);
	assert.equal(v?.reason, "relative_path");
	// local write/edit (relative paths normal in workspace) not in list
	assert.equal(pathGuardToolInput("write", "src/a.ts", DEFAULT_CONFIG.absolutePathTools, true), null);
});
