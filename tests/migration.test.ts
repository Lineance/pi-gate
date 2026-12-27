import { test } from "node:test";
import assert from "node:assert/strict";
import { readPolicyMigrated, resolveStorePaths } from "../src/policy/store.ts";
import { getTrustPath, readTrust } from "../src/policy/trust.ts";
import { mkdtempSync, mkdirSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

test("readPolicyMigrated: new file wins", async () => {
	const dir = mkdtempSync(join(tmpdir(), "gate-mig-"));
	const newFile = join(dir, "new.json");
	const legacyFile = join(dir, "legacy.json");
	writeFileSync(newFile, JSON.stringify({ version: 2, updatedAt: "t", grants: [{ fingerprint: "new", target: "t", commandPreview: "p", createdAt: "c", domain: "ssh" }] }));
	writeFileSync(legacyFile, JSON.stringify({ version: 2, updatedAt: "t", grants: [{ fingerprint: "old", target: "t", commandPreview: "p", createdAt: "c", domain: "ssh" }] }));
	const policy = await readPolicyMigrated(newFile, [legacyFile]);
	assert.equal(policy.grants[0].fingerprint, "new");
});

test("readPolicyMigrated: falls back to legacy when new missing", async () => {
	const dir = mkdtempSync(join(tmpdir(), "gate-mig-"));
	const legacyFile = join(dir, "ssh-policy-global.json");
	writeFileSync(legacyFile, JSON.stringify({ version: 2, updatedAt: "t", grants: [{ fingerprint: "abc123", target: "u@h", commandPreview: "df -h", createdAt: "c", domain: "ssh" }] }));
	const policy = await readPolicyMigrated(join(dir, "gate-grants.json"), [legacyFile]);
	assert.equal(policy.grants.length, 1);
	assert.equal(policy.grants[0].fingerprint, "abc123");
});

test("readPolicyMigrated: empty when neither exists", async () => {
	const dir = mkdtempSync(join(tmpdir(), "gate-mig-"));
	const policy = await readPolicyMigrated(join(dir, "a.json"), [join(dir, "b.json")]);
	assert.deepEqual(policy.grants, []);
});

test("resolveStorePaths uses gate names with legacy fallbacks", () => {
	const existing = mkdtempSync(join(tmpdir(), "ops-gate-roots-")); // must exist: realpathSync is called on it
	const paths = resolveStorePaths(existing);
	assert.ok(paths.globalPath.endsWith("gate-grants.json"));
	assert.ok(paths.projectPath.endsWith("gate-grants.json"));
	assert.ok(paths.legacyGlobalPaths.some((p) => p.includes("ssh-policy-global.json")));
	assert.ok(paths.legacyProjectPaths.some((p) => p.includes("ssh-bash-permissions.json")));
});

test("trust path renamed to gate-trust.json with legacy fallback", async () => {
	assert.ok(getTrustPath().endsWith("gate-trust.json"));
	// readTrust with no files present returns empty without throwing
	const prev = process.env.HOME;
	const dir = mkdtempSync(join(tmpdir(), "gate-trust-"));
	process.env.HOME = dir;
	process.env.USERPROFILE = dir;
	try {
		const trust = await readTrust();
		assert.deepEqual(trust.trustedProjects, []);
	} finally {
		process.env.HOME = prev;
		process.env.USERPROFILE = prevProfile(prev);
	}
	function prevProfile(prev: string | undefined) {
		return prev ?? "";
	}
});

test("trust migration: legacy ssh-policy-trust.json is honored", async () => {
	const dir = mkdtempSync(join(tmpdir(), "gate-trust-"));
	const agentDir = join(dir, ".pi", "agent");
	mkdirSync(agentDir, { recursive: true });
	// legacy file with a valid trust entry for the sandbox dir itself
	// (store it as realpathSync() sees it — the invariant re-realpaths on read)
	const crypto = await import("node:crypto");
	// Windows: fs.realpathSync (JS walker) keeps 8.3 short names while
	// fs.promises.realpath (native) resolves them — the trust invariant
	// compares against the NATIVE realpath, so store that form.
	const { realpath } = await import("node:fs/promises");
	const real = await realpath(dir);
	const projectId = crypto.createHash("sha256").update(real).digest("hex");
	writeFileSync(join(agentDir, "ssh-policy-trust.json"), JSON.stringify({
		version: 1,
		updatedAt: "t",
		trustedProjects: [{ projectId, projectRootRealpath: real, createdAt: "c" }],
	}));
	const prev = process.env.HOME;
	process.env.HOME = dir;
	process.env.USERPROFILE = dir;
	try {
		const trust = await readTrust();
		assert.equal(trust.trustedProjects.length, 1);
		assert.equal(existsSync(join(agentDir, "gate-trust.json")), false); // legacy kept, not rewritten
	} finally {
		process.env.HOME = prev;
		process.env.USERPROFILE = prev ?? "";
	}
});

import { realpathSync } from "node:fs";
