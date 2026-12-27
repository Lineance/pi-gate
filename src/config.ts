import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { homedir } from "node:os";
import type { ChainGuardConfig } from "../gate/chain-guard.ts";

export type ToolPolicy = "allow" | "gate" | "deny";

export interface PathGuardConfig {
	enabled: boolean;
	/** Command heads whose path-like arguments must be absolute. */
	destructive: string[];
	allowTilde: boolean;
}

export interface DangerGuardConfig {
	enabled: boolean;
	/** Exact executable heads that are always blocked. */
	deny: string[];
	/** Regex-source strings blocked anywhere in the command string. */
	denyPatterns: string[];
	/** Executable heads that force an approval prompt on every call (grants are ignored). */
	confirm: string[];
}

export interface ApprovalConfig {
	/** Scopes offered in the approval prompt ("once" is always available). */
	scopes: Array<"session" | "project">;
}

export interface OpsGateConfig {
	version: 1;
	/** Master switch. false = plugin passes everything through untouched. */
	enabled: boolean;
	/** Three-state routing per tool name; `default` covers unlisted tools. */
	tools: { default: ToolPolicy } & Record<string, ToolPolicy>;
	/** Tools whose input.command is shell-parsed by the guard chain. */
	commandTools: string[];
	/** Tools whose input.path must be absolute (remote file tools: cwd-ambiguous). */
	absolutePathTools: string[];
	chainGuard: ChainGuardConfig;
	pathGuard: PathGuardConfig;
	dangerGuard: DangerGuardConfig;
	sshGuard: { enabled: boolean };
	approval: ApprovalConfig;
	/** System-prompt rule injection. OFF by default: the gate works without it. */
	promptRules: { enabled: boolean; text?: string };
	audit: { enabled: boolean };
}

export const DEFAULT_CONFIG: OpsGateConfig = {
	version: 1,
	enabled: true,
	tools: {
		default: "allow",
		bash: "gate",
		ssh_bash: "gate",
		ssh_write: "gate",
		ssh_edit: "gate",
		write: "gate",
		edit: "gate",
	},
	commandTools: ["bash", "ssh_bash"],
	absolutePathTools: ["ssh_write", "ssh_edit"],
	chainGuard: {
		mode: "block",
		allowPipes: true,
		allowArithmetic: false,
		allowHeredoc: false,
	},
	pathGuard: {
		enabled: true,
		destructive: ["rm", "cp", "mv", "chmod", "chown", "chgrp", "ln", "tee", "dd", "truncate", "shred", "install", "mkfifo", "rmdir"],
		allowTilde: true,
	},
	dangerGuard: {
		enabled: true,
		deny: [
			"reboot", "shutdown", "poweroff", "halt", "telinit",
			"mkfs", "mkfs.ext2", "mkfs.ext3", "mkfs.ext4", "mkfs.xfs", "mkfs.btrfs", "mkfs.vfat",
			"mkswap", "fdisk", "sfdisk", "parted", "blockdev", "wipefs", "swapoff",
		],
		denyPatterns: [
			"dd\\s+[^|;]*of=/dev/",
			":\\(\\)\\s*\\{.*\\};\\s*:",
			"chmod\\s+(-R\\s+)?777\\s+/(\\s|$)",
			">\\s*/dev/sd[a-z]",
		],
		confirm: [
			"systemctl", "service", "iptables", "nft", "ufw", "firewall-cmd",
			"kill", "pkill", "killall",
			"useradd", "userdel", "usermod", "groupadd", "groupdel", "passwd", "visudo",
			"mount", "umount", "swapon",
			"crontab", "at",
			"apt", "apt-get", "dnf", "yum", "zypper", "pacman", "dpkg", "rpm",
			"docker", "kubectl", "virsh",
		],
	},
	sshGuard: { enabled: true },
	approval: { scopes: ["session", "project"] },
	promptRules: { enabled: false },
	audit: { enabled: true },
};

const VALID_POLICIES = new Set<ToolPolicy>(["allow", "gate", "deny"]);
const VALID_MODES = new Set(["block", "downgrade", "off"]);

export function globalConfigPath(): string {
	return join(homedir(), ".pi", "agent", "ops-gate.json");
}

export function projectConfigPath(projectRoot: string): string {
	return join(projectRoot, ".pi", "ops-gate.json");
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Deep merge: objects merge recursively; arrays and scalars replace. */
function deepMerge<T>(base: T, override: unknown): T {
	if (!isPlainObject(override)) return base;
	const out: Record<string, unknown> = { ...(base as Record<string, unknown>) };
	for (const [key, value] of Object.entries(override)) {
		const current = out[key];
		if (isPlainObject(current) && isPlainObject(value)) {
			out[key] = deepMerge(current, value);
		} else if (value !== undefined) {
			out[key] = value;
		}
	}
	return out as T;
}

function validateConfig(config: OpsGateConfig): void {
	if (config.version !== 1) throw new Error(`ops-gate config: unsupported version ${config.version}`);
	for (const [tool, policy] of Object.entries(config.tools)) {
		if (!VALID_POLICIES.has(policy as ToolPolicy)) {
			throw new Error(`ops-gate config: tools."${tool}" must be allow|gate|deny, got: ${policy}`);
		}
	}
	if (!VALID_MODES.has(config.chainGuard.mode)) {
		throw new Error(`ops-gate config: chainGuard.mode must be block|downgrade|off, got: ${config.chainGuard.mode}`);
	}
	if (typeof config.chainGuard.allowPipes !== "boolean") {
		throw new Error("ops-gate config: chainGuard.allowPipes must be boolean");
	}
	if (!Array.isArray(config.commandTools)) throw new Error("ops-gate config: commandTools must be an array");
	if (!Array.isArray(config.absolutePathTools)) throw new Error("ops-gate config: absolutePathTools must be an array");
	if (!Array.isArray(config.pathGuard.destructive)) throw new Error("ops-gate config: pathGuard.destructive must be an array");
	for (const pattern of config.dangerGuard.denyPatterns) {
		try {
			new RegExp(pattern);
		} catch (e) {
			throw new Error(`ops-gate config: dangerGuard.denyPatterns has invalid regex ${pattern}: ${e instanceof Error ? e.message : e}`);
		}
	}
	for (const scope of config.approval.scopes) {
		if (scope !== "session" && scope !== "project") {
			throw new Error(`ops-gate config: approval.scopes entries must be session|project, got: ${scope}`);
		}
	}
}

async function readConfigFile(path: string): Promise<unknown> {
	if (!existsSync(path)) return null;
	const raw = await readFile(path, "utf-8");
	try {
		return JSON.parse(raw);
	} catch (e) {
		throw new Error(`ops-gate config: invalid JSON in ${path}: ${e instanceof Error ? e.message : e}`);
	}
}

export interface LoadedConfig {
	config: OpsGateConfig;
	sources: { global: string; project: string | null };
}

/**
 * Load and merge global + project config. Project overrides global.
 * Validation failure throws — callers treat that as fail-closed (see session_start).
 */
export async function loadOpsGateConfig(projectRoot: string | null): Promise<LoadedConfig> {
	const gPath = globalConfigPath();
	const pPath = projectRoot ? projectConfigPath(projectRoot) : null;

	const globalRaw = await readConfigFile(gPath);
	const projectRaw = pPath ? await readConfigFile(pPath) : null;

	let config = deepMerge(DEFAULT_CONFIG, globalRaw);
	if (projectRaw !== null) config = deepMerge(config, projectRaw);
	validateConfig(config);

	return { config, sources: { global: gPath, project: pPath && existsSync(pPath) ? pPath : null } };
}
