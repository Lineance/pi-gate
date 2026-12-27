import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { homedir } from "node:os";
import { globToRegExp } from "./gate/glob.ts";
import type { ChainGuardConfig } from "./gate/chain-guard.ts";

export type ToolPolicy = "allow" | "gate" | "deny";
export type ApprovalLevel = "once" | "session" | "project" | "auto";

export interface AllowlistRule {
	/** Which command tools this rule applies to (subset of commandTools). */
	tools: string[];
	/** Executable head (resolved through wrappers). */
	head: string;
	/** Allowed first non-flag positional tokens. Omit = any. */
	subs?: string[];
	/** Path-like args must match one of these globs. Omit = any. */
	paths?: string[];
	/** ssh target must match one of these globs. Omit = any. */
	targets?: string[];
	/** Allow `>` / `>>` redirection for this rule (default false). */
	redirect?: boolean;
}

export interface ChainSection extends ChainGuardConfig {}

export interface AllowlistSection {
	enabled: boolean;
	allow: AllowlistRule[];
	allowWrapped: boolean;
}

export interface SshSection {
	enabled: boolean;
	/** "gate": scp/rsync pass SshGuard and flow through the rest of the chain. "block": transfers denied. */
	transfer: "gate" | "block";
	transferAllow: string[];
	/** Tool names that count as the sanctioned remote path. SshGuard only blocks when one is active. */
	sshTools: string[];
}

export interface PathSection {
	enabled: boolean;
	destructive: string[];
	allowTilde: boolean;
}

export interface DangerSection {
	enabled: boolean;
	deny: string[];
	denyPatterns: string[];
	confirm: string[];
}

export interface SecretsSection {
	enabled: boolean;
	patterns: string[];
	/** Also scan path-like args inside command segments. */
	commandArgs: boolean;
}

export interface WriteScopeSection {
	enabled: boolean;
	/** Write-target globs. Enabled + empty scopes = write lockdown. */
	scopes: string[];
}

export interface InteractiveSection {
	enabled: boolean;
	/** Always block these heads. */
	heads: string[];
	/** Block when invoked with zero args (bare REPL). */
	replHeads: string[];
}

export interface GitSection {
	enabled: boolean;
	protectedBranches: string[];
}

export interface GuardsConfig {
	chain: ChainSection;
	allowlist: AllowlistSection;
	ssh: SshSection;
	path: PathSection;
	danger: DangerSection;
	secrets: SecretsSection;
	writeScope: WriteScopeSection;
	interactive: InteractiveSection;
	git: GitSection;
	[extra: string]: unknown;
}

export interface RetryGuardConfig {
	enabled: boolean;
	maxConsecutiveBlocks: number;
	action: "abort" | "halt" | "notify";
}

export interface ApprovalConfig {
	levels: { default: ApprovalLevel } & Record<string, ApprovalLevel>;
}

export interface OpsGateConfig {
	version: 2;
	enabled: boolean;
	tools: { default: ToolPolicy } & Record<string, ToolPolicy>;
	commandTools: string[];
	absolutePathTools: string[];
	guards: GuardsConfig;
	retryGuard: RetryGuardConfig;
	approval: ApprovalConfig;
	promptRules: { enabled: boolean; text?: string };
	audit: { enabled: boolean };
}

const INTERACTIVE_HEADS = ["vim", "vi", "nano", "emacs", "less", "more", "top", "htop", "ftp", "telnet"];
const REPL_HEADS = ["python", "python3", "node", "deno", "irb", "julia", "R", "ghci", "mysql", "psql", "sqlite3", "mongo", "mongosh"];

export const DEFAULT_CONFIG: OpsGateConfig = {
	version: 2,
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
	guards: {
		chain: { enabled: true, mode: "block", allowPipes: true, allowArithmetic: false, allowHeredoc: false },
		allowlist: { enabled: false, allow: [], allowWrapped: false },
		ssh: {
			enabled: true,
			transfer: "gate",
			transferAllow: ["scp", "rsync"],
			sshTools: ["ssh_bash"],
		},
		path: {
			enabled: true,
			destructive: ["rm", "cp", "mv", "chmod", "chown", "chgrp", "ln", "tee", "dd", "truncate", "shred", "install", "mkfifo", "rmdir", "scp", "rsync"],
			allowTilde: true,
		},
		danger: {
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
		secrets: {
			enabled: true,
			patterns: [".env*", "*.pem", "*.key", "id_rsa*", "id_ed25519*", "*.p12", ".ssh/**", "credentials*"],
			commandArgs: true,
		},
		writeScope: { enabled: false, scopes: [] },
		interactive: { enabled: true, heads: INTERACTIVE_HEADS, replHeads: REPL_HEADS },
		git: { enabled: true, protectedBranches: ["main", "master", "release/*"] },
	},
	retryGuard: { enabled: true, maxConsecutiveBlocks: 3, action: "abort" },
	approval: { levels: { default: "session" } },
	promptRules: { enabled: false },
	audit: { enabled: true },
};

const VALID_POLICIES = new Set<ToolPolicy>(["allow", "gate", "deny"]);
const VALID_CHAIN_MODES = new Set(["block", "downgrade", "off"]);
const VALID_LEVELS = new Set<ApprovalLevel>(["once", "session", "project", "auto"]);
const VALID_RETRY_ACTIONS = new Set(["abort", "halt", "notify"]);

export function globalConfigPath(): string {
	return join(homedir(), ".pi", "agent", "ops-gate.json");
}

export function projectConfigPath(projectRoot: string): string {
	return join(projectRoot, ".pi", "ops-gate.json");
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Deep merge: objects merge recursively; arrays and scalars replace. */
export function deepMerge<T>(base: T, override: unknown): T {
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

function checkGlobs(where: string, globs: unknown): void {
	if (!Array.isArray(globs)) throw new Error(`ops-gate config: ${where} must be an array`);
	for (const g of globs) {
		if (typeof g !== "string") throw new Error(`ops-gate config: ${where} entries must be strings`);
		globToRegExp(g); // throws on pathological input
	}
}

export function validateConfig(config: OpsGateConfig): void {
	if (config.version !== 2) throw new Error(`ops-gate config: unsupported version ${config.version}`);
	if (typeof config.enabled !== "boolean") throw new Error("ops-gate config: enabled must be boolean");
	for (const [tool, policy] of Object.entries(config.tools)) {
		if (!VALID_POLICIES.has(policy as ToolPolicy)) {
			throw new Error(`ops-gate config: tools."${tool}" must be allow|gate|deny, got: ${policy}`);
		}
	}
	if (!Array.isArray(config.commandTools)) throw new Error("ops-gate config: commandTools must be an array");
	if (!Array.isArray(config.absolutePathTools)) throw new Error("ops-gate config: absolutePathTools must be an array");

	const chain = config.guards.chain;
	if (!VALID_CHAIN_MODES.has(chain.mode)) {
		throw new Error(`ops-gate config: guards.chain.mode must be block|downgrade|off, got: ${chain.mode}`);
	}

	const al = config.guards.allowlist;
	if (!Array.isArray(al.allow)) throw new Error("ops-gate config: guards.allowlist.allow must be an array");
	for (const rule of al.allow) {
		if (!Array.isArray(rule.tools) || rule.tools.length === 0) {
			throw new Error("ops-gate config: allowlist rule.tools must be a non-empty array");
		}
		for (const t of rule.tools) {
			if (!config.commandTools.includes(t)) {
				throw new Error(`ops-gate config: allowlist rule tool "${t}" is not in commandTools`);
			}
		}
		if (typeof rule.head !== "string" || rule.head.length === 0) {
			throw new Error("ops-gate config: allowlist rule.head must be a non-empty string");
		}
		checkGlobs("allowlist rule.paths", rule.paths ?? []);
		checkGlobs("allowlist rule.targets", rule.targets ?? []);
	}

	checkGlobs("guards.secrets.patterns", config.guards.secrets.patterns);
	checkGlobs("guards.writeScope.scopes", config.guards.writeScope.scopes);

	const danger = config.guards.danger;
	for (const pattern of danger.denyPatterns) {
		try {
			new RegExp(pattern);
		} catch (e) {
			throw new Error(`ops-gate config: guards.danger.denyPatterns has invalid regex ${pattern}: ${e instanceof Error ? e.message : e}`);
		}
	}

	const levels = config.approval.levels;
	for (const [tool, level] of Object.entries(levels)) {
		if (!VALID_LEVELS.has(level as ApprovalLevel)) {
			throw new Error(`ops-gate config: approval.levels."${tool}" must be once|session|project|auto, got: ${level}`);
		}
	}

	const retry = config.retryGuard;
	if (!VALID_RETRY_ACTIONS.has(retry.action)) {
		throw new Error(`ops-gate config: retryGuard.action must be abort|halt|notify, got: ${retry.action}`);
	}
	if (!Number.isInteger(retry.maxConsecutiveBlocks) || retry.maxConsecutiveBlocks < 1) {
		throw new Error("ops-gate config: retryGuard.maxConsecutiveBlocks must be an integer >= 1");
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
 * Merge defaults + global raw + project raw and validate — without touching disk.
 * Exported so ops_gate_policy can validate a proposed patch before showing it.
 */
export function simulateConfig(globalRaw: unknown, projectRaw: unknown): OpsGateConfig {
	let config = deepMerge(DEFAULT_CONFIG, globalRaw);
	if (projectRaw !== null && projectRaw !== undefined) config = deepMerge(config, projectRaw);
	validateConfig(config);
	return config;
}

export interface LoadOptions {
	/** Replace the global config layer with this exact file path. */
	globalPath?: string;
}

/** Load and merge global + project config. Throws on validation failure (fail-closed at startup). */
export async function loadOpsGateConfig(projectRoot: string | null, options?: LoadOptions): Promise<LoadedConfig> {
	const gPath = options?.globalPath ?? globalConfigPath();
	const pPath = projectRoot ? projectConfigPath(projectRoot) : null;
	const globalRaw = await readConfigFile(gPath);
	const projectRaw = pPath ? await readConfigFile(pPath) : null;
	const config = simulateConfig(globalRaw, projectRaw);
	return { config, sources: { global: gPath, project: pPath && existsSync(pPath) ? pPath : null } };
}

export { readConfigFile };
