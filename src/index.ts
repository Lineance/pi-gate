import { constants as fsConstants, existsSync, statSync } from "node:fs";
import { lstat, mkdir, open, readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import {
	DEFAULT_CONFIG,
	applyProfile,
	deepMerge,
	globalConfigPath,
	loadGateConfig,
	projectConfigPath,
	readConfigFile,
	validateConfig,
	rulesStatePath,
	type AllowlistRule,
	type GateConfig,
	type GateProfile,
	type ToolPolicy,
} from "./config.ts";
import { assertRulebook, runRulebookFixtureTests, rulebookSha256, type Rulebook } from "./policy/rulebook.ts";
import { buildRuleBullets, gateStateNote, resolveSessionRules } from "./prompt/prompt-rules.ts";
import { registerGateCommand } from "./commands/gate.ts";
import { createApprovalGate } from "./gate/approval-gate.ts";
import { chainGuard } from "./gate/chain-guard.ts";
import { unwrapNested, NestedGuard } from "./gate/guards/nested.ts";
import { SelfConfigGuard } from "./gate/guards/selfconfig.ts";
import { redactEntry } from "./audit/redact.ts";
import { GuardRegistry, type GuardTarget } from "./gate/registry.ts";
import { RetryGuard } from "./gate/retry-guard.ts";
import { routeTool, commandDomain } from "./gate/router.ts";
import { analyzeSegments } from "./gate/segments.ts";
import { formatGuardReasons } from "./reasons.ts";
import { ChainGuard } from "./gate/guards/chain.ts";
import { AllowlistGuard } from "./gate/guards/allowlist.ts";
import { SshGuard } from "./gate/guards/ssh.ts";
import { PathGuard } from "./gate/guards/path.ts";
import { DangerGuard } from "./gate/guards/danger.ts";
import { SecretsGuard } from "./gate/guards/secrets.ts";
import { WriteScopeGuard } from "./gate/guards/writescope.ts";
import { InteractiveGuard } from "./gate/guards/interactive.ts";
import { GitGuard } from "./gate/guards/git.ts";
import { initAnalysisLog, logAnalysisResult } from "./policy/analysis-log.ts";
import { buildCommandPreview, isReusableUnsafe } from "./policy/fingerprint.ts";
import { resolveStorePaths, type StorePaths } from "./policy/store.ts";
import { getTrustPath } from "./policy/trust.ts";
import { isDirectSshFamilyCommand } from "./shell/analyzers/direct-ssh.ts";
import { executePolicyChange } from "./tools/gate-policy.ts";

export interface GateExtensionOptions {
	auditPath?: string;
}

export default async function gateExtension(pi: ExtensionAPI, options?: GateExtensionOptions) {
	const auditPath =
		options?.auditPath ??
		join(process.env.HOME || process.env.USERPROFILE || "", ".pi", "agent", "gate-audit.log");

	let paths: StorePaths | null = null;
	let config: GateConfig = DEFAULT_CONFIG;
	let gateEnabled = true;
	let guardHealthy = true;
	let healthDetail = "not initialized";
	/** Global-layer config file; replaced by --gate-config <dir> when given. */
	let activeGlobalPath: string | null = null;
	const downgradeMemo = new Set<string>();

	// --- session-scoped runtime state (never persisted; /gate guards edits these) ---
	let sessionProfileOverride: GateProfile | null = null;
	let sessionGuardOverrides: Record<string, Record<string, unknown>> = {};
	let sessionToolOverrides: Record<string, ToolPolicy> = {};
	let rulebookRules: AllowlistRule[] = [];
	let loadedRulebooks: Array<{ name: string; file: string; sha: string; rules: number }> = [];
	let sessionConfig: GateConfig = DEFAULT_CONFIG;
	/** Rule bullets frozen at session start (prompt-cache stability). */
	let frozenRules: string[] = [];
	/** Last on/off state announced via the context hook (undefined = never). */
	let announcedGateState: string | undefined;

	/** Rebuild the session-effective config from disk config + runtime toggles + rulebooks. */
	function rebuildSessionConfig(): void {
		let merged = deepMerge(config, {
			guards: sessionGuardOverrides,
			tools: sessionToolOverrides,
		} as any);
		const retryOverride = (sessionGuardOverrides.retry as { enabled?: unknown } | undefined)?.enabled;
		if (typeof retryOverride === "boolean") {
			merged = deepMerge(merged, { retryGuard: { enabled: retryOverride } } as any);
		}
		if (rulebookRules.length > 0) {
			merged = deepMerge(merged, {
				guards: { allowlist: { allow: [...config.guards.allowlist.allow, ...rulebookRules] } },
			} as any);
		}
		if (sessionProfileOverride) {
			merged = deepMerge(merged, { profile: sessionProfileOverride } as any);
		}
		validateConfig(merged);
		sessionConfig = applyProfile(merged);
	}

	const expandTilde = (p: string): string =>
		p.startsWith("~") ? join(process.env.HOME || process.env.USERPROFILE || "", p.slice(1)) : p;

	async function appendAuditLine(line: string) {
		await mkdir(dirname(auditPath), { recursive: true, mode: 0o700 });
		try {
			const lst = await lstat(auditPath);
			if (lst.isSymbolicLink()) throw new Error(`Audit log symlink path is not allowed: ${auditPath}`);
		} catch (e) {
			if ((e as { code?: string }).code !== "ENOENT") throw e;
		}
		const noFollow = (fsConstants as any).O_NOFOLLOW ?? 0;
		const flags = fsConstants.O_APPEND | fsConstants.O_CREAT | fsConstants.O_WRONLY | noFollow;
		const handle = await open(auditPath, flags, 0o600);
		try {
			await handle.writeFile(line, { encoding: "utf-8" });
		} finally {
			await handle.close();
		}
	}

	async function audit(entry: Record<string, unknown>) {
		if (!config.audit.enabled) return;
		try {
			// secrets auto-redacted before hitting disk (cc-safety-net practice)
			await appendAuditLine(`${JSON.stringify({ timestamp: new Date().toISOString(), ...redactEntry(entry) })}\n`);
		} catch {
			// audit failures are never fatal
		}
	}

	// --- guard registry (closed: built-in guards only, fixed order) ---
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

	const retryGuard = new RetryGuard(() => config.retryGuard);

	const approvalGate = createApprovalGate({
		getStorePaths: () => {
			if (!paths) throw new Error("gate: store paths not initialized");
			return paths;
		},
		getConfig: () => config,
		audit,
	});

	const getActiveTools = (): string[] => {
		try {
			return (pi as any).getActiveTools?.() ?? [];
		} catch {
			return [];
		}
	};

	const protectedPaths = (): string[] => {
		const list: string[] = [activeGlobalFile(), getTrustPath(), auditPath, rulesStatePath()];
		if (paths) {
			list.push(paths.globalPath, paths.projectPath, ...paths.legacyGlobalPaths, ...paths.legacyProjectPaths);
			list.push(projectConfigPath(paths.projectRoot));
		}
		return list;
	};

	const guardCtx = {
		get config() {
			return sessionConfig;
		},
		getActiveTools,
		audit,
		getProtectedPaths: protectedPaths,
		getProjectRoot: () => paths?.projectRoot ?? null,
	};

	async function reloadFromDisk(): Promise<void> {
		const root = paths?.projectRoot ?? process.cwd();
		const loaded = await loadGateConfig(root);
		config = loaded.config;
		gateEnabled = config.enabled;
		rebuildSessionConfig();
	}

	interface StatusUi {
		setStatus(key: string, text: string | undefined): void;
		theme: { fg(token: string, text: string): string };
	}

	/** Footer item mirrors the live state: healthy+on / off / FAIL-CLOSED. */
	function refreshGateStatus(ui: StatusUi): void {
		if (!guardHealthy) {
			ui.setStatus("gate", ui.theme.fg("error", "gate: FAIL-CLOSED"));
			return;
		}
		if (!gateEnabled) {
			ui.setStatus("gate", ui.theme.fg("dim", "gate: off"));
			return;
		}
		const color = config.approvalUi.statusColor;
		ui.setStatus("gate", color === "text" ? "gate: active" : ui.theme.fg(color as never, "gate: active"));
	}

	// --- mtime lazy reload: manual edits to config files are picked up ---
	let globalMtime = 0;
	let projectMtime = 0;
	function activeGlobalFile(): string {
		return activeGlobalPath ?? globalConfigPath();
	}
	function snapshotMtimes(): void {
		try {
			globalMtime = existsSync(activeGlobalFile()) ? statSync(activeGlobalFile()).mtimeMs : 0;
		} catch {
			globalMtime = 0;
		}
		try {
			const p = paths ? projectConfigPath(paths.projectRoot) : null;
			projectMtime = p && existsSync(p) ? statSync(p).mtimeMs : 0;
		} catch {
			projectMtime = 0;
		}
	}

	async function maybeReload(): Promise<boolean> {
		if (!paths) return false;
		let g = 0;
		let p = 0;
		try {
			g = existsSync(activeGlobalFile()) ? statSync(activeGlobalFile()).mtimeMs : 0;
		} catch {}
		try {
			const pf = projectConfigPath(paths.projectRoot);
			p = existsSync(pf) ? statSync(pf).mtimeMs : 0;
		} catch {}
		if (g !== globalMtime || p !== projectMtime) {
			try {
				await reloadFromDisk();
				snapshotMtimes();
				return true;
			} catch {
				// reload failure keeps the last good config; startup self-check covers the rest
				return false;
			}
		}
		return false;
	}

	registerGateCommand(pi, {
		getHealth: () => ({ healthy: guardHealthy, detail: healthDetail }),
		isEnabled: () => gateEnabled,
		refreshStatus: (ui) => refreshGateStatus(ui),
		setEnabled: (on: boolean) => {
			gateEnabled = on;
			retryGuard.reset();
			audit({ event: on ? "gate_enabled" : "gate_disabled" }).catch(() => {});
		},
		reload: async () => {
			await reloadFromDisk();
			snapshotMtimes();
		},
		getPaths: () => paths,
		revokeSessionByPrefix: approvalGate.revokeSessionByPrefix,
		clearSession: () => {
			approvalGate.clearSession();
			downgradeMemo.clear();
		},
		sessionSize: () => approvalGate.sessionSize(),
		retryState: () => ({ ...retryGuard.state }),
		getGlobalConfigFile: () => activeGlobalFile(),
		getSessionConfig: () => sessionConfig,
		getRulebooks: () => loadedRulebooks,
		toggleGuard: (id: string, on: boolean) => {
			sessionGuardOverrides[id] = { ...(sessionGuardOverrides[id] ?? {}), enabled: on };
			try {
				rebuildSessionConfig();
				audit({ event: "guard_toggled", guard: id, enabled: on }, true).catch(() => {});
				return { ok: true, message: `${id} ${on ? "enabled" : "disabled"} (session scope)` };
			} catch (e) {
				return { ok: false, message: e instanceof Error ? e.message : String(e) };
			}
		},
		setToolPolicy: (tool: string, policy: ToolPolicy) => {
			sessionToolOverrides[tool] = policy;
			try {
				rebuildSessionConfig();
				audit({ event: "tool_policy_set", tool, policy }, true).catch(() => {});
				return { ok: true, message: `${tool} → ${policy} (session scope)` };
			} catch (e) {
				return { ok: false, message: e instanceof Error ? e.message : String(e) };
			}
		},
		setProfile: (profile: GateProfile) => {
			sessionProfileOverride = profile;
			try {
				rebuildSessionConfig();
				audit({ event: "profile_set", profile }, true).catch(() => {});
				return { ok: true, message: `profile ${profile} (session scope)` };
			} catch (e) {
				return { ok: false, message: e instanceof Error ? e.message : String(e) };
			}
		},
	});

	// --- CLI flag: --gate-config <dir> replaces the global config layer ---
	pi.registerFlag("gate-config", {
		description: "Directory containing gate.json; replaces the global config layer for this session",
		type: "string",
		default: "",
	});

	pi.on("session_start", async (event, ctx) => {
		approvalGate.clearSession();
		downgradeMemo.clear();
		retryGuard.reset();
		// rules are frozen per session - never carry stale bullets across
		frozenRules = [];
		announcedGateState = undefined;
		try {
			const flagDir = String((pi as any).getFlag?.("gate-config") ?? "").trim();
			if (flagDir) {
				activeGlobalPath = join(expandTilde(flagDir), "gate.json");
				if (!existsSync(activeGlobalPath)) {
					throw new Error(`--gate-config: no gate.json in ${expandTilde(flagDir)}`);
				}
			}
			paths = resolveStorePaths(ctx.cwd);
			await reloadFromDisk();
			initAnalysisLog(dirname(paths.globalPath));
			snapshotMtimes();
			guardHealthy = true;
			healthDetail = "ok";
			refreshGateStatus(ctx.ui);
			// Freeze the rule bullets for this session's lifetime (prompt-cache
			// stability): resume/fork inherits the originating snapshot, startup/
			// new computes from the config as of now, reload keeps what exists.
			// Gate disabled at start freezes as NO rules (nothing is enforced).
			// Freeze from the PROFILE-APPLIED effective config (sessionConfig),
			// so bullets match what is actually enforced (strict/paranoid flips
			// secrets.enabled and transfer).
			const sessionFile = (ctx as { sessionManager?: { getSessionFile?: () => string | undefined } }).sessionManager?.getSessionFile?.();
			frozenRules = sessionConfig.enabled
				? resolveSessionRules({
					reason: event.reason,
					currentSessionFile: sessionFile,
					previousSessionFile: (event as { previousSessionFile?: string }).previousSessionFile,
					config: sessionConfig,
					statePath: rulesStatePath(),
				})
				: [];
		} catch (e) {
			guardHealthy = false;
			healthDetail = e instanceof Error ? e.message : String(e);
			refreshGateStatus(ctx.ui);
			ctx.ui.notify(`gate startup failed: ${healthDetail}`, "error");
		}
	});

	pi.on("before_agent_start", async (event: any) => {
		// New user message: retry halt and counter reset here.
		retryGuard.onUserTurn();
		// Rules are FROZEN at session start (prompt-cache stability) - mid-
		// session config changes never rewrite the system prompt, and neither
		// does the on/off toggle: bullets stay for the whole session and the
		// context hook reports the live on/off state as a message instead.
		if (!frozenRules.length) return undefined;
		return { systemPromptOptions: { promptGuidelines: frozenRules } };
	});

	// On/off state rides as an appended system message, never the prompt:
	// transitions are low-frequency, so announce each one (including the
	// first turn of a session) and stay quiet otherwise.
	pi.on("context", (event: any) => {
		const state = gateEnabled ? "on" : "off";
		if (announcedGateState === state) return undefined;
		announcedGateState = state;
		return {
			messages: [
				...event.messages,
				{ role: "system", content: gateStateNote(gateEnabled, frozenRules.length), timestamp: Date.now() },
			],
		};
	});

	for (const boundary of ["session_before_switch", "session_switch", "session_fork"] as const) {
		pi.on(boundary, async () => {
			approvalGate.clearSession();
			downgradeMemo.clear();
			retryGuard.reset();
			announcedGateState = undefined;
		});
	}

	function buildTarget(toolName: string, input: Record<string, unknown>): GuardTarget {
		if (config.commandTools.includes(toolName)) {
			const command = String(input.command ?? "");
			return {
				kind: "command",
				toolName,
				domain: commandDomain(toolName),
				target: commandDomain(toolName) === "ssh" ? String(input.target ?? input.host ?? "") : undefined,
				command,
				segments: analyzeSegments(command),
				chain: config.guards.chain.enabled && config.guards.chain.mode !== "off" ? chainGuard(command, config.guards.chain) : null,
			};
		}
		return { kind: "tool", toolName, input };
	}

	function formatPattern(segment: { head: string; args: string[] }): string {
		const sub = segment.args.find((a) => !a.startsWith("-") && a !== "--");
		if (sub && segment.args.indexOf(sub) <= 2) return `${segment.head} ${sub} *`;
		return segment.args.length === 0 ? segment.head : `${segment.head} *`;
	}

	function stableInputJson(input: Record<string, unknown>): string {
		const keys = Object.keys(input).sort();
		return keys.map((k) => `${k}=${typeof input[k] === "string" ? input[k] : JSON.stringify(input[k])}`).join("\n");
	}

	// --- gate_policy: the only sanctioned config-edit channel ---
	const registerPolicyTool = () => {
		pi.registerTool({
			name: "gate_policy",
			label: "gate_policy",
			description:
				"Propose a gate project config change (deep-merged). Shows a preview and requires explicit user confirmation. Project scope only.",
			parameters: {
				type: "object",
				properties: {
					patch: {
						type: "object",
						additionalProperties: true,
						description: "Partial gate config, e.g. { guards: { allowlist: { enabled: true, allow: [...] } } }",
					},
				},
				required: ["patch"],
			},
			execute: async (_toolCallId, params: any, _signal, _onUpdate, ctx) => {
				return await executePolicyChange(
					params?.patch,
					ctx,
					{
						getProjectRoot: () => paths?.projectRoot ?? null,
						reload: async () => {
							await reloadFromDisk();
							snapshotMtimes();
						},
						audit,
					},
				);
			},
		});
	};
	registerPolicyTool();

	// --- user_bash: cheap direct-ssh notice only (human-typed commands) ---
	pi.on("user_bash", async (event: any) => {
		if (!gateEnabled || !guardHealthy) return;
		try {
			if (isDirectSshFamilyCommand(String(event.command ?? ""))) {
				await audit({ event: "user_bash_direct_ssh", commandPreview: String(event.command ?? "").slice(0, 200) });
			}
		} catch {
			// never fatal for human commands
		}
	});

	// --- the pipeline ---
	pi.on("tool_call", async (event: any, ctx) => {
		// Master switch OFF: zero interference.
		if (!gateEnabled) return undefined;

		const toolName = String(event.toolName ?? "");
		const input = (event.input ?? {}) as Record<string, unknown>;

		// Emergency fail-closed: command tools + gate/deny tools blocked; allow (read-only) pass.
		if (!guardHealthy) {
			const routing = routeTool(toolName, sessionConfig.tools);
			if (config.commandTools.includes(toolName) || routing.policy !== "allow") {
				return { block: true, reason: `gate FAIL-CLOSED: ${healthDetail}` };
			}
			return undefined;
		}

		await maybeReload().then((reloaded) => {
			if (!reloaded) return;
			try {
				if (ctx.hasUI) refreshGateStatus(ctx.ui);
			} catch {
				// status refresh is best-effort; never break the tool pipeline
			}
		});

		// RetryGuard halted: block everything this turn.
		if (retryGuard.isHalted()) {
			const reason = retryGuard.haltedReason();
			await audit({ force: true, event: "halted_block", toolName });
			return { block: true, reason: formatGuardReasons([reason]) };
		}

		// Route
		const routing = routeTool(toolName, sessionConfig.tools);
		if (routing.policy === "deny") {
			const outcome = await retryGuard.wrap({ kind: "tool", toolName, input }, async () => ({
				block: { guard: "router", title: "Router", violation: `tool "${toolName}" is deny-listed by config`, hint: "This tool is disabled for this project." },
				flags: {},
			}), guardCtx);
			await audit({ force: true, event: "deny_routed", toolName });
			if (outcome.justHalted) handleJustHalted(ctx);
			return { block: true, reason: formatGuardReasons([outcome.outcome.block!]) };
		}

		const target = buildTarget(toolName, input);

		// Guard chain (linear; runs for allow AND gate tools).
		const { outcome, justHalted } = await retryGuard.wrap(target, () => registry.run(target, guardCtx), guardCtx);
		if (justHalted) handleJustHalted(ctx);
		if (outcome.block) {
			await audit({ force: true, event: "guard_block", toolName, reason: formatGuardReasons(outcome.blocks) });
			return { block: true, reason: formatGuardReasons(outcome.blocks) };
		}
		if (routing.policy === "allow") return undefined; // fully guarded, no approval

		// --- Approval gate ---
		if (target.kind === "command") {
			const chain = target.chain;
			const analysisComplete = chain?.ok === true && !target.segments.uncertain;
			const patterns = target.segments.segments.map(formatPattern);
			const reusableUnsafe =
				!!outcome.flags.downgraded ||
				!analysisComplete ||
				patterns.length === 0 ||
				isReusableUnsafe(target.command, undefined, true);

			logAnalysisResult(target.command, {
				target: target.domain === "ssh" ? target.target : undefined,
				patternAnalysisComplete: analysisComplete,
				patterns,
				reason: outcome.flags.downgraded ? "chain_downgrade" : analysisComplete ? undefined : "segment_uncertain",
			}).catch(() => {});

			if (outcome.flags.downgraded && downgradeMemo.has(`${toolName}:${target.command}`)) {
				return undefined; // already approved once this session for this exact command
			}

			const result = await approvalGate.handle(ctx, {
				toolName,
				domain: target.domain,
				target: target.target,
				command: target.command,
				patterns,
				patternAnalysisComplete: analysisComplete,
				reusableUnsafe,
				forcePrompt: outcome.flags.forcePrompt,
			});

			if (!result.allowed) {
				await audit({ force: true, event: "approval_block", toolName, commandPreview: buildCommandPreview(target.command), reason: result.blockReason });
				return { block: true, reason: result.blockReason ?? "gate: blocked." };
			}
			if (outcome.flags.downgraded) downgradeMemo.add(`${toolName}:${target.command}`);
			await audit({ event: "executed", toolName, commandPreview: buildCommandPreview(target.command), decision: result.decision, scope: result.scope, level: result.level });
			return undefined;
		}

		// Non-command tool approval.
		const result = await approvalGate.handle(ctx, {
			toolName,
			domain: `tool:${toolName}`,
			command: stableInputJson(input),
			patterns: [],
			reusableUnsafe: false,
			forcePrompt: outcome.flags.forcePrompt,
		});
		if (!result.allowed) {
			await audit({ force: true, event: "approval_block", toolName, reason: result.blockReason });
			return { block: true, reason: result.blockReason ?? "gate: blocked." };
		}
		await audit({ event: "executed", toolName, decision: result.decision, scope: result.scope, level: result.level });
		return undefined;
	});

	function handleJustHalted(ctx: any): void {
		const cfg = config.retryGuard;
		if (!cfg.enabled) return;
		try {
			ctx?.ui?.notify?.(`gate: ${cfg.maxConsecutiveBlocks} consecutive blocks — halted. Agent should report to you.`, "error");
		} catch {}
		if (cfg.action === "abort") {
			try {
				(ctx as any)?.abort?.();
			} catch {
				// abort unsupported: halt-mode blocking still applies for this turn
			}
		}
	}
}
