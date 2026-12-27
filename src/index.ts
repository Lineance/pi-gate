import { constants as fsConstants } from "node:fs";
import { lstat, mkdir, open } from "node:fs/promises";
import { dirname, join } from "node:path";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { DEFAULT_CONFIG, loadOpsGateConfig, type OpsGateConfig } from "./config.ts";
import { registerOpsGateCommand } from "./commands/ops-gate.ts";
import { createApprovalGate } from "./gate/approval-gate.ts";
import { chainGuard, formatChainViolations, type ChainVerdict } from "./gate/chain-guard.ts";
import { dangerGuard } from "./gate/danger-guard.ts";
import { pathGuardSegment, pathGuardToolInput, formatPathViolations } from "./gate/path-guard.ts";
import { commandDomain, routeTool } from "./gate/router.ts";
import { sshGuard } from "./gate/ssh-guard.ts";
import { analyzeSegments, type SegmentAnalysis } from "./gate/segments.ts";
import { initAnalysisLog, logAnalysisResult } from "./policy/analysis-log.ts";
import { buildCommandPreview, isReusableUnsafe } from "./policy/fingerprint.ts";
import { resolveStorePaths, type StorePaths } from "./policy/store.ts";
import { buildOpsRules } from "./prompt/ops-rules.ts";

export interface OpsGateExtensionOptions {
	auditPath?: string;
}

export default function opsGateExtension(pi: ExtensionAPI, options?: OpsGateExtensionOptions) {
	const auditPath =
		options?.auditPath ??
		join(process.env.HOME || process.env.USERPROFILE || "", ".pi", "agent", "ops-gate-audit.log");

	let paths: StorePaths | null = null;
	let config: OpsGateConfig = DEFAULT_CONFIG;
	let gateEnabled = true;
	let guardHealthy = true;
	let healthDetail = "not initialized";
	// Downgraded (chained) commands already approved this session: command hash -> skip re-prompt.
	const downgradeMemo = new Set<string>();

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
			await appendAuditLine(`${JSON.stringify({ timestamp: new Date().toISOString(), ...entry })}\n`);
		} catch {
			// audit failures are never fatal
		}
	}

	const approvalGate = createApprovalGate({
		getStorePaths: () => {
			if (!paths) throw new Error("ops-gate: store paths not initialized");
			return paths;
		},
		getConfig: () => config,
		audit,
	});

	registerOpsGateCommand(pi, {
		getConfig: () => config,
		getHealth: () => ({ healthy: guardHealthy, detail: healthDetail }),
		isEnabled: () => gateEnabled,
		setEnabled: (on: boolean) => {
			gateEnabled = on;
			audit({ event: on ? "gate_enabled" : "gate_disabled" }).catch(() => {});
		},
		reload: async () => {
			const root = paths?.projectRoot ?? process.cwd();
			const loaded = await loadOpsGateConfig(root);
			config = loaded.config;
			gateEnabled = config.enabled;
		},
		getPaths: () => paths,
		revokeSessionByPrefix: approvalGate.revokeSessionByPrefix,
		clearSession: () => {
			approvalGate.clearSession();
			downgradeMemo.clear();
		},
		sessionSize: () => approvalGate.sessionSize(),
	});

	pi.on("session_start", async (_event, ctx) => {
		approvalGate.clearSession();
		downgradeMemo.clear();
		try {
			paths = resolveStorePaths(ctx.cwd);
			const loaded = await loadOpsGateConfig(paths.projectRoot);
			config = loaded.config;
			gateEnabled = config.enabled;
			initAnalysisLog(dirname(paths.globalPath));
			guardHealthy = true;
			healthDetail = "ok";
			ctx.ui.setStatus("ops-gate", ctx.ui.theme.fg("accent", `ops-gate: active (${summarizeRouting()})`));
		} catch (e) {
			guardHealthy = false;
			healthDetail = e instanceof Error ? e.message : String(e);
			ctx.ui.setStatus("ops-gate", ctx.ui.theme.fg("error", "ops-gate: FAIL-CLOSED"));
			ctx.ui.notify(`ops-gate startup failed: ${healthDetail}`, "error");
		}
	});

	function summarizeRouting(): string {
		const gate = Object.entries(config.tools).filter(([, p]) => p === "gate").map(([t]) => t);
		const deny = Object.entries(config.tools).filter(([, p]) => p === "deny").map(([t]) => t);
		const parts: string[] = [];
		if (gate.length > 0) parts.push(`gate:${gate.join(",")}`);
		if (deny.length > 0) parts.push(`deny:${deny.join(",")}`);
		return parts.join(" ") || "all allow";
	}

	pi.on("before_agent_start", async (event: any) => {
		if (!gateEnabled || !config.promptRules.enabled) return undefined;
		const rules = buildOpsRules(config);
		if (!rules) return undefined;
		return { systemPrompt: `${event.systemPrompt}\n\n${rules}` };
	});

	for (const boundary of ["session_before_switch", "session_switch", "session_fork"] as const) {
		pi.on(boundary, async () => {
			approvalGate.clearSession();
			downgradeMemo.clear();
		});
	}

	interface GuardOutcome {
		block?: string;
		downgradeOnly: boolean;
		forcePrompt: boolean;
		uncertain: boolean;
		chain: ChainVerdict | null;
		segments: SegmentAnalysis | null;
	}

	async function runCommandGuards(toolName: string, command: string, hasUI: boolean): Promise<GuardOutcome> {
		const domain = commandDomain(toolName);
		const chain = config.chainGuard.mode !== "off" ? chainGuard(command, config.chainGuard) : null;
		const segments = analyzeSegments(command);
		const base: GuardOutcome = { downgradeOnly: false, forcePrompt: false, uncertain: segments.uncertain, chain, segments };

		// ③ ChainGuard — single simple command.
		if (chain && !chain.ok) {
			if (config.chainGuard.mode === "block") {
				return { ...base, block: `ops-gate ChainGuard: not a single simple command — ${formatChainViolations(chain.violations)}. Split into multiple tool calls.` };
			}
			// downgrade: keep going, approval restricted to Allow Once.
			return { ...base, downgradeOnly: true };
		}

		// ④ SshGuard — local bash must not bypass ssh_* tools.
		if (domain === "local") {
			const ssh = sshGuard(command, config.sshGuard.enabled);
			if (ssh.blocked) {
				return { ...base, block: "ops-gate SshGuard: direct SSH-family commands are blocked — use the ssh_* tools" };
			}
		}

		// ⑤ PathGuard — destructive commands need absolute path operands.
		for (const segment of segments.segments) {
			const violations = pathGuardSegment(segment, config.pathGuard);
			if (violations.length > 0) {
				return { ...base, block: `ops-gate PathGuard: absolute paths required — ${formatPathViolations(violations)}` };
			}
		}

		// ⑥ DangerGuard — deny hard-blocks; confirm forces a prompt even with grants.
		const danger = dangerGuard(command, segments, config.dangerGuard);
		if (danger.blocked) return { ...base, block: danger.blocked.reason };
		if (danger.forcePrompt && !hasUI) {
			return { ...base, block: `ops-gate DangerGuard: command requires confirmation and no UI is available` };
		}

		return { ...base, forcePrompt: danger.forcePrompt };
	}

	pi.on("tool_call", async (event: any, ctx) => {
		// Master switch OFF: zero interference — no guards, no prompts, no audit.
		if (!gateEnabled) return undefined;

		const toolName = String(event.toolName ?? "");
		const input = (event.input ?? {}) as Record<string, unknown>;

		// ① Emergency fail-closed: block command tools + gate/deny tools; read-only allow tools pass.
		if (!guardHealthy) {
			const routing = routeTool(toolName, config.tools);
			if (config.commandTools.includes(toolName) || routing.policy !== "allow") {
				return { block: true, reason: `ops-gate FAIL-CLOSED: ${healthDetail}` };
			}
			return undefined;
		}

		// ② Route
		const routing = routeTool(toolName, config.tools);
		if (routing.policy === "deny") {
			await audit({ event: "deny_routed", toolName });
			return { block: true, reason: `ops-gate: tool "${toolName}" is deny-listed by config` };
		}

		const isCommandTool = config.commandTools.includes(toolName);
		const command = isCommandTool ? String(input.command ?? "") : null;

		if (command !== null) {
			// ③–⑥ Guard chain (applies to allow AND gate tools; only the prompt differs).
			const guards = await runCommandGuards(toolName, command, ctx?.hasUI ?? false);
			if (guards.block) {
				await audit({ event: "guard_block", toolName, commandPreview: buildCommandPreview(command), reason: guards.block });
				return { block: true, reason: guards.block };
			}
			if (routing.policy === "allow") return undefined;
			if (guards.downgradeOnly && downgradeMemo.has(command)) return undefined;

			// ⑦ Approval gate
			const domain = commandDomain(toolName);
			const analysisComplete = !guards.uncertain && !!guards.chain?.ok;
			const patterns = (guards.segments?.segments ?? []).map(formatPattern);
			const reusableUnsafe =
				!analysisComplete ||
				isReusableUnsafe(command, undefined, true) ||
				patterns.length === 0 ||
				guards.downgradeOnly;

			logAnalysisResult(command, {
				target: domain === "ssh" ? String(input.target ?? input.host ?? "") : undefined,
				patternAnalysisComplete: analysisComplete,
				patterns,
				reason: guards.uncertain ? "segment_uncertain" : guards.downgradeOnly ? "chain_downgrade" : undefined,
			}).catch(() => {});

			const result = await approvalGate.handle(ctx, {
				toolName,
				domain,
				target: domain === "ssh" ? String(input.target ?? input.host ?? "") : undefined,
				command,
				patterns,
				patternAnalysisComplete: analysisComplete,
				reusableUnsafe,
				forcePrompt: guards.forcePrompt,
			});

			if (!result.allowed) {
				await audit({ event: "approval_block", toolName, commandPreview: buildCommandPreview(command), reason: result.blockReason });
				return { block: true, reason: result.blockReason ?? "ops-gate: blocked" };
			}
			if (guards.downgradeOnly) downgradeMemo.add(command);
			await audit({ event: "executed", toolName, commandPreview: buildCommandPreview(command), decision: result.decision, scope: result.scope });
			return undefined;
		}

		// Non-command tools: absolute-path check for remote file tools.
		if (input.path !== undefined) {
			const violation = pathGuardToolInput(toolName, input.path, config.absolutePathTools, config.pathGuard.allowTilde);
			if (violation) {
				await audit({ event: "path_block", toolName, path: String(input.path) });
				return { block: true, reason: `ops-gate: ${toolName} path must be absolute (or ~/...), got: ${violation.arg}` };
			}
		}

		// ⑦ Approval gate for plain tools.
		if (routing.policy === "gate") {
			const result = await approvalGate.handle(ctx, {
				toolName,
				domain: `tool:${toolName}`,
				command: stableInputJson(input),
				patterns: [],
				reusableUnsafe: false,
			});
			if (!result.allowed) {
				await audit({ event: "approval_block", toolName, reason: result.blockReason });
				return { block: true, reason: result.blockReason ?? "ops-gate: blocked" };
			}
			await audit({ event: "executed", toolName, decision: result.decision, scope: result.scope });
		}

		return undefined;
	});

	// Allow pattern for a segment: `head`, or `head <subcommand> *` when the first
	// non-flag arg exists (docker ps vs docker run don't share one pattern).
	function formatPattern(segment: { head: string; args: string[] }): string {
		const sub = segment.args.find((a) => !a.startsWith("-") && a !== "--");
		if (sub && segment.args.indexOf(sub) <= 2) return `${segment.head} ${sub} *`;
		return segment.args.length === 0 ? segment.head : `${segment.head} *`;
	}

	function stableInputJson(input: Record<string, unknown>): string {
		const keys = Object.keys(input).sort();
		return keys.map((k) => `${k}=${typeof input[k] === "string" ? input[k] : JSON.stringify(input[k])}`).join("\n");
	}
}
