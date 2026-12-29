import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import type { ExtensionContext } from "@earendil-works/pi-coding-agent";
import { promptApproval, type ApprovalDecision } from "../prompt/approval-ui.ts";
import {
	buildCommandPreview,
	computeBashFingerprint,
	computeFingerprint,
} from "../policy/fingerprint.ts";
import { emptyPolicyFile, type PolicyGrant } from "../policy/schema.ts";
import { readPolicy, readPolicyMigrated, upsertGrant, writePolicy, type StorePaths } from "../policy/store.ts";
import { isProjectTrusted, trustProject } from "../policy/trust.ts";
import type { ApprovalLevel, GateConfig } from "../config.ts";

export type GrantDomain = "ssh" | "bash" | `tool:${string}`;

export interface ApprovalRequest {
	toolName: string;
	domain: GrantDomain;
	target?: string;
	command?: string;
	patterns?: string[];
	patternAnalysisComplete?: boolean;
	reusableUnsafe: boolean;
	forcePrompt?: boolean;
}

export interface ApprovalResult {
	allowed: boolean;
	decision?: ApprovalDecision | "auto_grant";
	scope?: "session" | "project" | "global";
	level?: ApprovalLevel;
	blockReason?: string;
	/** User feedback attached to a deny ("Deny — explain what's wrong"). */
	feedback?: string;
}

export interface ApprovalGateDeps {
	getStorePaths: () => StorePaths;
	getConfig: () => GateConfig;
	audit: (entry: Record<string, unknown>, force?: boolean) => Promise<void>;
	/** L6: visibility — audit when legacy grant files silently take effect. */
	onLegacyGrants?: (file: string) => void;
}

/** Pure: resolve the effective level for a tool. auto falls back to session unless allowlist is on. */
export function resolveLevel(
	levels: GateConfig["approval"]["levels"],
	toolName: string,
	allowlistEnabled: boolean,
): ApprovalLevel {
	const raw = (levels[toolName] ?? levels.default ?? "session") as ApprovalLevel;
	if (raw === "auto" && !allowlistEnabled) return "session";
	return raw;
}

export function createApprovalGate(deps: ApprovalGateDeps) {
	let sessionGrants = new Set<string>();

	function computeRequestFingerprints(req: ApprovalRequest): { exact: string; patternFingerprints: string[] } {
		if (req.domain === "ssh") {
			const exact = computeFingerprint({ target: req.target ?? "", command: req.command ?? "" });
			const patternFingerprints = (req.patterns ?? []).map((p) => computeFingerprint({ target: req.target ?? "", command: p }));
			return { exact, patternFingerprints };
		}
		if (req.domain === "bash") {
			const exact = computeBashFingerprint(req.command ?? "");
			const patternFingerprints = (req.patterns ?? []).map((p) => computeBashFingerprint(p));
			return { exact, patternFingerprints };
		}
		const exact = createHash("sha256").update(`v1:tool\n${req.toolName}\n${req.command ?? ""}`).digest("hex");
		return { exact, patternFingerprints: [] };
	}

	async function readEffectiveFingerprints(): Promise<Set<string>> {
		const paths = deps.getStorePaths();
		const global = await readPolicyMigrated(paths.globalPath, paths.legacyGlobalPaths, (f) => deps.onLegacyGrants?.(f));
		const effective = new Set(global.grants.map((g) => g.fingerprint));
		const trusted = await isProjectTrusted(paths.projectId);
		if (trusted) {
			const project = await readPolicyMigrated(paths.projectPath, paths.legacyProjectPaths, (f) => deps.onLegacyGrants?.(f));
			for (const g of project.grants) effective.add(g.fingerprint);
		}
		return effective;
	}

	async function ensureProjectTrust(ctx: ExtensionContext): Promise<boolean> {
		const paths = deps.getStorePaths();
		if (await isProjectTrusted(paths.projectId)) return true;
		if (!ctx.hasUI) return false;
		const ok = await ctx.ui.confirm(
			"Trust project for gate policy?",
			`Project: ${paths.projectRootRealpath}\nStore: ${paths.projectPath}\n\nAllow this project to persist approvals?`,
		);
		if (!ok) return false;
		await trustProject(paths.projectId, paths.projectRootRealpath);
		return true;
	}

	async function handle(ctx: ExtensionContext, req: ApprovalRequest): Promise<ApprovalResult> {
		const config = deps.getConfig();
		const level = resolveLevel(config.approval.levels, req.toolName, config.guards.allowlist.enabled);
		const { exact, patternFingerprints } = computeRequestFingerprints(req);
		const candidates = req.domain === "tool" ? [exact] : [exact, ...patternFingerprints];

		if (!req.forcePrompt) {
			if (ctx.hasUI && candidates.some((fp) => sessionGrants.has(fp))) {
				return { allowed: true, decision: "auto_grant", scope: "session", level };
			}
			try {
				const effective = await readEffectiveFingerprints();
				if (candidates.some((fp) => effective.has(fp))) {
					const paths = deps.getStorePaths();
					const global = await readPolicyMigrated(paths.globalPath, paths.legacyGlobalPaths);
					const globalHit = candidates.some((fp) => global.grants.some((g) => g.fingerprint === fp));
					return { allowed: true, decision: "auto_grant", scope: globalHit ? "global" : "project", level };
				}
			} catch (e) {
				if (!(ctx.hasUI && candidates.some((fp) => sessionGrants.has(fp)))) {
					await deps.audit({ event: "approval_policy_error", toolName: req.toolName, error: e instanceof Error ? e.message : String(e) });
					return { allowed: false, level, blockReason: `gate: policy load failed (${e instanceof Error ? e.message : String(e)})` };
				}
			}
		}

		// level=auto: config is the approval — never prompt on a miss (allowlist
		// mode guarantees only allowlisted commands reach here).
		if (level === "auto" && !req.forcePrompt) {
			await deps.audit({ event: "auto_allow", toolName: req.toolName, level });
			return { allowed: true, decision: "auto_grant", scope: "none", level };
		}

		if (!ctx.hasUI) {
			await deps.audit({ event: "block_no_ui", toolName: req.toolName });
			return { allowed: false, level, blockReason: "gate: not approved (no UI available to prompt)" };
		}

		const { decision, feedback } = await promptApproval(ctx, {
			toolName: req.toolName,
			domain: req.domain,
			target: req.target,
			command: req.command,
			inputPreview: req.command ? buildCommandPreview(req.command) : "",
			patterns: req.patterns ?? [],
			reusableUnsafe: req.reusableUnsafe,
			level,
			highlight: config.approvalUi.highlight,
		});

		if (decision === "deny") {
			await deps.audit({ event: "user_denied", toolName: req.toolName, ...(feedback ? { withFeedback: true, feedback } : {}) });
			return {
				allowed: false,
				decision,
				level,
				feedback,
				blockReason: feedback
					? `gate: the user denied this command with feedback: "${feedback}". Follow the user's feedback, then request approval again with a corrected call.`
					: "gate: the user denied this command. Do not retry variants. Ask the user how to proceed.",
			};
		}

		const recordFingerprints = req.domain === "tool" ? [exact] : patternFingerprints.length > 0 ? patternFingerprints : [exact];

		if (decision === "allow_session") {
			// H4: record BOTH pattern fingerprints and the exact one — later
			// commands matching the exact text auto-allow even if pattern
			// extraction changes.
			for (const fp of [...recordFingerprints, exact]) sessionGrants.add(fp);
			return { allowed: true, decision, scope: "session", level };
		}

		if (decision === "allow_project") {
			const trustOk = await ensureProjectTrust(ctx);
			if (!trustOk) {
				await deps.audit({ event: "trust_denied", toolName: req.toolName });
				return { allowed: false, decision: "deny", level, blockReason: "gate: project trust denied or cancelled." };
			}
			const paths = deps.getStorePaths();
			const existing = existsSync(paths.projectPath) ? await readPolicy(paths.projectPath) : emptyPolicyFile();
			const previews = req.domain === "tool" ? ["(tool input)"] : req.patterns?.length ? req.patterns : [req.command ?? ""];
			let policy = existing;
			fingerprints.forEach((fp, i) => {
				const grant: PolicyGrant = {
					fingerprint: fp,
					target: req.target ?? req.toolName,
					commandPreview: previews[i] ?? "",
					createdAt: new Date().toISOString(),
					domain: req.domain,
				};
				policy = upsertGrant(policy, grant);
			});
			try {
				await writePolicy(paths.projectPath, policy);
			} catch (e) {
				await deps.audit({ event: "project_persist_failed", toolName: req.toolName, error: e instanceof Error ? e.message : String(e) });
				return { allowed: false, decision: "deny", level, blockReason: `gate: project persistence failed (${e instanceof Error ? e.message : String(e)})` };
			}
			return { allowed: true, decision, scope: "project", level };
		}

		return { allowed: true, decision, scope: "none", level };
	}

	return {
		handle,
		clearSession: () => {
			sessionGrants = new Set();
		},
		sessionSize: () => sessionGrants.size,
		listSession: () => Array.from(sessionGrants),
		revokeSessionByPrefix: (prefix: string) => {
			const matches = Array.from(sessionGrants).filter((fp) => fp.startsWith(prefix));
			if (matches.length === 0) return { ok: false, message: "No matching fingerprint" };
			if (matches.length > 1) return { ok: false, message: "Ambiguous prefix, provide more characters" };
			sessionGrants.delete(matches[0]);
			return { ok: true, message: `Revoked ${matches[0].slice(0, 12)}… from session` };
		},
	};
}
