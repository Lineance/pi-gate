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
import { readPolicy, upsertGrant, writePolicy, type StorePaths } from "../policy/store.ts";
import { isProjectTrusted, trustProject } from "../policy/trust.ts";
import type { OpsGateConfig } from "../config.ts";

export type GrantDomain = "ssh" | "bash" | `tool:${string}`;

export interface ApprovalRequest {
	toolName: string;
	domain: GrantDomain;
	/** ssh target (ssh domain only). */
	target?: string;
	command?: string;
	/** Extracted reusable allow patterns (command tools). */
	patterns?: string[];
	patternAnalysisComplete?: boolean;
	/** Restricted to Allow Once / Deny (reusable approvals unsafe). */
	reusableUnsafe: boolean;
	/** dangerGuard confirm list: ignore grants, always prompt. */
	forcePrompt?: boolean;
}

export interface ApprovalResult {
	allowed: boolean;
	decision?: ApprovalDecision | "auto_grant";
	scope?: "session" | "project" | "global";
	blockReason?: string;
}

export interface ApprovalGateDeps {
	getStorePaths: () => StorePaths;
	getConfig: () => OpsGateConfig;
	audit: (entry: Record<string, unknown>) => Promise<void>;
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
		// tool domain: fingerprint over tool name + canonical input JSON
		const exact = shaTool(req.toolName, req.command ?? "");
		return { exact, patternFingerprints: [] };
	}

	function shaTool(toolName: string, material: string): string {
		return createHash("sha256").update(`v1:tool\n${toolName}\n${material}`).digest("hex");
	}

	async function readEffectiveFingerprints(): Promise<Set<string>> {
		const paths = deps.getStorePaths();
		const global = await readPolicy(paths.globalPath);
		const effective = new Set(global.grants.map((g) => g.fingerprint));
		const trusted = await isProjectTrusted(paths.projectId);
		if (trusted) {
			const project = await readPolicy(paths.projectPath);
			for (const g of project.grants) effective.add(g.fingerprint);
		}
		return effective;
	}

	async function ensureProjectTrust(ctx: ExtensionContext): Promise<boolean> {
		const paths = deps.getStorePaths();
		if (await isProjectTrusted(paths.projectId)) return true;
		if (!ctx.hasUI) return false;
		const ok = await ctx.ui.confirm(
			"Trust project for ops-gate policy?",
			`Project: ${paths.projectRootRealpath}\nStore: ${paths.projectPath}\n\nAllow this project to persist approvals?`,
		);
		if (!ok) return false;
		await trustProject(paths.projectId, paths.projectRootRealpath);
		return true;
	}

	async function handle(ctx: ExtensionContext, req: ApprovalRequest): Promise<ApprovalResult> {
		const { exact, patternFingerprints } = computeRequestFingerprints(req);
		const candidates = req.domain === "tool" ? [exact] : [exact, ...patternFingerprints];

		if (!req.forcePrompt) {
			if (ctx.hasUI && candidates.some((fp) => sessionGrants.has(fp))) {
				return { allowed: true, decision: "auto_grant", scope: "session" };
			}
			try {
				const effective = await readEffectiveFingerprints();
				if (candidates.some((fp) => effective.has(fp))) {
					// Distinguish scope for audit purposes.
					const paths = deps.getStorePaths();
					const global = await readPolicy(paths.globalPath);
					const globalHit = candidates.some((fp) => global.grants.some((g) => g.fingerprint === fp));
					return { allowed: true, decision: "auto_grant", scope: globalHit ? "global" : "project" };
				}
			} catch (e) {
				// Fail-closed on policy read errors — unless the session already approved.
				if (!(ctx.hasUI && candidates.some((fp) => sessionGrants.has(fp)))) {
					await deps.audit({ event: "approval_policy_error", toolName: req.toolName, error: e instanceof Error ? e.message : String(e) });
					return { allowed: false, blockReason: `ops-gate: policy load failed (${e instanceof Error ? e.message : String(e)})` };
				}
			}
		}

		if (!ctx.hasUI) {
			await deps.audit({ event: "block_no_ui", toolName: req.toolName });
			return { allowed: false, blockReason: "ops-gate: not approved (no UI available to prompt)" };
		}

		const config = deps.getConfig();
		const decision = await promptApproval(ctx, {
			toolName: req.toolName,
			domain: req.domain,
			target: req.target,
			command: req.command,
			inputPreview: req.command ? buildCommandPreview(req.command) : "",
			patterns: req.patterns ?? [],
			reusableUnsafe: req.reusableUnsafe,
			scopes: config.approval.scopes,
		});

		if (decision === "deny") {
			await deps.audit({ event: "user_denied", toolName: req.toolName });
			return { allowed: false, decision, blockReason: "ops-gate: blocked by user decision" };
		}

		if (decision === "allow_session") {
			for (const fp of req.domain === "tool" ? [exact] : patternFingerprints.length > 0 ? patternFingerprints : [exact]) {
				sessionGrants.add(fp);
			}
			return { allowed: true, decision, scope: "session" };
		}

		if (decision === "allow_project") {
			const trustOk = await ensureProjectTrust(ctx);
			if (!trustOk) {
				await deps.audit({ event: "trust_denied", toolName: req.toolName });
				return { allowed: false, decision: "deny", blockReason: "ops-gate: project trust denied/cancelled" };
			}
			const paths = deps.getStorePaths();
			const existing = existsSync(paths.projectPath) ? await readPolicy(paths.projectPath) : emptyPolicyFile();
			const fingerprints = req.domain === "tool" ? [exact] : patternFingerprints.length > 0 ? patternFingerprints : [exact];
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
				return { allowed: false, decision: "deny", blockReason: `ops-gate: project persistence failed (${e instanceof Error ? e.message : String(e)})` };
			}
			return { allowed: true, decision, scope: "project" };
		}

		// allow_once: execute without recording.
		return { allowed: true, decision, scope: "none" };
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

