import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type { ExtensionContext } from "@earendil-works/pi-coding-agent";
import { deepMerge, isPlainObject, projectConfigPath, readConfigFile, simulateConfig, globalConfigPath } from "../config.ts";

export interface PolicyToolDeps {
	getProjectRoot: () => string | null;
	reload: () => Promise<void>;
	audit: (entry: Record<string, unknown>) => Promise<void>;
}

function truncate(text: string, max: number): string {
	if (text.length <= max) return text;
	return `${text.slice(0, max)}\n… (+${text.length - max} chars)`;
}

function changedKeys(current: unknown, patch: Record<string, unknown>): string[] {
	if (!isPlainObject(current)) return Object.keys(patch);
	const keys = new Set<string>();
	for (const k of Object.keys(patch)) keys.add(k);
	for (const k of Object.keys(current)) keys.add(k);
	return Array.from(keys).sort();
}

/**
 * ops_gate_policy — the only sanctioned way for the agent to change project
 * config. Flow: validate patch → merged preview → explicit user confirm →
 * write + hot reload + audit. Always prompts; project scope only.
 */
export async function executePolicyChange(patch: unknown, ctx: ExtensionContext, deps: PolicyToolDeps): Promise<{ content: Array<{ type: string; text: string }> }> {
	if (!ctx.hasUI) throw new Error("ops_gate_policy requires an interactive session.");
	if (!isPlainObject(patch) || Object.keys(patch).length === 0) {
		throw new Error("patch must be a non-empty object of ops-gate config fields.");
	}
	const root = deps.getProjectRoot();
	if (!root) throw new Error("ops_gate_policy: project root not initialized.");

	const projectFile = projectConfigPath(root);
	const currentRaw = existsSync(projectFile) ? JSON.parse(readFileSync(projectFile, "utf-8")) : {};
	const globalRaw = await readConfigFile(globalConfigPath());
	const merged = deepMerge(currentRaw, patch);
	// validate merged result against defaults (throws on invalid patch)
	simulateConfig(globalRaw, merged);

	const preview = JSON.stringify(merged, null, 2);
	const keys = changedKeys(currentRaw, patch);
	const summary = `ops-gate project config patch\nFile: ${projectFile}\nSections touched: ${keys.join(", ") || "(none)"}\n\n${truncate(preview, 2500)}\n\nApply this change?`;

	const ok = await ctx.ui.confirm("ops-gate: apply config patch?", summary);
	if (!ok) {
		await deps.audit({ event: "config_patch_rejected", keys });
		throw new Error("User rejected the config change.");
	}

	mkdirSync(dirname(projectFile), { recursive: true });
	writeFileSync(projectFile, `${JSON.stringify(merged, null, 2)}\n`, "utf-8");
	await deps.reload();
	await deps.audit({ event: "config_patch_applied", keys, file: projectFile });

	return { content: [{ type: "text", text: `Applied and reloaded: ${projectFile}` }] };
}
