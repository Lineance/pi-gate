import { isToolPolicy } from "../types.ts";

export interface RouteResult {
	policy: "allow" | "gate" | "deny";
	/** Policy source: explicit per-tool entry or the tools.default fallback. */
	source: "tool" | "default";
}

/**
 * Three-state router: every tool maps to allow | gate | deny via the
 * JSON config (`tools` map). Unlisted tools fall back to `tools.default`.
 * Nothing is hardcoded here — the map IS the policy.
 */
export function routeTool(toolName: string, tools: Record<string, string>): RouteResult {
	const explicit = tools[toolName];
	if (typeof explicit === "string" && isToolPolicy(explicit)) {
		return { policy: explicit, source: "tool" };
	}
	const fallback = tools.default;
	if (typeof fallback === "string" && isToolPolicy(fallback)) {
		return { policy: fallback, source: "default" };
	}
	// Malformed config: fail-closed.
	return { policy: "gate", source: "default" };
}

/** Domain of a command-bearing tool: ssh_* tools are remote, others are local. */
export function commandDomain(toolName: string): "ssh" | "local" {
	return toolName.startsWith("ssh_") ? "ssh" : "local";
}
