import type { ToolPolicy } from "./config.ts";

export function isToolPolicy(value: unknown): value is ToolPolicy {
	return value === "allow" || value === "gate" || value === "deny";
}
