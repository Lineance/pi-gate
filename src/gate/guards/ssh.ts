import type { Guard, GuardContext, GuardTarget, GuardVerdict } from "../registry.ts";
import { isDirectSshFamilyCommand } from "../../shell/analyzers/direct-ssh.ts";
import { HINTS } from "../../reasons.ts";

const EXECUTION_CHANNEL = new Set(["ssh", "mosh", "sshpass"]);
const INTERACTIVE_TRANSFER = new Set(["sftp"]);

/**
 * SshGuard: no back doors around the sanctioned ssh_* tools.
 *
 * - Execution channel (ssh/mosh/sshpass): remote payloads are opaque strings —
 *   guards cannot inspect them. Hard block, but ONLY when a sanctioned ssh
 *   tool is actually registered/active; otherwise blocking would strand the
 *   agent with no remote path at all. When no ssh tool is registered we stand
 *   down and audit.
 * - Transfer channel (scp/rsync): no remote command payload — safe to pass,
 *   they still flow through every later guard and the approval flow.
 * - sftp: interactive session, stays blocked.
 *
 * Applies to LOCAL command targets only; ssh_* tools are the sanctioned path.
 */
export class SshGuard implements Guard {
	id = "ssh";
	label = "SshGuard";

	appliesTo(target: GuardTarget): boolean {
		return target.kind === "command" && target.domain === "local";
	}

	async check(target: GuardTarget, ctx: GuardContext): Promise<GuardVerdict> {
		if (target.kind !== "command") return { action: "pass" };
		const cfg = ctx.config.guards.ssh;
		if (!cfg.enabled) return { action: "pass" };

		const sanctionedRegistered = cfg.sshTools.some((name) => ctx.getActiveTools().includes(name));

		const blockExecution = (head: string): GuardVerdict => ({
			action: "block",
			reason: {
				guard: this.id,
					title: this.label,
				violation: `direct \`${head}\` in local bash`,
				hint: sanctionedRegistered ? HINTS.useSshTools(cfg.sshTools) : HINTS.reportToUser,
			},
		});

		// Parse-failure fallback: the analyzer's legacy matcher is authoritative.
		if (target.segments.uncertain) {
			let blocked = true;
			try {
				blocked = isDirectSshFamilyCommand(target.command);
			} catch {
				blocked = true;
			}
			if (blocked && sanctionedRegistered) {
				// The legacy matcher is transfer-blind AND case-insensitive: scp/rsync
				// are the documented transfer channel (file paths, scanned downstream
				// by Path/Secrets), while ssh/mosh/sshpass carry an opaque remote
				// payload. Under an uncertain parse, an ALLOWED transfer stands down
				// instead of blocking - unless an execution/interactive channel word
				// appears in ANY case.
				const lower = target.command.toLowerCase();
				// escape config-derived tokens: unvalidated metachars would throw
				// and fail-close every uncertain-parse command
				const escapedAllow = cfg.transferAllow.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
				const transferAllowed =
					cfg.transfer === "gate" &&
					escapedAllow.some((t) => new RegExp(`\\b${t}\\b`).test(lower));
				const executionChannel = /\b(ssh|mosh|sshpass|sftp)\b/i.test(lower);
				if (transferAllowed && !executionChannel) {
					await ctx.audit({ event: "ssh_stand_down_uncertain_transfer", command: target.command.slice(0, 200) });
					return { action: "pass" };
				}
				return blockExecution("ssh-family command");
			}
			return { action: "pass" };
		}

		for (const seg of target.segments.segments) {
			if (EXECUTION_CHANNEL.has(seg.head)) {
				if (!sanctionedRegistered) {
					await ctx.audit({ event: "ssh_stand_down", head: seg.head, reason: "no sanctioned ssh tool registered" });
					return { action: "pass" };
				}
				return blockExecution(seg.head);
			}
			if (INTERACTIVE_TRANSFER.has(seg.head)) {
				if (!sanctionedRegistered) {
					await ctx.audit({ event: "ssh_stand_down", head: seg.head, reason: "no sanctioned ssh tool registered" });
					return { action: "pass" };
				}
				return {
					action: "block",
					reason: {
						guard: this.id,
					title: this.label,
						violation: `\`sftp\` opens an interactive transfer session`,
						hint: "Use scp or rsync for file transfer.",
					},
				};
			}
			if (cfg.transfer === "block" && cfg.transferAllow.includes(seg.head)) {
				return {
					action: "block",
					reason: {
						guard: this.id,
					title: this.label,
						violation: `transfer via \`${seg.head}\` is disabled by policy`,
						hint: "Ask the user how to move the files.",
					},
				};
			}
			// transfer === "gate" (default): scp/rsync pass and flow downstream.
		}
		return { action: "pass" };
	}
}
