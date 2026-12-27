import { isDirectSshFamilyCommand } from "../shell/analyzers/direct-ssh.ts";

export interface SshGuardVerdict {
	blocked: boolean;
}

/**
 * Block direct SSH-family commands (ssh/scp/sftp/sshpass/mosh) inside LOCAL bash
 * so they cannot bypass the gated ssh_* tools. Remote-domain tools skip this
 * guard entirely. Fail-closed: parse uncertainty counts as blocked.
 */
export function sshGuard(command: string, enabled: boolean): SshGuardVerdict {
	if (!enabled) return { blocked: false };
	try {
		return { blocked: isDirectSshFamilyCommand(command) };
	} catch {
		return { blocked: true };
	}
}
