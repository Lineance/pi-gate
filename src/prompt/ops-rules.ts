import type { OpsGateConfig } from "../config.ts";

export const BUILTIN_OPS_RULES = `[ops-gate 运维守则]
1. bash / ssh_bash 每次只提交一条命令;禁止 ; && || & 和 $() 命令替换、子 shell、控制流、heredoc。
   需要多步操作时,拆成多次工具调用,逐条执行。
2. 管道 | 允许,但管道各段仍会逐段检查。
3. 破坏性命令(rm/cp/mv/chmod/chown/ln/tee/dd…)的路径实参一律用绝对路径;
   禁止 ./ ../ 相对路径、$VAR 变量路径和未引用的 glob。
4. 远程主机操作用 ssh_* 工具并显式指明 host;ssh_write/ssh_edit 的 path 必须是绝对路径。
5. 本地 bash 内禁止直接调用 ssh/scp/sftp —— 远程操作一律走 ssh_* 工具。
6. 命令被拒绝时,不要变体重试绕过;先向用户说明意图。
7. 危险操作(systemctl/iptables/kill/apt/docker/kubectl 等)每次都会弹出确认。`;

export function buildOpsRules(config: OpsGateConfig): string | null {
	if (!config.promptRules.enabled) return null;
	const custom = config.promptRules.text?.trim();
	if (custom) return `[ops-gate 运维守则]\n${custom}`;
	return BUILTIN_OPS_RULES;
}
