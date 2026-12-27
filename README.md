# pi-ops-gate

**运维模式策略闸门 for [pi coding agent](https://github.com/earendil-works/pi)。纯策略层 —— 零执行能力**,挂在每一次 tool call 前做守卫检查与人工审批。执行完全交给 pi 原生底座(`bash`、`ssh_read/write/edit/bash`)。

```
LLM ═▶ tool_call ──▶ ┌─────────────────────────────┐
                     │ pi-ops-gate (纯策略层)       │        ┌─ 执行底座(pi 原生,不改)
                     │ ① 路由 allow/gate/deny      │ 放行   │ bash · ssh_* tools
                     │ ② ChainGuard 单命令检查      ├──────▶▶│
                     │ ③ SshGuard 封 ssh 家族       │ 拦截   ▼
                     │ ④ PathGuard 强制绝对路径     │      block + 原因
                     │ ⑤ DangerGuard 黑/灰名单     │
                     │ ⑥ ApprovalGate 人工审批     │
                     │ ⑦ Audit 审计日志            │
                     └─────────────────────────────┘
```

## 守卫链(顺序即语义)

| # | 守卫 | 作用 | 失败行为 |
|---|---|---|---|
| ① | 路由 | 每个工具三态:`allow` 直放 / `gate` 审批 / `deny` 禁跑,全部来自 JSON 配置 | deny → block |
| ② | ChainGuard | bash-parser AST 判定"恰好一条简单命令":拦 `; && \|\| &`、`$()`、子 shell、控制流、heredoc、函数;**引号内分隔符不误判**;解析失败 fail-closed | mode=block 拒 / downgrade 降级仅 Allow Once |
| ③ | SshGuard | 本地 bash 内出现 ssh/scp/sftp/sshpass/mosh(含 `\ssh`、`sudo -- ssh`)→ block,逼走 ssh_* 工具 | block |
| ④ | PathGuard | 破坏性命令(rm/cp/mv/chmod/chown/ln/tee/dd…)路径实参必须绝对路径;拦 `$VAR`、未引用 glob、`./ ../`;`~/` 放行;ssh_write/ssh_edit 的 path 同样强制绝对 | block |
| ⑤ | DangerGuard | deny 黑名单(reboot/mkfs/dd of=/dev/…)直接拦;嵌套 shell(`bash -c`、`eval`、`sh`)拦 —— 防止把链式命令走私进字符串参数;confirm 灰名单(systemctl/iptables/kill/apt/docker/kubectl…)**每次强制弹窗,已授权模式也不放行** | block / 强制审批 |
| ⑥ | ApprovalGate | 指纹 ∈ session ∪ global ∪ project(需 trust)?命中自动放行;未命中弹窗 Allow Once / Session / Project / Deny;无 UI 一律拒绝 | block |
| ⑦ | Audit | 每步结果追加 `~/.pi/agent/ops-gate-audit.log`(O_NOFOLLOW + 0600) | 静默 |

**守卫永远在审批之前** —— 被守卫拦掉的写法不可能被固化为"可复用授权模式"。

## 安装

```bash
# 作为 pi 包(全局)
pi install /path/to/pi-ops-gate
# 或仅本项目
pi install /path/to/pi-ops-gate -l --approve
# 或临时加载调试
pi -e /path/to/pi-ops-gate/src/index.ts
```

依赖仅 `bash-parser`(纯 JS bash 语法解析器,无外部二进制)。目标平台 Linux。

## 配置(全部可配,无硬编码)

`~/.pi/agent/ops-gate.json`(全局)+ `<项目根>/.pi/ops-gate.json`(项目覆盖,deep merge)。校验失败 → 启动自检失败 → **fail-closed 熔断**(所有 gate 类工具全拒)。

```jsonc
{
  "version": 1,
  "enabled": true,             // 总开关,运行时 /ops-gate on|off 可切
  "tools": {
    "default": "allow",          // 未列出工具的兜底策略
    "bash": "gate",
    "ssh_bash": "gate",
    "ssh_write": "gate",
    "ssh_edit": "gate",
    "write": "gate",
    "edit": "gate"
    // 任意工具可加: "web_fetch": "deny", "grep": "allow", ...
  },
  "commandTools": ["bash", "ssh_bash"],      // input.command 走 shell 解析的工具
  "absolutePathTools": ["ssh_write", "ssh_edit"], // input.path 强制绝对路径的工具
  "chainGuard": {
    "mode": "block",            // block | downgrade | off
    "allowPipes": true,         // 管道放行(各段仍过 ④⑤)
    "allowArithmetic": false,   // $(( ))
    "allowHeredoc": false       // << EOF
  },
  "pathGuard": {
    "enabled": true,
    "destructive": ["rm","cp","mv","chmod","chown","chgrp","ln","tee","dd","truncate","shred","install","mkfifo","rmdir"],
    "allowTilde": true
  },
  "dangerGuard": {
    "enabled": true,
    "deny": ["reboot","shutdown","mkfs","mkfs.ext4","fdisk","parted","wipefs","..."],
    "denyPatterns": ["dd\\s+[^|;]*of=/dev/", "chmod\\s+(-R\\s+)?777\\s+/(\\s|$)", ...],
    "confirm": ["systemctl","iptables","kill","apt","docker","kubectl", ...]  // 每次强制弹窗
  },
  "sshGuard": { "enabled": true },
  "approval": { "scopes": ["session", "project"] },
  "promptRules": { "enabled": false, "text": null },  // 默认不进提示词;true=内置守则;字符串=自定义
  "audit": { "enabled": true }
}
```

## 开关:自由切换

```
/ops-gate off     ⇒ 关:零干扰直通(无守卫/无弹窗/无审计),插件等于不存在
/ops-gate on      ⇒ 开:守卫链 + 审批恢复
/ops-gate         状态面板(首行显示 Switch: ON/OFF,菜单可直接切)
/ops-gate reload  重读配置(开关重置为配置值)
```

配置里也可预设:`"enabled": false`。运行时切换只影响当前会话,重启后回到配置值;切换动作会记入审计日志。

## 提示词注入(软约束,默认关)

`promptRules.enabled` 默认 **false —— 不碰系统提示词**,闸门本身不依赖提示词。需要软约束减少弹窗时,在配置里开:

```jsonc
{ "promptRules": { "enabled": true } }              // 内置守则(单条命令/绝对路径/远程走ssh_*)
{ "promptRules": { "enabled": true, "text": "..." } } // 自定义守则整段替换
```

注入走 `before_agent_start` 追加;开关 OFF 或 promptRules 关闭时 handler 直接返回,提示词零改动。**软硬两层,守卫说了算** —— 守则只是让模型第一遍就写合规命令。

## 命令

```
/ops-gate                状态面板:开关/路由表/守卫开关/会话授权数
/ops-gate on | off       运行时总开关(见上)
/ops-gate reload         热重载配置
/ops-gate revoke <前缀>   按指纹前缀撤销会话授权
/ops-gate clear-session  清空全部会话授权
```

## Fail-closed 矩阵

| 场景 | 行为 |
|---|---|
| `/ops-gate off` 或 `"enabled": false` | 零干扰直通,无任何守卫/弹窗/审计 |
| 配置 JSON 非法 / 校验失败 | 启动熔断:gate 类全拒,allow 只读类放行 |
| bash 解析失败 / 未知 AST 节点 | ChainGuard block |
| 无 UI(非交互会话) | 未授权一律 block;confirm 名单 block |
| 会话 switch / fork | 会话授权全部清空 |
| 策略文件软链 / 属主不符 / 过大 | 视为损坏 → block |
| 含 `$VAR`/glob 等非字面量实参 | 段扫描降级(reusableUnsafe),只许 Allow Once |

## 测试

```bash
npm test    # node --experimental-strip-types --test tests/*.test.ts
```

覆盖:ChainGuard 18 例(引号/转义/后台/heredoc/here-string/管道策略)、PathGuard(相对/变量/glob/`--`/tilde)、DangerGuard(黑名单/走私/管道段/confirm)、路由三态与容错、配置合并与校验、SshGuard(包装命令/fail-closed)。

## 与 pi-permissions 的关系

fork 自 `bu5hm4nn/pi-permissions` 的核心(parser/analyzers/policy 未经改动的部分直接复用),按纯闸门定位魔改:

- 🗑️ 删 `registerTool("ssh_bash")`、`ssh/execute.ts`、`ssh/validate.ts` —— 零执行
- 🔧 `guard.ts` 拆为 gate/ 五模块,新增 chain-guard(AST 单命令判定)与 path-guard(强制绝对路径)
- ★ 新 config.ts(JSON 三态路由)、ops-rules.ts(before_agent_start 注入)、通用化审批 UI(任意工具可弹)
- ✅ 保留 store/trust/fingerprint/audit 的 fail-closed 语义与测试过的策略存储
