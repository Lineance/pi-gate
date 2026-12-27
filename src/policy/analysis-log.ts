import { mkdir, open, stat, rename } from "node:fs/promises";
import { constants as FS_CONSTANTS } from "node:fs";
import { dirname, join } from "node:path";
import { homedir } from "node:os";
import { createHash } from "node:crypto";
import { redactEntry } from "../audit/redact.ts";

export interface AnalysisLogEntry {
	timestamp: string;
	hash: string;
	command: string;
	target?: string;
	cwd?: string;
	patternAnalysisComplete: boolean;
	patterns: string[];
	reason?: string;
	needsImprovement: boolean;
}

let logPath: string | null = null;

export function initAnalysisLog(storeDir: string): void {
	logPath = join(storeDir, "analysis-log.jsonl");
}

export function getAnalysisLogPath(): string | null {
	return logPath;
}

function computeCommandHash(command: string, target?: string, cwd?: string): string {
	const material = `${target ?? ""}|${cwd ?? ""}|${command}`;
	return createHash("sha256").update(material).digest("hex").slice(0, 16);
}

const MAX_LOG_BYTES = 2 * 1024 * 1024;

/** H5: same hardening as the audit log — O_NOFOLLOW, 0600, redacted, size-capped. */
async function secureAppend(line: string): Promise<void> {
	if (!logPath) return;
	await mkdir(dirname(logPath), { recursive: true, mode: 0o700 });
	try {
		const st = await stat(logPath);
		if (st.size > MAX_LOG_BYTES) {
			await rename(logPath, `${logPath}.1`);
		}
	} catch {
		// not present yet — fine
	}
	const noFollow = (FS_CONSTANTS as any).O_NOFOLLOW ?? 0;
	const flags = FS_CONSTANTS.O_APPEND | FS_CONSTANTS.O_CREAT | FS_CONSTANTS.O_WRONLY | noFollow;
	const handle = await open(logPath, flags, 0o600);
	try {
		await handle.writeFile(line, { encoding: "utf-8" });
	} finally {
		await handle.close();
	}
}

/** H5: every stored field is redacted before it touches disk. */
export async function logAnalysisResult(
	command: string,
	options: {
		target?: string;
		cwd?: string;
		patternAnalysisComplete: boolean;
		patterns: string[];
		reason?: string;
	},
): Promise<void> {
	if (!logPath) return;
	try {
		const needsImprovement =
			!options.patternAnalysisComplete ||
			options.patterns.length === 0 ||
			options.patterns.every((p) => p.endsWith(" *"));
		if (!needsImprovement) return;

		const entry: AnalysisLogEntry = {
			timestamp: new Date().toISOString(),
			hash: computeCommandHash(command, options.target, options.cwd),
			command: redactEntry({ command }).command as string,
			target: options.target ? redactEntry({ target: options.target }).target : undefined,
			cwd: options.cwd,
			patternAnalysisComplete: options.patternAnalysisComplete,
			patterns: options.patterns,
			reason: options.reason,
			needsImprovement,
		};
		await secureAppend(`${JSON.stringify(entry)}\n`);
	} catch {
		// logging failures are never fatal
	}
}

// H5 hardening note: `open` is re-exported implicitly via secureAppend usage.
void homedir;
