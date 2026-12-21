// BYOK change: Fail-closed runIsolated delegation through the BYOK host seam, without cross-spawn (Apache-2.0).
import { assertPositiveTimerMs } from "../timer.js";
import { byokCleanEnv, requireByokHost } from "../byok-host.js";

export interface IsolatedResult {
  readonly exitCode: number | null;
  readonly timedOut: boolean;
  readonly stdout: string;
  readonly stderr: string;
}

export interface IsolatedRunOptions {
  readonly env: NodeJS.ProcessEnv;
  readonly timeoutMs: number;
  readonly stdinFd?: number;
  readonly onOutput?: (stream: "stdout" | "stderr", chunk: string) => void;
}

export async function runIsolated(command: string, args: readonly string[], options: IsolatedRunOptions): Promise<IsolatedResult> {
  assertPositiveTimerMs(options.timeoutMs);
  const host = requireByokHost("runIsolated");
  if (host.runExecutable === undefined) {
    throw new Error("BYOK OAR host scope does not provide runExecutable");
  }
  try {
    const result = await host.runExecutable(command, args, {
      env: byokCleanEnv(options.env),
      timeoutMs: options.timeoutMs,
      ...(host.signal === undefined ? {} : { signal: host.signal }),
    });
    return { exitCode: result.exitCode, timedOut: false, stdout: result.stdout, stderr: result.stderr };
  } catch (error) {
    if (error instanceof DOMException && error.name === "TimeoutError") {
      return { exitCode: null, timedOut: true, stdout: "", stderr: "" };
    }
    throw error;
  }
}

export function isolatedOutput(result: Pick<IsolatedResult, "stdout" | "stderr" | "timedOut">, timeoutMs?: number, label?: string): string {
  if (result.timedOut && timeoutMs !== undefined) {
    return `${label ?? "command"} timed out after ${String(timeoutMs)}ms`;
  }
  const stderr = result.stderr.trim();
  const stdout = result.stdout.trim();
  if (stderr !== "" && stdout !== "") { return `${stderr}\n${stdout}`; }
  return stderr || stdout;
}
