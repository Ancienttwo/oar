// BYOK change: Fail-closed runExecutable delegation through the BYOK host seam (Apache-2.0).
import { stderrTail, type ProcessDiagnostics } from "./diagnostics.js";
import { byokCleanEnv, requireByokHost } from "../byok-host.js";

export interface ExecutableResult {
  readonly ok: boolean;
  readonly stdout: string;
  readonly stderr: string;
  readonly exitCode: number | null;
  readonly diagnostics?: ProcessDiagnostics;
}

export interface ExecutableRunOptions {
  readonly cwd?: string;
  readonly env?: NodeJS.ProcessEnv;
  readonly timeoutMs?: number;
  readonly stdoutFd?: number;
  readonly input?: string;
  readonly signal?: AbortSignal;
}

export type ExecutableRunner = (
  executable: string,
  args: readonly string[],
  options?: ExecutableRunOptions,
) => Promise<ExecutableResult>;

/** Delegate every short-lived executable command fail-closed to the active BYOK host scope. */
export const runExecutable: ExecutableRunner = async (executable, args, options = {}) => {
  const host = requireByokHost("runExecutable");
  if (host.runExecutable === undefined) {
    throw new Error("BYOK OAR host scope does not provide runExecutable");
  }
  const signal = options.signal === undefined ? host.signal
    : host.signal === undefined || host.signal === options.signal ? options.signal
    : AbortSignal.any([options.signal, host.signal]);
  const result = await host.runExecutable(executable, args, {
    ...(options.cwd === undefined ? {} : { cwd: options.cwd }),
    env: byokCleanEnv(options.env),
    timeoutMs: options.timeoutMs ?? 15_000,
    ...(signal === undefined ? {} : { signal }),
  });
  if (result.ok) {
    return { ok: true, stdout: result.stdout, stderr: result.stderr, exitCode: result.exitCode };
  }
  return {
    ok: false,
    stdout: result.stdout,
    stderr: result.stderr,
    exitCode: result.exitCode,
    diagnostics: {
      exitCode: result.exitCode,
      signal: null,
      stderr: stderrTail(result.stderr),
      ...(result.exitCode === null ? { error: { message: "command did not exit normally" } } : {}),
    },
  };
};
