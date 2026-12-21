// BYOK change: Fail-closed spawnLineProcess delegation through the BYOK host seam, without cross-spawn (Apache-2.0).
import type { Duplex, Readable, Writable } from "node:stream";
import type { ProcessDiagnostics } from "./diagnostics.js";
import type { CancellationObservation } from "./process-cancellation.js";
import type { treeResourcesReader } from "./process-resources.js";
import { adaptByokLineProcess, byokCleanEnv, requireByokHost } from "../byok-host.js";

export { trackOwnedProcess } from "./ownership.js";
export { killGraceMs, KILL_GRACE_MS, killProcessTree, signalProcessGroup, OWN_PROCESS_GROUP } from "./process-signals.js";

export interface LineProcessOptions {
  readonly cwd?: string;
  readonly env?: NodeJS.ProcessEnv;
  readonly inheritStderr?: boolean;
  readonly killTree?: boolean;
  readonly shutdown?: "stdin";
  readonly extraPipe?: boolean;
}

/** A long-lived child whose raw streams can also be observed line-by-line. */
export interface LineProcess {
  readonly spawned: Promise<void>;
  readonly pid?: number;
  readonly exited: Promise<number | null>;
  readonly stdin: Writable;
  readonly stdout: Readable;
  readonly extraPipe?: Duplex;
  diagnostics(): ProcessDiagnostics;
  stopping(): boolean;
  prepareShutdown(): Promise<void>;
  markNativeStop(): void;
  observeCancellation(): Promise<CancellationObservation>;
  write(text: string): void;
  /** BYOK change: native reply write receipt when backed by an owned transport. */
  writeAcknowledged?(text: string): Promise<void>;
  /** BYOK change: record current descendants in the SDK process-tree authority before a native cancel. */
  observeDescendants?(): void;
  /** BYOK change: bounded transport exit diagnostic. */
  exitError?(): Error;
  /** BYOK change: idempotent process-tree disposal receipt. */
  dispose?(): Promise<void>;
  /** BYOK change: true when the process exited before any kill or transport failure. */
  readonly exitedOnItsOwn?: boolean;
  onLine(handler: (line: string) => void): void;
  onExit(handler: (code: number | null, reason?: string) => void): void;
  kill(): void;
  forceKill(): void;
  readonly resources: ReturnType<typeof treeResourcesReader>;
}

/** Delegate every line-process spawn fail-closed to the active BYOK host scope. */
export function spawnLineProcess(
  command: string,
  args: readonly string[],
  options: LineProcessOptions = {},
): LineProcess {
  const host = requireByokHost("spawnLineProcess");
  if (host.spawnLineProcess === undefined) {
    throw new Error("BYOK OAR host scope does not provide spawnLineProcess");
  }
  const child = host.spawnLineProcess(command, args, {
    ...(options.cwd === undefined ? {} : { cwd: options.cwd }),
    env: byokCleanEnv(options.env),
  });
  return adaptByokLineProcess(child);
}
