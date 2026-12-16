// BYOK change: Route hosted ACP terminals through the fail-closed BYOK host seam with retryable disposal (Apache-2.0).
/* oxlint-disable typescript/promise-function-async -- SDK handlers deliberately return terminal promises directly. */
import {
  RequestError,
  type CreateTerminalRequest,
  type CreateTerminalResponse,
  type KillTerminalRequest,
  type KillTerminalResponse,
  type ReleaseTerminalRequest,
  type ReleaseTerminalResponse,
  type TerminalOutputRequest,
  type TerminalOutputResponse,
  type WaitForTerminalExitRequest,
  type WaitForTerminalExitResponse,
} from "@agentclientprotocol/sdk";
import type { ChildProcess } from "node:child_process";
import { randomUUID } from "node:crypto";
import path from "node:path";
import { StringDecoder } from "node:string_decoder";
import { byokCleanEnv, requireByokHost, type ByokTerminalProcess } from "../byok-host.js";

const DEFAULT_OUTPUT_LIMIT = 4 * 1024 * 1024;
const MAX_OUTPUT_LIMIT = 16 * 1024 * 1024;

interface ExitStatus {
  readonly exitCode: number | null;
  readonly signal: string | null;
}

export type AcpTerminalProcess = ByokTerminalProcess;

export type SpawnAcpTerminal = (
  command: string,
  args: readonly string[],
  options: { readonly cwd: string; readonly env: Readonly<Record<string, string>>; readonly shell: boolean },
) => AcpTerminalProcess;

interface TerminalState {
  readonly process: AcpTerminalProcess;
  readonly child: ChildProcess;
  readonly exited: Promise<ExitStatus>;
  readonly sessionId: string;
  readonly stderrDecoder: StringDecoder;
  readonly stdoutDecoder: StringDecoder;
  readonly terminalId: string;
  readonly outputLimit: number;
  exitStatus: ExitStatus | null;
  output: string;
  truncated: boolean;
}

export interface AcpTerminalHost {
  create(params: CreateTerminalRequest): Promise<CreateTerminalResponse>;
  output(params: TerminalOutputRequest): TerminalOutputResponse;
  waitForExit(params: WaitForTerminalExitRequest): Promise<WaitForTerminalExitResponse>;
  kill(params: KillTerminalRequest): KillTerminalResponse;
  release(params: ReleaseTerminalRequest): Promise<ReleaseTerminalResponse>;
  dispose(): Promise<void>;
}

/** The host a session owns: the runtime's terminal surface, plus ending chosen terminals. */
export interface OwnedAcpTerminalHost extends AcpTerminalHost {
  end(terminalIds: readonly string[]): Promise<{ readonly signalled: number }>;
}

export interface AcpTerminalHostOptions {
  readonly shellCommand?: boolean;
  /** Native process issuing reverse terminal requests. */
  readonly agentPid?: () => number | undefined;
}

function invalid(message: string): never {
  throw RequestError.invalidParams(undefined, message);
}

function outputLimit(value: number | null | undefined): number {
  if (value === undefined || value === null) {
    return DEFAULT_OUTPUT_LIMIT;
  }
  if (!Number.isFinite(value) || value < 0) {
    invalid("ACP terminal outputByteLimit must be finite and nonnegative");
  }
  return Math.min(Math.floor(value), MAX_OUTPUT_LIMIT);
}

function tailAtCharacterBoundary(value: string, limit: number): string {
  const encoded = Buffer.from(value);
  if (encoded.byteLength <= limit) {
    return value;
  }
  let start = encoded.byteLength - limit;
  while (start < encoded.byteLength) {
    const byte = encoded[start];
    if (byte === undefined || (byte & 0xC0) !== 0x80) {
      break;
    }
    start += 1;
  }
  return encoded.subarray(start).toString("utf8");
}

function appendOutput(state: TerminalState, text: string): void {
  if (text.length === 0) {
    return;
  }
  const combined = `${state.output}${text}`;
  if (Buffer.byteLength(combined) > state.outputLimit) {
    state.truncated = true;
    state.output = tailAtCharacterBoundary(combined, state.outputLimit);
  } else {
    state.output = combined;
  }
}

function terminalFor(
  terminals: ReadonlyMap<string, TerminalState>,
  params: TerminalOutputRequest,
): TerminalState {
  const terminal = terminals.get(params.terminalId);
  if (terminal === undefined || terminal.sessionId !== params.sessionId) {
    invalid(`Unknown ACP terminal: ${params.terminalId}`);
  }
  return terminal;
}

async function stopTerminal(state: TerminalState): Promise<void> {
  await state.process.dispose();
  await state.exited;
}

/** Host implementation of ACP v1's typed terminal reverse-RPC surface over the BYOK host seam. */
export function createAcpTerminalHost(
  cwd: string,
  environment: NodeJS.ProcessEnv,
  options: AcpTerminalHostOptions = {},
): OwnedAcpTerminalHost {
  // Capture synchronously so late reverse-RPC callbacks never depend on AsyncLocalStorage propagation.
  const host = requireByokHost("createAcpTerminalHost");
  const baseEnv = byokCleanEnv(environment);
  const terminals = new Map<string, TerminalState>();
  // Keep released/disposing terminals tracked until their tree is reaped so retries wait for them.
  const stopping = new Map<string, TerminalState>();
  let closing = false;
  let disposal: Promise<void> | undefined;
  const stop = async (state: TerminalState): Promise<void> => {
    terminals.delete(state.terminalId);
    stopping.set(state.terminalId, state);
    await stopTerminal(state);
    stopping.delete(state.terminalId);
  };

  const create = async (params: CreateTerminalRequest): Promise<CreateTerminalResponse> => {
    if (params.command.length === 0) {
      invalid("ACP terminal request requires command");
    }
    if (params.cwd !== undefined && params.cwd !== null && !path.isAbsolute(params.cwd)) {
      invalid("ACP terminal cwd must be an absolute path");
    }
    if (closing) {
      throw RequestError.internalError(undefined, "ACP terminal host is disposed");
    }
    if (host.spawnTerminal === undefined) {
      throw new Error("BYOK OAR host scope required for spawnTerminal");
    }
    const terminalId = randomUUID();
    const owned = host.spawnTerminal(params.command, params.args ?? [], {
      cwd: params.cwd ?? cwd,
      env: {
        ...baseEnv,
        ...Object.fromEntries((params.env ?? []).map(({ name, value }) => [name, value])),
      },
      shell: options.shellCommand === true && params.args === undefined,
    });
    const { child } = owned;
    const { stdout, stderr } = child;
    if (stdout === null || stderr === null) {
      await owned.dispose();
      throw RequestError.internalError(undefined, "ACP terminal process has no output streams");
    }
    const { promise: exited, resolve: resolveExited } = Promise.withResolvers<ExitStatus>();
    const state: TerminalState = {
      process: owned,
      child,
      exited,
      sessionId: params.sessionId,
      stderrDecoder: new StringDecoder("utf8"),
      stdoutDecoder: new StringDecoder("utf8"),
      terminalId,
      outputLimit: outputLimit(params.outputByteLimit),
      exitStatus: null,
      output: "",
      truncated: false,
    };
    terminals.set(terminalId, state);
    stdout.on("data", (chunk: Buffer | string) => {
      appendOutput(state, state.stdoutDecoder.write(Buffer.from(chunk)));
    });
    stderr.on("data", (chunk: Buffer | string) => {
      appendOutput(state, state.stderrDecoder.write(Buffer.from(chunk)));
    });
    const finish = (status: ExitStatus): void => {
      if (state.exitStatus !== null) {
        return;
      }
      appendOutput(state, state.stdoutDecoder.end());
      appendOutput(state, state.stderrDecoder.end());
      state.exitStatus = status;
      resolveExited(status);
    };
    child.once("close", (exitCode, signal) => {
      finish({ exitCode, signal });
    });
    child.once("error", () => {
      finish({ exitCode: null, signal: null });
    });
    try {
      await owned.spawned;
    } catch (error) {
      terminals.delete(terminalId);
      throw RequestError.internalError(
        undefined,
        error instanceof Error ? error.message : "Failed to create ACP terminal",
      );
    }
    return { terminalId };
  };

  const output = (params: TerminalOutputRequest): TerminalOutputResponse => {
    const state = terminalFor(terminals, params);
    return {
      output: state.output,
      truncated: state.truncated,
      ...(state.exitStatus === null ? {} : { exitStatus: state.exitStatus }),
    };
  };

  const waitForExit = async (
    params: WaitForTerminalExitRequest,
  ): Promise<WaitForTerminalExitResponse> => ({
    ...await terminalFor(terminals, params).exited,
  });

  const kill = (params: KillTerminalRequest): KillTerminalResponse => {
    const state = terminalFor(terminals, params);
    if (state.exitStatus === null) {
      state.process.terminate();
    }
    return {};
  };

  const release = async (params: ReleaseTerminalRequest): Promise<ReleaseTerminalResponse> => {
    const state = terminalFor(terminals, params);
    await stop(state);
    return {};
  };

  return {
    create,
    output,
    waitForExit,
    kill,
    release,
    async end(terminalIds) {
      const running = [...new Set(terminalIds)].flatMap((id) => {
        const state = terminals.get(id);
        return state === undefined || state.exitStatus !== null ? [] : [state];
      });
      await Promise.all(running.map(async (state) => { await stopTerminal(state); }));
      return { signalled: running.length };
    },
    dispose() {
      closing = true;
      disposal ??= Promise.all([...terminals.values(), ...stopping.values()].map(stop))
        .then(() => undefined, (error: unknown) => {
          disposal = undefined;
          throw error;
        });
      return disposal;
    },
  };
}
