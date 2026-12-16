// BYOK change: Host execution seam for caller-owned processes, explicit environments, permissions and observation (Apache-2.0).
import { AsyncLocalStorage } from "node:async_hooks";
import { PassThrough, Writable } from "node:stream";
import type { RequestPermissionRequest, RequestPermissionResponse } from "@agentclientprotocol/sdk";
import type { ChildProcess } from "node:child_process";
import type { RawEvent } from "../contracts/session.js";
import type { JsonRecord } from "./json.js";
import type { LineProcess } from "./executable/process.js";

export interface ByokSpawnLineOptions {
  readonly cwd?: string;
  readonly env: Readonly<Record<string, string>>;
}

export interface ByokLineProcess {
  readonly spawned: Promise<void>;
  readonly pid?: number;
  readonly exited: Promise<number | null>;
  onLine(handler: (line: string) => void): void;
  onExit(handler: (code: number | null) => void): void;
  write(text: string): void;
  writeAcknowledged?(text: string): Promise<void>;
  kill(): void;
  dispose?(): Promise<void>;
  observeDescendants?(): void;
  exitError?(): Error;
  readonly exitedOnItsOwn?: boolean;
}

export interface ByokRunOptions {
  readonly cwd?: string;
  readonly env: Readonly<Record<string, string>>;
  readonly timeoutMs: number;
  readonly signal?: AbortSignal;
}

export interface ByokExecutableResult {
  readonly ok: boolean;
  readonly exitCode: number | null;
  readonly stdout: string;
  readonly stderr: string;
}

export interface ByokTerminalProcess {
  readonly child: ChildProcess;
  readonly spawned: Promise<void>;
  terminate(): void;
  dispose(): Promise<void>;
}

export interface ByokDshLaunch {
  readonly directory: string;
  readonly patches: readonly string[];
}

export interface ByokOarHost {
  readonly spawnLineProcess?: (command: string, args: readonly string[], options: ByokSpawnLineOptions) => ByokLineProcess;
  readonly runExecutable?: (command: string, args: readonly string[], options: ByokRunOptions) => Promise<ByokExecutableResult>;
  readonly spawnTerminal?: (command: string, args: readonly string[], options: { readonly cwd: string; readonly env: Readonly<Record<string, string>>; readonly shell: boolean }) => ByokTerminalProcess;
  readonly signal?: AbortSignal;
  readonly startupSignal?: AbortSignal;
  readonly redact?: (text: string) => string;
  readonly explicitCredentials?: readonly string[];
  readonly onAcpPermission?: (request: RequestPermissionRequest) => RequestPermissionResponse;
  readonly onStreamJsonAppRequest?: (request: { readonly id: string; readonly type: string; readonly native: JsonRecord }, respond: (reply: Record<string, unknown>) => Promise<void>) => void;
  readonly onRecord?: (record: RawEvent) => void;
  readonly onReady?: (sessionId: string) => void;
  readonly dshLaunch?: ByokDshLaunch;
}

// Share one AsyncLocalStorage across separate bundled entries (e.g., #byok-acp-runtime, #byok-oar-readers).
const HOST_STORAGE_KEY = Symbol.for("@byok-sdk/oar-host-storage");
const globalStore = globalThis as Record<PropertyKey, unknown>;
const storage = (globalStore[HOST_STORAGE_KEY] ??= new AsyncLocalStorage<ByokOarHost>()) as AsyncLocalStorage<ByokOarHost>;

/** Run `fn` inside an explicit BYOK OAR host scope; nested scopes inherit unspecified parent fields. */
export function runWithByokOarHost<T>(host: ByokOarHost, fn: () => T): T {
  const parent = storage.getStore();
  return storage.run(parent === undefined ? host : { ...parent, ...host }, fn);
}

/** Current active BYOK host scope, or undefined outside `runWithByokOarHost`. */
export function currentByokHost(): ByokOarHost | undefined {
  return storage.getStore();
}

/** Fail closed whenever an OAR execution primitive is reached outside an explicit BYOK host scope. */
export function requireByokHost(capability: string): ByokOarHost {
  const host = storage.getStore();
  if (host === undefined) {
    throw new Error(`BYOK OAR host scope required for ${capability}`);
  }
  return host;
}

/** BYOK never inherits ambient `process.env` into OAR session or reader environments. */
export function byokExplicitInheritedEnv(): Readonly<NodeJS.ProcessEnv> {
  return {};
}

/** Strip undefined values so owned spawn hooks always receive an explicit string map. */
export function byokCleanEnv(env: Readonly<NodeJS.ProcessEnv> | undefined): Record<string, string> {
  const clean: Record<string, string> = {};
  if (env === undefined) { return clean; }
  for (const [key, value] of Object.entries(env)) {
    if (typeof value === "string") { clean[key] = value; }
  }
  return clean;
}

/** Adapt a BYOK owned line process to OAR's LineProcess contract while preserving BYOK hooks. */
export function adaptByokLineProcess(child: ByokLineProcess): LineProcess {
  let spawnSettled = false;
  let spawnFailed = false;
  let stopped = false;
  const queuedWrites: string[] = [];
  let stdoutStream: PassThrough | undefined = undefined;

  void child.spawned.then(
    () => {
      spawnSettled = true;
      if (stopped) { queuedWrites.length = 0; return; }
      for (const pending of queuedWrites.splice(0)) {
        try { child.write(pending); } catch { break; }
      }
    },
    () => {
      spawnSettled = true;
      spawnFailed = true;
      queuedWrites.length = 0;
    },
  );

  const write = (text: string): void => {
    if (stopped) {
      child.write(text);
      return;
    }
    if (!spawnSettled && queuedWrites.length > 0) {
      queuedWrites.push(text);
      return;
    }
    try {
      child.write(text);
    } catch (error) {
      if (!spawnSettled && !spawnFailed && error instanceof Error && error.message === "owned line process is not writable") {
        queuedWrites.push(text);
        return;
      }
      throw error;
    }
  };

  const stdin = new Writable({
    write(chunk, _encoding, callback) {
      const text = typeof chunk === "string" ? chunk : Buffer.from(chunk as Uint8Array).toString("utf8");
      try {
        write(text);
        callback();
      } catch (error) {
        callback(error instanceof Error ? error : new Error(String(error)));
      }
    },
  });
  stdin.on("error", () => {});

  const kill = (): void => {
    stopped = true;
    queuedWrites.length = 0;
    child.kill();
  };

  const adapted: LineProcess = {
    spawned: child.spawned,
    get pid() { return child.pid; },
    exited: child.exited,
    stdin,
    get stdout() {
      if (stdoutStream === undefined) {
        stdoutStream = new PassThrough();
        child.onLine((line) => { stdoutStream?.write(`${line}\n`); });
        child.onExit(() => { stdoutStream?.end(); });
      }
      return stdoutStream;
    },
    diagnostics: () => ({ exitCode: null, signal: null, stderr: "" }),
    stopping: () => stopped,
    prepareShutdown: () => Promise.resolve(),
    markNativeStop: () => {},
    observeCancellation: () => Promise.resolve({ ok: false, source: process.platform === "win32" ? "windows" : process.platform === "linux" ? "procfs" : "ps", elapsedMs: 0, reason: "missing_host" }),
    write,
    ...(child.writeAcknowledged === undefined ? {} : { writeAcknowledged: (text: string) => child.writeAcknowledged!(text) }),
    ...(child.observeDescendants === undefined ? {} : { observeDescendants: () => child.observeDescendants!() }),
    ...(child.exitError === undefined ? {} : { exitError: () => child.exitError!() }),
    ...(child.dispose === undefined ? {} : { dispose: () => child.dispose!() }),
    get exitedOnItsOwn() { return child.exitedOnItsOwn; },
    onLine: (handler) => { child.onLine(handler); },
    onExit: (handler) => { child.onExit((code) => { handler(code); }); },
    kill,
    forceKill: kill,
    resources: () => Promise.resolve(null),
  };
  return adapted;
}
