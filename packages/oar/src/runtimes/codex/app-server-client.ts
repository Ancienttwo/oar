// BYOK change: Route Codex app-server through BYOK host seam with sticky terminal errors and typed server-request replies (Apache-2.0).
import type { SessionResources } from "../../contracts/session.js";
import { currentByokHost } from "../../shared/byok-host.js";
import { sessionEnvironment } from "../../shared/environment.js";
import { spawnLineProcess, type LineProcessOptions } from "../../shared/executable/index.js";
import type { CancellationObservation } from "../../shared/executable/process-cancellation.js";
import { asRecord, parseJson, type JsonRecord } from "../../shared/json.js";
import { redactError } from "../../shared/mcp-servers.js";
import { nativeErrorCause } from "../../shared/native-error.js";
import { redactTokenShapes } from "../../shared/token-redaction.js";

/** How a request settled, delivered synchronously as the reply line is read. */
export type RpcOutcome =
  | { readonly kind: "result"; readonly result: JsonRecord }
  | { readonly kind: "error"; readonly error: Error; readonly native?: JsonRecord }
  | { readonly kind: "exited"; readonly error: Error };

export interface AppServerHandlers {
  readonly onNotification: (method: string, params: JsonRecord) => void;
  // Preserve wire JSON-RPC id types (number | string) for caller-owned replies.
  readonly onServerRequest: (id: number | string, method: string, params: JsonRecord) => void;
}

export interface AppServerClient {
  readonly spawned: Promise<void>;
  readonly exited: Promise<number | null>;
  rootPid(): number | undefined;
  observeCancellation(): Promise<CancellationObservation>;
  request(method: string, params?: JsonRecord, onSettled?: (outcome: RpcOutcome) => void): Promise<JsonRecord>;
  notify(method: string, params: JsonRecord): void;
  respond(id: number | string, result: unknown): Promise<void>;
  rejectRequest(id: number | string, code: number, message: string): Promise<void>;
  handle(handlers: AppServerHandlers): void;
  mark(callback: () => void): void;
  onExit(handler: (code: number | null, reason?: string) => void): void;
  close?(): Promise<void>;
  kill(): void;
  readonly resources: () => Promise<SessionResources | null>;
}

interface Pending {
  readonly method: string;
  resolve(result: JsonRecord): void;
  reject(error: Error): void;
  settled(outcome: RpcOutcome): void;
}

export interface AppServerProcessOptions extends Pick<LineProcessOptions, "inheritStderr" | "killTree" | "shutdown"> {
  readonly redact?: (text: string) => string;
  readonly launchArgs?: readonly string[];
}

export function startAppServerClient(
  command: string,
  env?: Readonly<Record<string, string | null>>,
  configOverrides: Readonly<Record<string, string>> = {},
  cwd?: string,
  processOptions: AppServerProcessOptions = {},
): AppServerClient {
  const overrideArgs = Object.entries(configOverrides).flatMap(([key, value]) => ["-c", `${key}=${value}`]);
  const launchArgs = processOptions.launchArgs ?? [];
  const environment = sessionEnvironment(env);
  const child = spawnLineProcess(
    command,
    ["app-server", ...overrideArgs, ...launchArgs, "--listen", "stdio://"],
    { ...(cwd === undefined ? {} : { cwd }), env: environment, killTree: true },
  );
  // Session initialization observes spawn failures through its pending RPC.
  void child.spawned.catch(() => {});
  const pending = new Map<number, Pending>();
  const held: ((handlers: AppServerHandlers) => void)[] = [];
  let handlers: AppServerHandlers | null = null;
  const deliver = (delivery: (handlers: AppServerHandlers) => void): void => {
    if (handlers === null) {
      held.push(delivery);
    } else {
      delivery(handlers);
    }
  };
  let nextId = 1;
  // Sticky terminal error: exit or kill immediately settles pending requests and rejects later writes.
  let terminalError: Error | null = null;
  const terminate = (error: Error): void => {
    if (terminalError !== null) return;
    terminalError = error;
    const waiters = [...pending.values()];
    pending.clear();
    for (const waiter of waiters) {
      waiter.settled({ kind: "exited", error });
      waiter.reject(error);
    }
  };
  const redact = processOptions.redact ?? currentByokHost()?.redact ?? ((text: string): string => text);
  const safeRedact = (text: string): string => redactTokenShapes(redact(text));
  const writeAcknowledged = (text: string): Promise<void> =>
    child.writeAcknowledged !== undefined ? child.writeAcknowledged(text) : (child.write(text), Promise.resolve());

  child.onLine((line) => {
    if (terminalError !== null) return;
    const message = asRecord(parseJson(line));
    if (message === null) {
      return;
    }
    const hasId = typeof message.id === "number" || typeof message.id === "string";
    if (typeof message.method === "string") {
      const params = asRecord(message.params) ?? {};
      const { method } = message;
      if (hasId) {
        const id = message.id as number | string;
        deliver((target) => {
          target.onServerRequest(id, method, params);
        });
      } else {
        deliver((target) => {
          target.onNotification(method, params);
        });
      }
      return;
    }
    if (typeof message.id === "number" && pending.has(message.id)) {
      const waiter = pending.get(message.id);
      if (waiter === undefined) { return; }
      pending.delete(message.id);
      const error = asRecord(message.error);
      if (error !== null) {
        const cause = nativeErrorCause(waiter.method, error, safeRedact);
        const failure = new Error(safeRedact(typeof error.message === "string" ? error.message : "app-server error"), { cause });
        waiter.settled({ kind: "error", error: failure, native: cause.native });
        waiter.reject(failure);
      } else {
        const result = asRecord(message.result) ?? {};
        waiter.settled({ kind: "result", result });
        waiter.resolve(result);
      }
    }
  });
  child.onExit(() => {
    terminate(redactError(child.exitError?.() ?? new Error("app-server exited"), safeRedact) as Error);
  });

  return {
    spawned: child.spawned,
    exited: child.exited,
    rootPid: () => child.pid,
    observeCancellation: async () => { const observation = await child.observeCancellation(); return observation; },
    async request(method, params, onSettled) {
      const settled = onSettled ?? ((): void => {});
      if (terminalError !== null) {
        const error = terminalError;
        settled({ kind: "exited", error });
        throw error;
      }
      const id = nextId;
      nextId += 1;
      const result = await new Promise<JsonRecord>((resolve, reject) => {
        pending.set(id, { method, resolve, reject, settled });
        try {
          child.write(`${JSON.stringify(params === undefined ? { id, method } : { id, method, params })}\n`);
        } catch (error) {
          pending.delete(id);
          throw error;
        }
      });
      return result;
    },
    notify(method, params) {
      if (terminalError !== null) throw terminalError;
      child.write(`${JSON.stringify({ method, params })}\n`);
    },
    respond(id, result) {
      if (terminalError !== null) throw terminalError;
      return writeAcknowledged(`${JSON.stringify({ id, result })}\n`);
    },
    rejectRequest(id, code, message) {
      if (terminalError !== null) throw terminalError;
      return writeAcknowledged(`${JSON.stringify({ id, error: { code, message } })}\n`);
    },
    handle(registered) {
      if (terminalError !== null) throw terminalError;
      if (handlers !== null) {
        throw new Error("app-server handlers are already registered");
      }
      handlers = registered;
      for (const delivery of held.splice(0)) {
        delivery(registered);
      }
    },
    mark(callback) {
      deliver(() => {
        callback();
      });
    },
    onExit(handler) {
      child.onExit(handler);
    },
    kill() {
      terminate(new Error("app-server killed"));
      child.kill();
    },
    resources: child.resources,
  };
}
