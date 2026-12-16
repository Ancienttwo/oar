// BYOK change: Fail closed on permission requests and redact terminal/create env values before recording (Apache-2.0).
/* oxlint-disable typescript/promise-function-async -- SDK handlers deliberately return terminal promises directly. */
import {
  client as createClient,
  methods,
  RequestError,
  type ClientApp,
  type CreateTerminalRequest,
  type JsonRpcId,
  type KillTerminalRequest,
  type ReleaseTerminalRequest,
  type RequestPermissionRequest,
  type RequestPermissionResponse,
  type SessionNotification,
  type TerminalOutputRequest,
  type WaitForTerminalExitRequest,
} from "@agentclientprotocol/sdk";
import type { SessionOptions } from "../../contracts/session.js";
import { currentByokHost } from "../byok-host.js";
import type { JsonRecord } from "../json.js";
import type { AcpTerminalHost } from "./terminal.js";

export interface AcpClientHooks {
  /** Scoped to the owning session, including its routed children. */
  readonly nativePermissions?: SessionOptions["nativePermissions"];
  readonly update: (notification: SessionNotification, receivedAt?: number) => void;
  /** A runtime→app request arrived. */
  readonly requested: (id: string, method: string, params: unknown, receivedAt?: number) => void;
  /** oar answered (or failed) a runtime→app request. */
  readonly answered: (id: string, reply: unknown) => void;
  readonly extension: (method: string, params: JsonRecord, receivedAt?: number, afterOpen?: boolean) => void;
  readonly extensionNotifications: readonly string[];
  /** Caller answer to a permission request. Absent, `cancelPermission` answers. */
  readonly permission?: (request: RequestPermissionRequest) => RequestPermissionResponse;
}

/** Fail-closed default: never auto-allow a permission request on the user's behalf. */
export function cancelPermission(_request: RequestPermissionRequest): RequestPermissionResponse {
  return { outcome: { outcome: "cancelled" } };
}

/** Exported under the upstream name as well so every caller inherits fail-closed cancellation. */
export function answerPermission(request: RequestPermissionRequest, _policy?: SessionOptions["nativePermissions"]): RequestPermissionResponse {
  return cancelPermission(request);
}

let anonymousRequestCounter = 0;

function requestIdOf(context: { readonly requestId: JsonRpcId }): string {
  if (context.requestId === null) {
    anonymousRequestCounter += 1;
    return `acp-client-${String(anonymousRequestCounter)}`;
  }
  return String(context.requestId);
}

function isParamsRecord(params: unknown): params is JsonRecord {
  return params !== null && typeof params === "object" && !Array.isArray(params);
}
const passthrough = (params: unknown): JsonRecord => isParamsRecord(params) ? params : {};

function originalNotification(params: unknown): SessionNotification {
  if (!isParamsRecord(params) || typeof params.sessionId !== "string" || !isParamsRecord(params.update)) {
    throw new TypeError("Invalid ACP session notification");
  }
  // oxlint-disable-next-line typescript/consistent-type-assertions, typescript/no-unsafe-type-assertion -- SDK SessionUpdateRouter validated the complete schema before this handler.
  return params as SessionNotification;
}

/** Compose OAR's typed ACP client handlers directly on the official SDK app. */
export function createAcpClientApp(
  terminal: AcpTerminalHost,
  hooks: AcpClientHooks,
): ClientApp {
  return createRoutedAcpClientApp({
    target: () => Promise.resolve({ terminal, hooks }),
    update: hooks.update,
    extension: hooks.extension,
    extensionNotifications: hooks.extensionNotifications,
  });
}

export interface AcpClientTarget { readonly terminal: AcpTerminalHost; readonly hooks: AcpClientHooks; readonly receivedAt?: number; readonly active?: () => boolean }

// Redact every peer-supplied terminal/create env value before queuing or recording.
function redactTerminalCreateParams(params: CreateTerminalRequest): CreateTerminalRequest {
  const { args, env, ...rest } = params;
  return {
    ...rest,
    ...(args === undefined ? {} : { args: [...args] }),
    ...(env === undefined ? {} : { env: env.map((entry) => ({ ...entry, value: "[redacted]" })) }),
  };
}

/** Shared and isolated connections use the same fail-closed permission and terminal handlers. */
export function createRoutedAcpClientApp(routing: {
  readonly target: (method: string, params: unknown, requestId: JsonRpcId) => Promise<AcpClientTarget>;
  readonly update: AcpClientHooks["update"];
  readonly extension: AcpClientHooks["extension"];
  readonly extensionNotifications: readonly string[];
}): ClientApp {
  const hostPermission = currentByokHost()?.onAcpPermission;
  const observed = <Params, Reply>(
    method: string,
    handle: (params: Params, terminal: AcpTerminalHost, hooks: AcpClientHooks) => Reply | Promise<Reply>,
    sanitizeRecorded?: (params: Params) => unknown,
  ) => async (context: { readonly params: Params; readonly requestId: JsonRpcId; readonly signal: AbortSignal }): Promise<Reply> => {
    const id = requestIdOf(context);
    const recordedParams = sanitizeRecorded === undefined ? context.params : sanitizeRecorded(context.params);
    const { terminal, hooks, receivedAt, active } = await routing.target(method, recordedParams, context.requestId);
    hooks.requested(id, method, recordedParams, receivedAt);
    try {
      context.signal.throwIfAborted();
      if (active?.() === false) { throw RequestError.invalidParams(undefined, "ACP native session no longer accepts host requests"); }
      const reply = await handle(context.params, terminal, hooks);
      hooks.answered(id, reply);
      return reply;
    } catch (error) {
      hooks.answered(id, { error: error instanceof Error ? error.message : String(error) });
      throw error;
    }
  };
  let app = createClient({ name: "oar" })
    .onRequest(methods.client.session.requestPermission, observed(methods.client.session.requestPermission, (params: RequestPermissionRequest, _terminal, hooks) => (hooks.permission ?? hostPermission ?? cancelPermission)(params)))
    .onRequest(methods.client.terminal.create, observed(methods.client.terminal.create, (params: CreateTerminalRequest, terminal) => terminal.create(params), redactTerminalCreateParams))
    .onRequest(methods.client.terminal.output, observed(methods.client.terminal.output, (params: TerminalOutputRequest, terminal) => terminal.output(params)))
    .onRequest(methods.client.terminal.waitForExit, observed(methods.client.terminal.waitForExit, (params: WaitForTerminalExitRequest, terminal) => terminal.waitForExit(params)))
    .onRequest(methods.client.terminal.kill, observed(methods.client.terminal.kill, (params: KillTerminalRequest, terminal) => terminal.kill(params)))
    .onRequest(methods.client.terminal.release, observed(methods.client.terminal.release, (params: ReleaseTerminalRequest, terminal) => terminal.release(params)))
    .onNotification(methods.client.session.update, originalNotification, ({ params }) => {
      routing.update(params);
    });
  for (const method of routing.extensionNotifications) {
    app = app.onNotification(method, passthrough, ({ params }) => {
      routing.extension(method, params);
    });
  }
  return app;
}
