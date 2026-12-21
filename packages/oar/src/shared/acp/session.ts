// BYOK change: Protocol-aware ACP record redaction, root markers, and host-scoped observation/hooks (Apache-2.0).
/* oxlint-disable import/max-dependencies, max-lines -- Session assembly wires the environment, process, terminal host, recorder and control machinery. */
/* oxlint-disable typescript/promise-function-async -- SDK callbacks deliberately return the SDK's native promises. */
import type { SessionCleanup } from "../../contracts/placement.js";
import type { AvailableInstallation } from "../../contracts/installation.js";
import type {
  AdapterSession,
  ControlResult,
  InputOptions,
  RawEvent,
  RequestBody,
  RequestRecord,
  ResponseBody,
  RuntimeEventBody,
  Session,
  SessionOptions,
  StartSession,
} from "../../contracts/session.js";
import type { SessionConfiguration } from "../../contracts/configure.js";
import type { RequestPermissionRequest } from "@agentclientprotocol/sdk";
import { currentByokHost, type ByokOarHost } from "../byok-host.js";
import { isProjectedToolInput, redactRuntimeRecord, sessionCredentialRedactor, type CredentialRedactor, type CredentialRedactionTail } from "../credential-redactor.js";
import { sessionEnvironment } from "../environment.js";
import { cleanupFailureReason } from "../executable/process-cleanup.js";
import { reportedStderr } from "../executable/reported-stderr.js";
import { asRecord, type JsonRecord } from "../json.js";
import { manualCompaction, type CompactionOperation } from "../manual-compaction.js";
import type { ProcessLease, PooledProcess } from "../process-pool.js";
import { processSessionLifecycle } from "../process-session.js";
import { checkRetainedBytes, checkRetainedRecords } from "../record-retention.js";
import type { SessionCredentials } from "../session-credentials.js";
import { createSessionKernel, type SessionKernel } from "../session-kernel.js";
import { createAcpApprovals, type AcpApprovals } from "./approvals.js";
import { createAcpClientApp } from "./client-app.js";
import {
  acpMcpOpenGuard,
  closeAcpSession,
  createUsageUpdateGate,
  openAcpSession,
  type AcpSessionProfile,
  type OpenedAcpSession,
} from "./profile.js";
import { acpLaunchArgs } from "./launch-args.js";
import { startAcpProcess, withAcpDeadline, type AcpProcess } from "./process.js";
import { acpProcessExitedError, acpRequestTimeoutError } from "./errors.js";
import { createAcpRecorder } from "./records.js";
import { acpToolProgressOutput, acpToolTerminalContent } from "./projection.js";
import { acpReportedEffort, acpReportedModel } from "./model.js";
import { createAcpTerminalHost } from "./terminal.js";
import { createAcpTurns, type ActiveTurn } from "./turns.js";
import { acpTakesImages } from "./prompt.js";
import { createAcpSessionState, type AcpSessionState } from "./session-state.js";
import { createAcpTokenUsage } from "./token-usage.js";
import { createAcpOpening } from "./opening.js";
import { createAcpConfigUpdates, type WaitForConfirmation } from "./config-updates.js";
import { createAcpNativeTurnTracker } from "./native-turns.js";
import { acpTurnTerminals } from "./turn-terminals.js";
import { sendAcpSteerRequest } from "./steer-request.js";

export type { AcpLiveConfigureContext, AcpSessionProfile } from "./profile.js";
export { createAcpSessionState, type AcpSessionState } from "./session-state.js";

export function redactAcpRecord<T extends RawEvent>(
  record: T, credentials: CredentialRedactor, childNotification?: AcpSessionProfile["childNotification"],
  pendingText?: Map<string, CredentialRedactionTail>, pendingToolText?: Map<string, CredentialRedactionTail>, rawToolOutput?: AcpSessionProfile["projectRawToolOutput"],
): T {
  const native = record.kind === "frame" ? asRecord(record.body.native) : null;
  const direct = asRecord(native?.update);
  const method = record.kind === "frame" ? record.body.type : "";
  const directUpdate = method === direct?.sessionUpdate || method === "session/update";
  const child = native === null ? null : childNotification?.(method.replace(/\/after_answer$/u, ""), native);
  const update = directUpdate ? direct : child?.update ?? null;
  const toolUpdate = update?.sessionUpdate === "tool_call" || update?.sessionUpdate === "tool_call_update";
  const rawInput = update?.rawInput;
  // ACP projects string rawInput verbatim and serializes the other JSON values.
  const encoded = toolUpdate && rawInput !== null && rawInput !== undefined && typeof rawInput !== "string";
  let safe = redactRuntimeRecord(record, credentials.redactValue, path => encoded && isProjectedToolInput(record, path), (path, value) => {
    const [body, nativeField, updateField, field] = path;
    return toolUpdate && path.length === 4 && body === "body" && nativeField === "native" && updateField === "update" && field === "status"
      && (value === "pending" || value === "in_progress" || value === "completed" || value === "failed" || value === "cancelled");
  });
  if (record.kind !== "frame" || safe.kind !== "frame") return safe;
  const fragment = update?.sessionUpdate;
  const retainedNative = asRecord(safe.body.native);
  if ((fragment === "config_option_update" || (method.startsWith("session/") && update === null))
    && safe.body.native !== record.body.native) {
    const config = fragment !== "config_option_update" ? retainedNative : directUpdate ? asRecord(retainedNative?.update)
      : retainedNative === null ? null : childNotification?.(method.replace(/\/after_answer$/u, ""), retainedNative)?.update ?? null;
    const model = acpReportedModel(config);
    const effort = acpReportedEffort(config);
    const events = safe.body.events.flatMap<RuntimeEventBody>(event => {
      if (event.kind === "model") return model === null ? [] : [{ ...event, model }];
      if (event.kind === "effort") return effort === null ? [] : [{ ...event, effort }];
      return [event];
    });
    return { ...safe, body: { ...safe.body, events } };
  }
  if (toolUpdate || fragment === "usage_update") {
    const packet = asRecord(safe.body.native);
    const safeUpdate = packet === null ? null : directUpdate ? asRecord(packet.update) : childNotification?.(method.replace(/\/after_answer$/u, ""), packet)?.update ?? null;
    if (safeUpdate === null) {
      const events = safe.body.events.filter(event => fragment === "usage_update" ? event.kind !== "usage"
        : event.kind !== "tool_call_started" && event.kind !== "tool_call_input" && event.kind !== "tool_call_progress" && event.kind !== "tool_call_ended");
      return { ...safe, body: { ...safe.body, events } };
    }
  }
  if (credentials.hasProtectedValues() && (fragment === "agent_thought_chunk" || fragment === "user_message_chunk"
    || (fragment === "agent_message_chunk" && !record.body.events.some(event => event.kind === "text_delta")))) {
    const packet = asRecord(safe.body.native);
    const safeUpdate = asRecord(packet?.update);
    let safeNative: unknown = safe.body.native;
    if (safeUpdate !== null) {
      const { content: _withheld, ...rest } = safeUpdate;
      safeNative = { ...packet, update: rest };
    } else if (packet !== null) {
      safeNative = "[redacted]";
    }
    const events = safe.body.events.filter(event => event.kind !== "reasoning" && event.kind !== "user_message");
    return { ...safe, body: { ...safe.body, native: safeNative, events } };
  }
  if (pendingText !== undefined && safe.kind === "frame" && record.kind === "frame" && credentials.hasProtectedValues()) {
    const lane = record.sessionId;
    const previous = pendingText.get(lane);
    const delta = update?.sessionUpdate === "agent_message_chunk" ? record.body.events.find(event => event.kind === "text_delta") : undefined;
    if (delta !== undefined && update !== null) {
      const { ready, pending } = credentials.redactChunk(delta.text, previous);
      if (pending === undefined) pendingText.delete(lane);
      else pendingText.set(lane, pending);
      const safeNative = asRecord(safe.body.native);
      const safeUpdate = asRecord(safeNative?.update);
      const safeContent = asRecord(safeUpdate?.content);
      if (safeContent === null) pendingText.delete(lane);
      const content = { ...safeContent, type: "text", text: ready };
      const nextNative = safeContent === null ? safe.body.native : { ...safeNative, update: { ...safeUpdate, content } };
      const events = safe.body.events.flatMap<RuntimeEventBody>(event => event.kind !== "text_delta" ? [event]
        : safeContent === null || ready.length === 0 ? [] : [{ ...event, text: ready }]);
      return { ...safe, body: { ...safe.body, native: nextNative, events } };
    }
    const closedChild = child != null && record.body.events.some(event => event.kind === "task_ended" && event.taskId === child.sessionId);
    if (closedChild) {
      const text = credentials.finishRedaction(pendingText.get(child.sessionId));
      pendingText.delete(child.sessionId);
      if (text !== "") {
        const event = { kind: "text_delta" as const, text, byokChildId: credentials.redact(child.sessionId) };
        safe = { ...safe, body: { ...safe.body, events: [event, ...safe.body.events] } };
      }
    }
    if (safe.kind === "frame" && previous !== undefined && record.body.events.some(event => event.kind === "turn_ended" || event.kind === "tool_call_started" || event.kind === "tool_call_ended")) {
      pendingText.delete(lane);
      const text = credentials.finishRedaction(previous);
      if (text !== "") {
        const events = [{ kind: "text_delta" as const, text }, ...safe.body.events];
        safe = { ...safe, body: { ...safe.body, events } };
      }
    }
  }
  if (!toolUpdate || safe.kind !== "frame" || !credentials.hasProtectedValues()) return safe;
  const rawOutput = credentials.redactValue(update.rawOutput);
  const content = credentials.redactValue(update.content);
  const toolLane = JSON.stringify([child?.sessionId ?? record.sessionId, update.toolCallId]);
  const previous = pendingToolText?.get(toolLane);
  const terminal = update.status === "completed" || update.status === "failed" || update.status === "cancelled"
    || safe.body.events.some(event => event.kind === "tool_call_ended");
  let withholdProgress = false;
  const progressOutput = !terminal ? acpToolProgressOutput(rawOutput, text => {
    const { ready, pending } = credentials.redactChunk(text, previous);
    withholdProgress = ready !== text || pending !== undefined || previous !== undefined;
    if (pending === undefined) pendingToolText?.delete(toolLane);
    else pendingToolText?.set(toolLane, pending);
    return ready;
  }, update.rawOutput) : undefined;
  if (terminal) pendingToolText?.delete(toolLane);
  const events = safe.body.events.flatMap<RuntimeEventBody>(event => {
    if (event.kind === "tool_call_progress") {
      const { output: _original, ...progress } = event;
      return [progressOutput === undefined || progressOutput === "" ? progress : { ...progress, output: progressOutput }];
    }
    if (event.kind === "tool_call_ended") {
      let ended = event;
      if (rawOutput !== update.rawOutput || content !== update.content) {
        const { content: _original, exitCode, ...result } = event;
        const output = acpToolTerminalContent(content, rawOutput, rawToolOutput, update.status);
        const safeExitCode = exitCode !== undefined && asRecord(rawOutput) !== null ? { exitCode } : {};
        ended = { ...result, ...safeExitCode, ...(output === undefined ? {} : { content: output }) };
      }
      const output = ended.content === undefined ? credentials.finishRedaction(previous) : "";
      return output === "" ? [ended] : [{ kind: "tool_call_progress", callId: event.callId, output }, ended];
    }
    return [event];
  });
  // Some ACP implementations stream incomplete JSON input in nonterminal content. Full rawInput is a separate field.
  const withholdInputFragments = !terminal && update.content !== undefined;
  if (!withholdProgress && !withholdInputFragments) return { ...safe, body: { ...safe.body, events } };
  const packet = asRecord(safe.body.native);
  const sanitizedUpdate = packet !== null && (directUpdate || child !== null) ? asRecord(packet.update) : null;
  if (sanitizedUpdate === null) return { ...safe, body: { ...safe.body, native: "[redacted]", events } };
  const safeUpdate = { ...sanitizedUpdate };
  if (withholdProgress) delete safeUpdate.rawOutput;
  if (withholdInputFragments) delete safeUpdate.content;
  return { ...safe, body: { ...safe.body, native: { ...packet, update: safeUpdate }, events } };
}

export function acpSession(profile: AcpSessionProfile): StartSession {
  return async (installation: AvailableInstallation, options: SessionOptions): Promise<Session> => {
    checkRetainedBytes(options.retainedBytes);
    checkRetainedRecords(options.retainedRecords);
    const host = currentByokHost() ?? {};
    const credentials = sessionCredentialRedactor(options);
    try {
      return await openAcpRuntimeSession(profile, installation, options, host, credentials);
    } catch (error) {
      throw credentials.redactValue(error);
    }
  };
}

async function openAcpRuntimeSession(
  profile: AcpSessionProfile,
  installation: AvailableInstallation,
  options: SessionOptions,
  host: ByokOarHost,
  credentials: CredentialRedactor,
): Promise<Session> {
  if (installation.via !== "executable") {
    throw new Error("ACP runtimes require an executable installation");
  }
  profile.validateOptions?.(options);
  const withoutCredentials = acpMcpOpenGuard(options.mcpServers, credentials.redact);
  const environment = profile.environment?.(options) ?? sessionEnvironment(options.env);
  const args = acpLaunchArgs(profile, options);
  const terminalHost = createAcpTerminalHost(options.cwd, environment, {
    shellCommand: profile.terminalShellCommand === true,
  });
  const usageGate = createUsageUpdateGate();
  const nativeTurns = createAcpNativeTurnTracker(profile.nativeTurns);
  const tokenUsage = createAcpTokenUsage(profile, nativeTurns?.sentByOar, credentials.redactValue);
  const opening = createAcpOpening();
  const configUpdates = createAcpConfigUpdates(credentials.redactValue);
  const readiness = profile.openReadiness?.(options);
  const recorder = createAcpRecorder(usageGate, profile.attributeUpdate, tokenUsage, undefined, profile.projectUpdate, profile.projectExtension, nativeTurns, profile);
  type ApprovalResponse = Awaited<ReturnType<AcpApprovals["request"]>>;
  interface QueuedApproval { readonly request: RequestPermissionRequest; readonly resolve: (response: ApprovalResponse) => void }
  let boundApprovals: AcpApprovals | undefined = undefined;
  const queuedApprovals = new Map<string, QueuedApproval>();
  const withdrawnApprovals = new Set<string>();
  const approvalState = {
    bind: (kernel: SessionKernel): AcpApprovals => {
      if (boundApprovals === undefined) { boundApprovals = createAcpApprovals(kernel, recorder.settled, recorder.cancelled, withdrawnApprovals); withdrawnApprovals.clear(); }
      const current = boundApprovals;
      for (const [id, held] of queuedApprovals) { queuedApprovals.delete(id); void current.request(id, held.request).then(held.resolve); }
      return current;
    },
    request: (id: string, request: RequestPermissionRequest): Promise<ApprovalResponse> => {
      if (boundApprovals !== undefined) { return boundApprovals.request(id, request); }
      withdrawnApprovals.delete(id);
      return new Promise<ApprovalResponse>(resolve => { queuedApprovals.set(id, { request, resolve }); });
    },
    withdraw: (id: string, native?: RequestPermissionRequest): void => {
      if (boundApprovals !== undefined) { boundApprovals.withdraw(id, native); return; }
      const held = queuedApprovals.get(id);
      if (held !== undefined) {
        queuedApprovals.delete(id);
        withdrawnApprovals.add(id);
        recorder.cancelled(id, held.request);
        recorder.settled(id);
        held.resolve({ outcome: { outcome: "cancelled" } });
        return;
      }
      if (withdrawnApprovals.has(id) || native === undefined) { return; }
      withdrawnApprovals.add(id);
      recorder.cancelled(id, native);
      recorder.settled(id);
    },
    clear: (): void => {
      boundApprovals?.clear();
      for (const [id, held] of queuedApprovals) {
        queuedApprovals.delete(id);
        withdrawnApprovals.add(id);
        recorder.cancelled(id, held.request);
        recorder.settled(id);
        held.resolve({ outcome: { outcome: "cancelled" } });
      }
    },
  };
  const client = createAcpClientApp(terminalHost, {
    ...(options.nativePermissions === undefined ? {} : { nativePermissions: options.nativePermissions }),
    ...(options.approvals === undefined ? {} : { approvals: options.approvals }),
    ...(options.approvals !== "host" ? {} : {
      approvalRequest: async (id, request) => approvalState.request(id, request),
      approvalCancelled: (id, request) => { approvalState.withdraw(id, request); },
    }),
    update: (notification, receivedAt) => {
      recorder.update(notification, receivedAt);
      configUpdates.observe(notification);
    },
    extension: (method, params, receivedAt, afterOpen) => {
      readiness?.observe(method, params);
      recorder.extension(method, profile.redactExtensionNotification?.(method, params) ?? params, afterOpen ?? opening.afterOpen(params), receivedAt);
    },
    requested: (id, method, params, receivedAt) => {
      recorder.requested(id, method, params, receivedAt);
    },
    answered: (id, reply) => {
      recorder.answered(id, reply);
    },
    extensionNotifications: profile.extensionNotifications ?? [],
    ...(host.onAcpPermission === undefined ? {} : { permission: host.onAcpPermission }),
  });
  const initializeTimeoutMs = profile.initializeTimeoutMs ?? 60_000;
  const initializeStartedAt = profile.acquireStartup === undefined ? undefined : performance.now();
  const releaseStartup = profile.acquireStartup === undefined ? undefined : await profile.acquireStartup(options, initializeTimeoutMs, host.startupSignal);
  const { opened, runtime, release } = await (async () => {
    try {
      host.startupSignal?.throwIfAborted();
      if (initializeStartedAt !== undefined && performance.now() - initializeStartedAt >= initializeTimeoutMs) {
        throw acpRequestTimeoutError("startup queue", initializeTimeoutMs);
      }
      const runtime = startAcpProcess(installation.command, args, client, {
        cwd: options.cwd,
        env: environment,
        redact: credentials.redact,
        opening,
      });
      if (releaseStartup !== undefined) { void runtime.exited.then(releaseStartup, releaseStartup); }
      const release = async (): Promise<void> => {
        approvalState.clear();
        runtime.kill();
        await runtime.exited;
        await terminalHost.dispose();
      };
      const opened = await openAcpSession(runtime, profile, options, (step) => {
        if (step.method === "initialize") { releaseStartup?.(); }
        recorder.step(step.method, step.response);
      }, { configUpdates, readiness }, initializeStartedAt).catch(async (error: unknown) => {
        await release();
        throw withoutCredentials(error);
      });
      return { opened, runtime, release };
    } finally { releaseStartup?.(); }
  })();
  // Register the host record consumer before recorder.bind so seq 0..N match session.records().
  const pendingText = new Map<string, CredentialRedactionTail>();
  const pendingToolText = new Map<string, CredentialRedactionTail>();
  const kernel = createSessionKernel(opened.sessionId, record => {
    const safe = redactAcpRecord(record, credentials, profile.childNotification, pendingText, pendingToolText, profile.projectRawToolOutput);
    if (safe.kind !== "frame") return safe;
    const body = { ...safe.body, byokRoot: record.sessionId === opened.sessionId && record.agentPath.length === 0 };
    return { ...safe, body };
  }, options.retainedBytes, options.retainedRecords);
  if (host.onRecord !== undefined) kernel.rawEvents(host.onRecord);
  try {
    host.onReady?.(opened.sessionId);
  } catch (error) {
    await release();
    throw error;
  }
  const approvals = options.approvals === "host" ? approvalState.bind(kernel) : undefined;

  const capabilities = { ...profile.capabilities, images: profile.capabilities.images ?? acpTakesImages(opened.initialized) };
  const disposed = new AbortController();
  let configuring = false;
  let compaction: ReturnType<typeof manualCompaction> | null = null;
  let latestConfig: JsonRecord = opened.response;
  kernel.rawEvents((record) => {
    if (record.kind !== "frame" || record.sessionId !== opened.sessionId || record.agentPath.length > 0) { return; }
    const native = asRecord(record.body.native);
    if (native?.configOptions !== undefined) { latestConfig = native; return; }
    const update = asRecord(native?.update);
    if (update?.configOptions !== undefined) { latestConfig = update; }
  });
  const currentConfig = (): JsonRecord => latestConfig;
  const promptUsage = (response: JsonRecord): RuntimeEventBody | null => tokenUsage.prompt(response, opened.initialized);
  const turns = createAcpTurns({ operationBusy: () => compaction?.busy() === true || configuring, onTurnClose: () => { approvals?.clear(); }, kernel, runtime, profile, usageGate, capabilities, protectImage: credentials.addImage, promptMeta: profile.promptMeta?.(options), promptUsage,
    ...(nativeTurns === undefined ? {} : { native: { promptParams: (inputId: string | undefined): JsonRecord => ({ _meta: nativeTurns.name(inputId) }), afterClose: nativeTurns.afterOarTurn } }),
  });
  nativeTurns?.bind({ active: () => turns.active(), adopt: () => turns.beginOperation(null), release: (turn) => {
    const active = turns.active();
    if (active === turn) { turns.finishOperation(active); }
  } });
  recorder.bind(kernel);
  const createCompaction = profile.compaction;
  if (createCompaction !== undefined) {
    compaction = manualCompaction(kernel, {
      busy: () => turns.active() !== null || turns.queued() || configuring,
      busyReason: "Wait for native input and cancellation to finish before compacting",
      settledBy: "native_response",
      released: () => { queueMicrotask(() => { turns.drain(); }); },
      create: (): CompactionOperation => {
        const operation = createCompaction(kernel, runtime, promptUsage);
        let state: ActiveTurn | null = null;
        const finish = (): void => { if (state !== null) { turns.finishOperation(state); state = null; } };
        return {
          observe(frame) {
            const result = operation.observe(frame);
            if (result !== null) { finish(); }
            return result;
          },
          async start(request, reply) {
            state = turns.beginOperation(request);
            try { return await operation.start(request, reply); }
            finally { finish(); }
          },
        };
      },
    });
  }
  void runtime.exited.then((code) => {
    approvals?.clear();
    void terminalHost.dispose().catch(() => {});
    kernel.processExited(code);
    turns.onExit();
  });

  const control = async (
    body: RequestBody,
    decide: (request: RequestRecord) => ResponseBody | Promise<ResponseBody>,
  ): Promise<ControlResult> => {
    if (runtime.closed && kernel.unreachable() === null) {
      await runtime.exited;
    }
    return kernel.control(body, decide);
  };
  const heldControl = (body: RequestBody, decide: (request: RequestRecord) => ResponseBody): Promise<ControlResult> => kernel.control(body, (request) =>
    runtime.closed && kernel.unreachable() === null
      ? (async (): Promise<ResponseBody> => { await runtime.exited; return kernel.unreachable() ?? decide(request); })()
      : kernel.unreachable() ?? decide(request));

  const configureBusy: ResponseBody = {
    kind: "rejected",
    code: "busy",
    reason: "ACP configure requires an idle session without an active turn, queued input, compaction or another configure in progress",
  };
  const liveConfigure = profile.liveConfigureSupported?.(opened) === false ? undefined : profile.liveConfigure;
  const configure = liveConfigure === undefined
    ? {}
    : {
      configure: async (configuration: SessionConfiguration): Promise<ControlResult> => {
        const admit = (): { readonly refused: ResponseBody | null; readonly claimed: boolean } => {
          const blocked = kernel.unreachable();
          if (blocked !== null) { return { refused: blocked, claimed: false }; }
          const validation = profile.validateLiveConfigure?.(configuration);
          if (validation !== undefined && validation !== null) { return { refused: validation, claimed: false }; }
          if (turns.active() !== null || turns.queued() || compaction?.busy() === true || configuring) {
            return { refused: configureBusy, claimed: false };
          }
          configuring = true;
          return { refused: null, claimed: true };
        };
        const openConfigure = async (): Promise<{ readonly issued: RequestRecord; readonly refused: ResponseBody | null; readonly claimed: boolean }> => {
          if (!(runtime.closed && kernel.unreachable() === null)) {
            const admission = admit();
            const issued = kernel.request("toRuntime", { kind: "configure", configuration });
            if (admission.claimed && kernel.unreachable() !== null) {
              configuring = false;
              return { issued, refused: kernel.unreachable(), claimed: false };
            }
            return { issued, ...admission };
          }
          const issued = kernel.request("toRuntime", { kind: "configure", configuration });
          await runtime.exited;
          return { issued, ...admit() };
        };
        const openedConfigure = await openConfigure();
        if (!openedConfigure.claimed) {
          return { request: openedConfigure.issued, response: kernel.respond(openedConfigure.issued.id, openedConfigure.refused ?? configureBusy) };
        }
        const runConfigure = async (): Promise<ResponseBody> => {
          try {
            const request = async (method: string, params: JsonRecord): Promise<JsonRecord> => {
              const response = asRecord(await withAcpDeadline(
                runtime,
                method,
                profile.requestTimeoutMs ?? 15_000,
                requestOptions => runtime.connection.agent.request(method, params, requestOptions),
              )) ?? {};
              recorder.step(method, response);
              return response;
            };
            const confirmOption = async <T>(configId: string, value: string, run: (wait: WaitForConfirmation) => Promise<T>): Promise<T> => {
              const deadline = new AbortController();
              const timer = setTimeout(() => { deadline.abort(acpRequestTimeoutError(`session/configure ${configId}`, profile.requestTimeoutMs ?? 15_000)); }, profile.requestTimeoutMs ?? 15_000);
              try {
                return await configUpdates.confirm(opened.sessionId, configId, value, wait => run(signal => wait(AbortSignal.any([signal, runtime.connection.signal, deadline.signal, disposed.signal]))));
              } finally {
                clearTimeout(timer);
              }
            };
            return await liveConfigure({ configuration, sessionId: opened.sessionId, initialized: opened.initialized, response: opened.response, currentConfig, request, confirmOption });
          } catch (error) {
            const beforeExit = kernel.unreachable();
            if (beforeExit !== null) { return beforeExit; }
            if (runtime.closed || (error instanceof Error && error.message === "ACP connection closed")) { await runtime.exited; }
            return kernel.unreachable() ?? { kind: "rejected", code: "error", reason: error instanceof Error ? error.message : String(error) };
          }
        };
        const decided = await runConfigure();
        configuring = false;
        const response = kernel.respond(openedConfigure.issued.id, decided);
        turns.drain();
        return { request: openedConfigure.issued, response };
      },
    };

  const steerParams = profile.steerParamsAdvertised?.(opened.initialized) === false ? undefined : profile.steerParams;
  const steerRequest = profile.steerRequestAdvertised?.(opened.initialized) === false ? undefined : profile.steerRequest;
  const steer = steerParams === undefined && steerRequest === undefined
    ? {}
    : {
      steer: (input: string, inputOptions?: InputOptions): Promise<ControlResult> => control({ kind: "steer", input, ...inputOptions }, (request): ResponseBody | Promise<ResponseBody> => {
        if (compaction?.busy() === true) { return { kind: "rejected", code: "busy", reason: "Native compaction is still running" }; }
        const target = turns.active();
        if (target === null) { return { kind: "rejected", code: "no_active_turn", reason: "not_steerable: no active turn" }; }
        if (steerRequest !== undefined) { return sendAcpSteerRequest({ kernel, runtime, profile, capabilities, protectImage: credentials.addImage, running: () => turns.active() === target && !target.abortRequested }, request, input, inputOptions); }
        return steerParams === undefined
          ? { kind: "rejected", code: "no_active_turn", reason: "not_steerable: no active turn" }
          : turns.steer(target, input, inputOptions, steerParams(input));
      }),
    };

  const guard = <Args extends unknown[], Result>(method: (...args: Args) => Promise<Result>, cleanResult = false) =>
    async (...args: Args): Promise<Result> => {
      try { const result = await method(...args); return cleanResult ? credentials.redactValue(result) : result; } catch (error) { throw credentials.redactValue(error); }
    };

  const adapter: AdapterSession = {
    id: kernel.sessionId,
    capabilities,
    ...(approvals === undefined ? {} : {
      answerApproval: guard(async (requestId, decision) => {
        if (runtime.closed && kernel.unreachable() === null) { await runtime.exited; }
        const outcome = await approvals.answer(requestId, decision);
        return outcome;
      }),
    }),
    prompt: guard((input: string, inputOptions?: InputOptions): Promise<ControlResult> => control({ kind: "prompt", input, ...inputOptions }, (request): ResponseBody =>
      (turns.active() === null && !turns.queued() && compaction?.busy() !== true && !configuring ? turns.begin(request, input, inputOptions?.images) : { kind: "rejected", code: "busy", reason: "busy" }))),
    ...(steer.steer === undefined ? {} : { steer: guard(steer.steer) }),
    ...(compaction === null ? {} : { compact: guard(compaction.compact, true) }),
    queue: guard((input: string, inputOptions?: InputOptions): Promise<ControlResult> => heldControl({ kind: "queue", input, ...inputOptions }, (request) => turns.hold(input, inputOptions?.images, inputOptions?.inputId, request))),
    withdraw: guard((inputId: string): Promise<ControlResult> => heldControl({ kind: "withdraw", inputId }, () => turns.withdraw(inputId))),
    abort: guard((): Promise<ControlResult> => control({ kind: "abort" }, (): ResponseBody | Promise<ResponseBody> => {
      const state = turns.active();
      if (state === null) { return { kind: "rejected", code: "no_active_turn", reason: "no active turn" }; }
      return (async (): Promise<ResponseBody> => {
        const answer = await turns.abort(state);
        if (answer.kind === "accepted") { approvals?.clear(); }
        return answer;
      })();
    })),
    ...(configure.configure === undefined ? {} : { configure: guard(configure.configure) }),
    rawEvents: (observer, cursor) => kernel.rawEvents(observer, cursor),
    records: () => kernel.records(),
    graph: () => kernel.graph(),
    dispose: guard(() => {
      disposed.abort(acpProcessExitedError(runtime.exitCode));
      return kernel.dispose(async () => {
        approvals?.clear();
        // Abort records descendants and starts the cancel write synchronously; do not block on wedged stdin.
        const state = turns.active();
        if (state !== null && !runtime.closed) {
          void turns.abort(state);
        }
        if (opened.supportsClose && profile.detachOnDispose !== true && !runtime.closed) {
          await closeAcpSession(runtime, kernel.sessionId).catch(() => {});
        }
        runtime.kill();
        await runtime.exited;
        await terminalHost.dispose();
      }, () => terminalHost.dispose());
    }),
  };
  return adapter as unknown as Session;
}

export interface SharedAcpSessionOwnership {
  readonly lease: ProcessLease<PooledProcess>;
  readonly cleanup: (request: RequestRecord) => Promise<SessionCleanup | void>;
  readonly detach: () => void;
  readonly stopRequests: () => void;
  readonly redact: <T>(value: T) => T;
}

/** One session layer, irrespective of whether its connection has peers. */
export function finishAcpSession(
  profile: AcpSessionProfile,
  options: SessionOptions,
  credentials: SessionCredentials,
  runtime: AcpProcess,
  opened: OpenedAcpSession,
  sessionState: AcpSessionState,
  shared?: SharedAcpSessionOwnership,
): Session {
  const { terminalHost, recorder, usageGate, tokenUsage, nativeTurns, configUpdates } = sessionState;
  const kernel = credentials.kernel(opened.sessionId, shared?.redact);
  const approvals = options.approvals === "host" ? sessionState.approvalState.bind(kernel) : undefined;

  const capabilities = { ...profile.capabilities, images: profile.capabilities.images ?? acpTakesImages(opened.initialized) };
  const ownership = shared;
  const disposed = new AbortController();
  let configuring = false;
  let compaction: ReturnType<typeof manualCompaction> | null = null;
  let latestConfig: JsonRecord = opened.response;
  kernel.rawEvents((record) => {
    if (record.kind !== "frame" || record.sessionId !== opened.sessionId || record.agentPath.length > 0) { return; }
    const native = asRecord(record.body.native);
    if (native?.configOptions !== undefined) { latestConfig = native; return; }
    const update = asRecord(native?.update);
    if (update?.configOptions !== undefined) { latestConfig = update; }
  });
  const currentConfig = (): JsonRecord => latestConfig;
  const promptUsage = (response: JsonRecord): RuntimeEventBody | null => tokenUsage.prompt(response, opened.initialized);
  const turns = createAcpTurns({ operationBusy: () => compaction?.busy() === true || configuring, onTurnClose: () => { approvals?.clear(); }, kernel, runtime, profile, usageGate, capabilities, protectImage: credentials.addImage, promptMeta: profile.promptMeta?.(options), promptUsage,
    ...(nativeTurns === undefined ? {} : { native: { promptParams: (inputId: string | undefined): JsonRecord => ({ _meta: nativeTurns.name(inputId) }), afterClose: nativeTurns.afterOarTurn } }),
    ...(ownership === undefined ? {} : { fallback: async (request: RequestRecord): Promise<void> => { ownership.stopRequests(); await lifecycle?.abortFallback(request); } }),
  });
  // The runtime's own turn is the active turn: prompt is busy, held input waits, steer and abort reach it.
  nativeTurns?.bind({ active: () => turns.active(), adopt: () => turns.beginOperation(null), release: (turn) => {
    const active = turns.active();
    if (active === turn) { turns.finishOperation(active); }
  } });
  // Bound only now: frames queued since the open answer may start a native turn, which needs the driver above.
  recorder.bind(kernel);
  const turnTerminals = acpTurnTerminals(options.endTurnProcessesOnAbort === true, kernel, terminalHost, () => turns.active());
  const createCompaction = profile.compaction;
  if (createCompaction !== undefined) {
    compaction = manualCompaction(kernel, {
      busy: () => turns.active() !== null || turns.queued() || configuring,
      busyReason: "Wait for native input and cancellation to finish before compacting",
      settledBy: "native_response",
      released: () => { queueMicrotask(() => { turns.drain(); }); },
      create: (): CompactionOperation => {
        const operation = createCompaction(kernel, runtime, promptUsage);
        let state: ActiveTurn | null = null;
        const finish = (): void => { if (state !== null) { turns.finishOperation(state); state = null; } };
        return {
          observe(frame) {
            const result = operation.observe(frame);
            if (result !== null) { finish(); }
            return result;
          },
          async start(request, reply) {
            state = turns.beginOperation(request);
            try { return await operation.start(request, reply); }
            finally { finish(); }
          },
        };
      },
    });
  }
  const disposeTerminals = async (): Promise<void> => {
    try { await terminalHost.dispose(); }
    catch (error) { kernel.respond("", { kind: "cleanup", result: { kind: "failed", reason: error instanceof Error ? error.message : String(error) } }); }
  };
  const observedLease = ownership === undefined ? undefined : { ...ownership.lease, onExit: (listener: (code: number | null) => void): (() => void) => ownership.lease.onExit((code) => {
    listener(code); approvals?.clear(); turns.onExit(); void disposeTerminals();
  }) };
  const lifecycle = observedLease === undefined || ownership === undefined ? undefined : processSessionLifecycle(kernel, observedLease, ownership.cleanup, 5000);
  // oxlint-disable-next-line promise/prefer-await-to-then, promise/always-return -- Exit observation outlives session creation.
  if (ownership === undefined) { void runtime.exited.then((code) => {
    approvals?.clear();
    void disposeTerminals();
    // An outcome only oar observes: answers our dispose when we caused the
    // exit, stands alone (requestId "") when the runtime died on its own.
    const diagnostic = runtime.diagnostics();
    const cleanExit = code === 0 && diagnostic.signal === null && diagnostic.error === undefined && !reportedStderr(diagnostic, credentials.redact).trim();
    const reason = (cleanExit ? undefined : runtime.exitError?.()?.message) ?? cleanupFailureReason(diagnostic.cleanup);
    kernel.processExited(code, reason);
    turns.onExit();
  }); }

  // Reachability (exited, disposed) is the kernel's gate, read off the
  // stream; the adapter decides only the runtime-specific answers (busy,
  // not_steerable). `runtime.closed` flips synchronously on the process's
  // exit, one microtask before the observer above records the `exited`
  // response: a control landing in that window would otherwise be decided
  // here (rejected "ACP process exited") instead of by the gate, so the
  // exit is let land first.
  let queued = 0;
  let controls = Promise.resolve();
  const track = (promise: Promise<unknown>): void => {
    queued += 1;
    controls = (async (): Promise<void> => {
      try { await promise; } catch { /* One refusal does not poison the next control. */ }
      finally { queued -= 1; }
    })();
  };
  const serial = <T>(run: () => T | Promise<T>): T | Promise<T> => {
    if (ownership === undefined) { return run(); }
    if (queued === 0) {
      const value = run();
      // Async control callbacks are native async functions returning Promise instances, never custom thenables.
      if (value instanceof Promise) { track(value); }
      return value;
    }
    const previous = controls;
    const next = (async (): Promise<T> => { await previous; const value = await run(); return value; })();
    track(next);
    return next;
  };
  // Pre-dispose controls keep their call-time eligibility; on isolated sessions a prompt awaiting pendingCancellation may decide during teardown instead of answering disposed.
  const liveRefusal = (): ResponseBody | null => {
    const unreachable = kernel.unreachable();
    return unreachable !== null && unreachable.code !== "disposed" ? unreachable : null;
  };
  const control = (
    body: RequestBody,
    decide: (request: RequestRecord) => ResponseBody | Promise<ResponseBody>,
  ): Promise<ControlResult> => kernel.control(body, (request) => serial(() => {
    if (!(runtime.closed && kernel.unreachable() === null)) { return liveRefusal() ?? decide(request); }
    return (async (): Promise<ResponseBody> => {
      await runtime.exited;
      const refusal = liveRefusal();
      if (refusal !== null) { return refusal; }
      const value = await decide(request);
      return value;
    })();
  }));
  const heldControl = (body: RequestBody, decide: (request: RequestRecord) => ResponseBody): Promise<ControlResult> => kernel.control(body, (request) => serial(() =>
    runtime.closed && kernel.unreachable() === null
      ? (async (): Promise<ResponseBody> => { await runtime.exited; return kernel.unreachable() ?? decide(request); })()
      : kernel.unreachable() ?? decide(request)));

  const configureBusy: ResponseBody = {
    kind: "rejected",
    code: "busy",
    reason: "ACP configure requires an idle session without an active turn, queued input, compaction or another configure in progress",
  };
  const liveConfigure = profile.liveConfigureSupported?.(opened) === false ? undefined : profile.liveConfigure;
  const configure = liveConfigure === undefined
    ? {}
    : {
      configure: async (configuration: SessionConfiguration): Promise<ControlResult> => {
        const admit = (): { readonly refused: ResponseBody | null; readonly claimed: boolean } => {
          const blocked = kernel.unreachable();
          if (blocked !== null) { return { refused: blocked, claimed: false }; }
          const validation = profile.validateLiveConfigure?.(configuration);
          if (validation !== undefined && validation !== null) { return { refused: validation, claimed: false }; }
          if (turns.active() !== null || turns.queued() || compaction?.busy() === true || configuring) {
            return { refused: configureBusy, claimed: false };
          }
          configuring = true;
          return { refused: null, claimed: true };
        };
        const openConfigure = async (): Promise<{ readonly issued: RequestRecord; readonly refused: ResponseBody | null; readonly claimed: boolean }> => {
          if (ownership === undefined && !(runtime.closed && kernel.unreachable() === null)) {
            // Reserve before publishing so synchronous request observers see configuring busy.
            const admission = admit();
            const issued = kernel.request("toRuntime", { kind: "configure", configuration });
            if (admission.claimed && kernel.unreachable() !== null) {
              configuring = false;
              return { issued, refused: kernel.unreachable(), claimed: false };
            }
            return { issued, ...admission };
          }
          const issued = kernel.request("toRuntime", { kind: "configure", configuration });
          const admission = await serial(async () => {
            if (runtime.closed && kernel.unreachable() === null) { await runtime.exited; }
            return admit();
          });
          return { issued, ...admission };
        };
        const openedConfigure = await openConfigure();
        if (!openedConfigure.claimed) {
          return { request: openedConfigure.issued, response: kernel.respond(openedConfigure.issued.id, openedConfigure.refused ?? configureBusy) };
        }
        const runConfigure = async (): Promise<ResponseBody> => {
          try {
            const request = async (method: string, params: JsonRecord): Promise<JsonRecord> => {
              const response = asRecord(await withAcpDeadline(
                runtime,
                method,
                profile.requestTimeoutMs ?? 15_000,
                requestOptions => runtime.connection.agent.request(method, params, requestOptions),
              )) ?? {};
              recorder.step(method, response);
              return response;
            };
            const confirmOption = async <T>(configId: string, value: string, run: (wait: WaitForConfirmation) => Promise<T>): Promise<T> => {
              const deadline = new AbortController();
              const timer = setTimeout(() => { deadline.abort(acpRequestTimeoutError(`session/configure ${configId}`, profile.requestTimeoutMs ?? 15_000)); }, profile.requestTimeoutMs ?? 15_000);
              try {
                return await configUpdates.confirm(opened.sessionId, configId, value, wait => run(signal => wait(AbortSignal.any([signal, runtime.connection.signal, deadline.signal, disposed.signal]))));
              } finally {
                clearTimeout(timer);
              }
            };
            return await liveConfigure({ configuration, sessionId: opened.sessionId, initialized: opened.initialized, response: opened.response, currentConfig, request, confirmOption });
          } catch (error) {
            const beforeExit = kernel.unreachable();
            if (beforeExit !== null) { return beforeExit; }
            if (runtime.closed || (error instanceof Error && error.message === "ACP connection closed")) { await runtime.exited; }
            return kernel.unreachable() ?? { kind: "rejected", code: "error", reason: error instanceof Error ? error.message : String(error) };
          }
        };
        const decided = await runConfigure();
        configuring = false;
        const response = kernel.respond(openedConfigure.issued.id, decided);
        turns.drain();
        return { request: openedConfigure.issued, response };
      },
    };

  // A profile without a native steer cannot inject, so the session has no `steer`;
  // neither does one whose connection did not advertise its steer request.
  const steerParams = profile.steerParamsAdvertised?.(opened.initialized) === false ? undefined : profile.steerParams;
  const steerRequest = profile.steerRequestAdvertised?.(opened.initialized) === false ? undefined : profile.steerRequest;
  const steer = steerParams === undefined && steerRequest === undefined
    ? {}
    : {
      steer: (input: string, inputOptions?: InputOptions): Promise<ControlResult> => control({ kind: "steer", input, ...inputOptions }, (request): ResponseBody | Promise<ResponseBody> => {
        if (compaction?.busy() === true) { return { kind: "rejected", code: "busy", reason: "Native compaction is still running" }; }
        // The turn running now, OAR's or the runtime's own, must still be the one running when the RPC goes out.
        const target = turns.active();
        if (target === null) { return { kind: "rejected", code: "no_active_turn", reason: "not_steerable: no active turn" }; }
        if (steerRequest !== undefined) { return sendAcpSteerRequest({ kernel, runtime, profile, capabilities, protectImage: credentials.addImage, running: () => turns.active() === target && !target.abortRequested }, request, input, inputOptions); }
        return steerParams === undefined
          ? { kind: "rejected", code: "no_active_turn", reason: "not_steerable: no active turn" }
          : turns.steer(target, input, inputOptions, steerParams(input));
      }),
    };

  return credentials.seal({
    id: kernel.sessionId,
    capabilities,
    ...(approvals === undefined ? {} : {
      answerApproval: async (requestId, decision) => {
        if (runtime.closed && kernel.unreachable() === null) { await runtime.exited; }
        const outcome = await approvals.answer(requestId, decision);
        return outcome;
      },
    }),
    prompt: (input, inputOptions?: InputOptions): Promise<ControlResult> => control({ kind: "prompt", input, ...inputOptions }, (request): ResponseBody =>
      (turns.active() === null && !turns.queued() && compaction?.busy() !== true && !configuring ? turns.begin(request, input, inputOptions?.images) : { kind: "rejected", code: "busy", reason: "busy" })),
    ...steer,
    ...(compaction === null ? {} : { compact: compaction.compact }),
    queue: (input, inputOptions?: InputOptions): Promise<ControlResult> => heldControl({ kind: "queue", input, ...inputOptions }, (request) => turns.hold(input, inputOptions?.images, inputOptions?.inputId, request)),
    // The queue is held here (turns.ts), not by the vendor: an entry can be taken back until the drain sends it.
    withdraw: (inputId: string): Promise<ControlResult> => heldControl({ kind: "withdraw", inputId }, () => turns.withdraw(inputId)),
    abort: (): Promise<ControlResult> => control({ kind: "abort" }, (request): ResponseBody | Promise<ResponseBody> => {
      const state = turns.active();
      if (state === null) { return { kind: "rejected", code: "no_active_turn", reason: "no active turn" }; }
      return (async (): Promise<ResponseBody> => {
        const claim = turnTerminals.aborting(state, request);
        const answer = await turns.abort(state, request);
        if (answer.kind === "accepted") { approvals?.clear(); claim.accepted(); } else { claim.refused(); }
        return answer;
      })();
    }),
    ...configure,
    rawEvents: (observer, cursor) => kernel.rawEvents(observer, cursor),
    records: () => kernel.records(),
    graph: () => kernel.graph(),
    resources: ownership?.lease.resources ?? runtime.resources,
    dispose: async (): Promise<void> => {
      disposed.abort(acpProcessExitedError(runtime.exitCode));
      if (lifecycle !== undefined && ownership !== undefined) {
        await lifecycle.dispose(async run => {
          await serial(async () => {
            ownership.stopRequests(); approvals?.clear(); turns.onExit();
            try { await run(); } finally { ownership.detach(); }
          });
        });
        ownership.stopRequests(); approvals?.clear(); turns.onExit(); ownership.detach();
        return;
      }
      await kernel.dispose(async () => {
        // Native cancel can orphan tools before exit, including detached POSIX tools.
        await runtime.prepareShutdown();
        approvals?.clear();
        const state = turns.active();
        if (state !== null && !runtime.closed) {
          if (!state.abortRequested) { runtime.markNativeStop(); }
          await turns.abort(state);
        }
        if (opened.supportsClose && profile.detachOnDispose !== true && !runtime.closed) {
          runtime.markNativeStop();
          await closeAcpSession(runtime, kernel.sessionId).catch(() => {});
        }
        runtime.kill();
        await runtime.exited;
        await terminalHost.dispose();
      }, () => terminalHost.dispose());
    },
  }, shared?.redact);
}
