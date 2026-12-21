// BYOK change: The SDK owns the query deadline. This file adds the active host's cancellation signal to every query (Apache-2.0).
import { withQueryDeadline as sdkQueryDeadline, type OwnQueryProcess } from "../../../../src/runtime/query-deadline.js";
import { currentByokHost } from "../byok-host.js";

export { assertQueryTimeout, type OwnQueryProcess } from "../../../../src/runtime/query-deadline.js";

export async function withQueryDeadline<T>(
  name: string,
  timeoutMs: number,
  query: (signal: AbortSignal, own: OwnQueryProcess) => Promise<T>,
  timeoutResult?: T,
  signal?: AbortSignal,
  cleanup?: "joined" | "background",
): Promise<T> {
  const hostSignal = currentByokHost()?.signal;
  const effectiveSignal = signal === undefined ? hostSignal
    : hostSignal === undefined || hostSignal === signal ? signal
    : AbortSignal.any([signal, hostSignal]);
  return await sdkQueryDeadline(name, timeoutMs, query, timeoutResult, effectiveSignal, cleanup);
}
