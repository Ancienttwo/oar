// BYOK change: The SDK owns the redactor. This file adds the host's explicit credentials and the rules for OAR records (Apache-2.0).
/* oxlint-disable import/prefer-default-export -- Shared named helper. */
import type { RawEvent, SessionOptions } from "../contracts/session.js";
import {
  environmentCredentials, sessionCredentialRedactor as sdkCredentialRedactor, type CredentialRedactor,
} from "../../../src/runtime/credential-redactor.js";
import { environmentValue } from "./environment.js";
import { currentByokHost } from "./byok-host.js";
import type { RedactionPath } from "./redact-text.js";

export type { CredentialRedactionTail, CredentialRedactor } from "../../../src/runtime/credential-redactor.js";

/** Explicit session credentials only; runtime-native keys can be added after SDK resolution. */
export function sessionCredentialRedactor(options: Partial<SessionOptions>): CredentialRedactor {
  const redactor = sdkCredentialRedactor(options);
  for (const value of currentByokHost()?.explicitCredentials ?? []) { redactor.addExplicit(value); }
  return redactor;
}

function eventPath(path: RedactionPath): boolean {
  return path[0] === "body" && path[1] === "events" && typeof path[2] === "number";
}

export function isProjectedToolInput(record: RawEvent, path: RedactionPath): boolean {
  const [,, index, field] = path;
  if (record.kind !== "frame" || path.length !== 4 || !eventPath(path) || typeof index !== "number" || field !== "input") return false;
  const kind = record.body.events[index]?.kind;
  return kind === "tool_call_started" || kind === "tool_call_input";
}

/** Keep the typed record and event discriminators out of the content traversal. */
export function redactRuntimeRecord<T extends RawEvent>(
  record: T, redact: CredentialRedactor["redactValue"], jsonField?: (path: RedactionPath) => boolean,
  isProtocolString?: (path: RedactionPath, value: string) => boolean,
  isProtocolKey?: (path: RedactionPath, key: string) => boolean,
): T {
  return redact(record, jsonField, {
    string(path, value) {
      const [body, field, , eventField, nestedField] = path;
      return (path.length === 1 && (body === "kind" || body === "direction"))
        || (path.length === 2 && body === "body" && (field === "kind" || (field === "code" && record.kind === "response")))
        || (eventPath(path) && ((path.length === 4 && (eventField === "kind"
          || (eventField === "result" && (value === "ok" || value === "failed"))))
          || (path.length === 5 && eventField === "outcome" && (nestedField === "kind" || nestedField === "failure"))))
        || isProtocolString?.(path, value) === true;
    },
    keys(path, key) {
      return path.length === 0 || (path.length === 1 && path[0] === "body")
        || (path.length === 3 && eventPath(path))
        || (path.length === 4 && eventPath(path) && path[3] === "outcome")
        || isProtocolKey?.(path, key) === true;
    },
  });
}

/**
 * Read a named runtime credential from an effective environment (including
 * values inherited from `process.env` when not cleared by `null`) and register
 * it on the redactor with the same length, path, header and URL rules as
 * explicit `SessionOptions.env`.
 */
export function readEnvironmentCredential(
  env: Readonly<NodeJS.ProcessEnv>,
  name: string,
  redactor?: Pick<CredentialRedactor, "add">,
  platform: NodeJS.Platform = process.platform,
): string | undefined {
  const value = environmentValue(env, name, platform);
  if (redactor !== undefined) {
    for (const credential of environmentCredentials(name, value)) { redactor.add(credential); }
  }
  return value;
}

export function rememberEnvironmentCredentials(
  redactor: Pick<CredentialRedactor, "add">,
  env: Readonly<NodeJS.ProcessEnv>,
  names: readonly string[],
  platform: NodeJS.Platform = process.platform,
): void {
  for (const name of names) {
    readEnvironmentCredential(env, name, redactor, platform);
  }
}
