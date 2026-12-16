// BYOK change: Reject preset OPENCODE_CONFIG_CONTENT and serialize prompt config without jsonc-parser (Apache-2.0).
import { UnsupportedOptionError } from "../../contracts/errors.js";
import type { SessionOptions } from "../../contracts/session.js";
import { checkResume } from "../../shared/session-options.js";
import { sessionEnvironment } from "../../shared/environment.js";

export function inlineContent(options: SessionOptions): string | undefined {
  return sessionEnvironment(options.env).OPENCODE_CONFIG_CONTENT;
}

export function validateOpenCodePrompts(options: SessionOptions): void {
  checkResume(options);
  const option = options.systemPrompt !== undefined ? "systemPrompt" : "appendSystemPrompt";
  if (options.systemPrompt === undefined && options.appendSystemPrompt === undefined) {
    return;
  }
  if (inlineContent(options) !== undefined) {
    throw new UnsupportedOptionError(option, "opencode prompt options require OPENCODE_CONFIG_CONTENT, which is already set in the effective session environment");
  }
  // An empty agent.prompt selects the built-in prompt in native request.ts.
  if (options.systemPrompt === "") {
    throw new UnsupportedOptionError("systemPrompt", "opencode treats an empty agent prompt as its built-in prompt, so it cannot replace the system prompt with an empty string");
  }
}

export function promptContent(
  options: SessionOptions,
  group: "agent" | "agents",
  agents: readonly string[],
  file: string | undefined,
): string {
  const field = group === "agent" ? "prompt" : "system";
  const config: Record<string, unknown> = {};
  if (options.systemPrompt !== undefined && agents.length > 0) {
    config[group] = Object.fromEntries(agents.map((agent) => [agent, { [field]: options.systemPrompt }]));
  }
  if (file !== undefined) {
    config.instructions = [file];
  }
  // OpenCode interpolates `{env:...}` and `{file:...}` before JSON parsing.
  return JSON.stringify(config).replaceAll(/\{(?=env:|file:)/gu, String.raw`\u007b`);
}
