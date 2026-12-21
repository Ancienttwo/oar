// BYOK change: Default inherited environment is empty so OAR never inherits ambient process.env (Apache-2.0).
import type { SessionOptions } from "../contracts/session.js";
import { byokExplicitInheritedEnv } from "./byok-host.js";

/** A fresh child environment: strings override, null removes, and the host is untouched. */
export function sessionEnvironment(
  overlay: SessionOptions["env"],
  inherited: Readonly<NodeJS.ProcessEnv> = byokExplicitInheritedEnv(),
  platform: NodeJS.Platform = process.platform,
): NodeJS.ProcessEnv {
  const environment = { ...inherited };
  for (const [key, value] of Object.entries(overlay ?? {})) {
    // Windows environment names are case-insensitive. Remove every spelling
    // before setting, so Node's sorted-key selection cannot revive an alias.
    if (platform === "win32") {
      for (const name of Object.keys(environment)) {
        if (name.toUpperCase() === key.toUpperCase()) {
          delete environment[name];
        }
      }
    }
    if (value === null) {
      delete environment[key];
    } else {
      environment[key] = value;
    }
  }
  return environment;
}

/** Read the same spelling Node selects on Windows, where environment keys ignore case. */
export function environmentValue(env: Readonly<NodeJS.ProcessEnv>, name: string, platform: NodeJS.Platform = process.platform): string | undefined {
  const key = platform === "win32"
    ? Object.keys(env).toSorted().find((entry) => entry.toUpperCase() === name.toUpperCase()) ?? name
    : name;
  return env[key];
}
