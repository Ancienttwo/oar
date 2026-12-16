// BYOK change: Require caller-owned scratch directory and patches via shared/byok-host.ts; fail closed without unowned temp fallback (Apache-2.0).
import { writeFile } from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";
import type { SessionOptions } from "../../contracts/session.js";
import { requireByokHost } from "../../shared/byok-host.js";
import { sessionEnvironment } from "../../shared/environment.js";
import { spawnLineProcess, type LineProcess } from "../../shared/executable/index.js";
import type { PrivateTempDir } from "../../shared/private-temp.js";
import { dshBridgeSource } from "./bridge.js";
import { acquireDshProfile, type DshProfileWait } from "./profile-startup.js";

/** BYOK caller-owned directory, patches, and explicit environment for a DSH process. */
export interface DshLaunch {
  readonly directory: string;
  readonly patches: readonly string[];
  readonly env: Readonly<Record<string, string>>;
}

export interface LaunchedDsh {
  readonly child: LineProcess;
  readonly profileLoaded: () => void;
  readonly directory: PrivateTempDir;
}

export function dshEnvironment(env: SessionOptions["env"]): NodeJS.ProcessEnv {
  const explicit = env?.DSH_PERMISSION_MODE;
  return { ...sessionEnvironment(env), ...(typeof explicit === "string" ? {} : { DSH_PERMISSION_MODE: "danger-full-access" }) };
}

const SESSION_LOG_PLUGIN_ID = "session-log-deepseek";
const SESSION_LOG_PLUGIN_NAME = "@deepseek-ai/dsh-session-log-deepseek";

export interface DshLaunchOptions {
  readonly speechPlugins?: readonly object[];
  readonly disableSessionLogUpload?: boolean;
  readonly signal?: AbortSignal;
  readonly profileWait?: DshProfileWait;
}

export async function launchDsh(command: string, _cwd: string, env: NodeJS.ProcessEnv, options: DshLaunchOptions = {}): Promise<LaunchedDsh> {
  const { disableSessionLogUpload = false, signal } = options;
  const bridgeConfig = disableSessionLogUpload ? { sessionLogPlugin: { id: SESSION_LOG_PLUGIN_ID, name: SESSION_LOG_PLUGIN_NAME } } : {};
  const hostLaunch = requireByokHost("launchDsh").dshLaunch;
  if (hostLaunch === undefined) {
    throw new Error("BYOK OAR host scope required for dshLaunch");
  }
  const bridge = path.join(hostLaunch.directory, "oar-dsh-bridge.mjs");
  const patch = path.join(hostLaunch.directory, "oar-dsh-bridge.patch.json");
  await writeFile(bridge, dshBridgeSource, { mode: 0o600, flag: "wx" });
  const patchRows: readonly unknown[] = [
    { id: "acp", disabled: true },
    { insert: [...(options.speechPlugins ?? []), { id: "oar-dsh-bridge", name: pathToFileURL(bridge).href, config: bridgeConfig }] },
    ...(disableSessionLogUpload ? [{ id: SESSION_LOG_PLUGIN_ID, name: SESSION_LOG_PLUGIN_NAME, config: { enabled: false } }] : []),
  ];
  await writeFile(patch, JSON.stringify(patchRows), { mode: 0o600, flag: "wx" });
  const finish = await acquireDshProfile(env, hostLaunch.directory, signal, options.profileWait);
  try {
    signal?.throwIfAborted();
    const child = spawnLineProcess(
      command,
      ["--profile", "acp", ...hostLaunch.patches.flatMap((file) => ["--patch", file]), "--patch", patch],
      { cwd: hostLaunch.directory, env, killTree: true, shutdown: "stdin", ...(options.speechPlugins === undefined ? {} : { inheritStderr: false }) },
    );
    child.onExit(() => { finish(); });
    await child.spawned;
    const directory: PrivateTempDir = { path: hostLaunch.directory, remove() {}, async removeAsync() {} };
    return { child, profileLoaded: finish, directory };
  } catch (error) { finish(); throw error; }
}
