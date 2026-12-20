// BYOK change: The SDK owns the ACP terminal host. This file takes the terminal processes from the fail-closed host seam (Apache-2.0).
import { createAcpTerminalHost as sdkTerminalHost, type AcpTerminalHostOptions, type OwnedAcpTerminalHost } from "../../../../src/runtime/acp-terminal-host.js";
import { requireByokHost } from "../byok-host.js";

export type {
  AcpTerminalHost, AcpTerminalHostOptions, AcpTerminalProcess, OwnedAcpTerminalHost, SpawnAcpTerminal,
} from "../../../../src/runtime/acp-terminal-host.js";

export function createAcpTerminalHost(cwd: string, environment: NodeJS.ProcessEnv, options?: AcpTerminalHostOptions): OwnedAcpTerminalHost {
  // Capture synchronously so late reverse-RPC callbacks never depend on AsyncLocalStorage propagation.
  return sdkTerminalHost(cwd, environment, requireByokHost("createAcpTerminalHost").spawnTerminal, options);
}
