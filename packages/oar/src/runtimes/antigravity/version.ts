// BYOK change: Modified from OAR 609f347 for caller-owned reader processes and explicit environments (Apache-2.0).
import type { ExecutableInstallation, VersionUnsupportedInstallation } from "../../contracts/installation.js";
import type { OwnedReaderOptions } from "../../contracts/list-models.js";
import { remainingMs } from "../../shared/deadline.js";
import { compareSemver } from "../dsh/version.js";

/** The first stable standalone CLI with the native ACP interface OAR drives. */
export const ANTIGRAVITY_MINIMUM_VERSION = "1.5.0";

/** The standalone CLI prints a bare release, unlike the retired ACP server's build stamp. */
export function readAntigravityVersion(stdout: string): string | undefined {
  return /^(\d+\.\d+\.\d+(?:-[A-Za-z\d.-]+)?)$/u.exec(stdout.trim())?.[1];
}

type VersionRefusal = Omit<VersionUnsupportedInstallation, "via" | "command" | "requiredVersion"> & { readonly requiredVersion: string };

function isAcceptedVersion(version: string | undefined): version is string {
  return version !== undefined && /^\d+\.\d+\.\d+$/u.test(version) && (compareSemver(version, ANTIGRAVITY_MINIMUM_VERSION) ?? -1) >= 0;
}

function refusal(version: string | undefined): VersionRefusal {
  return {
    kind: "unsupported" as const, code: "version_unsupported" as const,
    reason: `Antigravity requires a stable agy CLI ${ANTIGRAVITY_MINIMUM_VERSION} or newer with native ACP; this installation reports ${version === undefined ? "an unrecognized CLI version" : readAntigravityVersion(version) ?? "an unrecognized CLI version"}`,
    ...(version === undefined || readAntigravityVersion(version) === undefined ? {} : { installedVersion: version }), requiredVersion: ANTIGRAVITY_MINIMUM_VERSION,
  };
}

export function antigravityVersionRefusal(version: string | undefined): VersionRefusal | null {
  return isAcceptedVersion(version) ? null : refusal(version);
}

/** Direct readers must not assume installation() already checked the caller's executable. */
export async function antigravityVersionPreflight(installation: ExecutableInstallation, options: OwnedReaderOptions): Promise<VersionRefusal | { readonly kind: "ready"; readonly version: string; readonly timeoutMs: number }> {
  const deadline = Date.now() + options.timeoutMs;
  let { version } = installation;
  if (version === undefined) {
    const result = await options.run(installation.command, ["--version"], options);
    if (result.exitCode === null) { throw new Error("Cannot read the Antigravity CLI version"); }
    version = result.ok ? readAntigravityVersion(result.stdout) : undefined;
  }
  if (!isAcceptedVersion(version)) { return refusal(version); }
  return { kind: "ready", version, timeoutMs: remainingMs(deadline, "Antigravity version preflight") };
}
