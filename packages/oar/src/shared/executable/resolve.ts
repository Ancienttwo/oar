// BYOK change: Fail closed without `which`; BYOK resolves executables through its own host authority (Apache-2.0).

export function resolveExecutable(_executable: string, _env?: Readonly<NodeJS.ProcessEnv>): string | null {
  throw new Error("BYOK resolves executables through its own host authority");
}

export function resolveExecutableAll(_executable: string, _env?: Readonly<NodeJS.ProcessEnv>): readonly string[] {
  throw new Error("BYOK resolves executables through its own host authority");
}
