// Error types. UsageError maps to exit code 3 (usage, configuration, authorization or lock error).
export class UsageError extends Error {}
export class LockError extends UsageError {}
export class FetchError extends Error {}
export class InstallError extends Error {}
