import { fingerprint } from "./refs.ts";

/**
 * 每个会话（按 session scope 键）独立保存开关与拒绝记忆。
 * 扩展模块在同 cwd 的多个会话间共享，模块级单例会让 A 的 /sec off 影响 B。
 */
interface SessionState {
  enabled: boolean;
  declined: Set<string>;
}

const SESSION_STATE_KEY = Symbol.for("pi-secret-vault.session-state");
function stateRegistry(): Map<string, SessionState> {
  const holder = globalThis as Record<symbol, unknown>;
  let registry = holder[SESSION_STATE_KEY] as Map<string, SessionState> | undefined;
  if (!registry) {
    registry = new Map<string, SessionState>();
    holder[SESSION_STATE_KEY] = registry;
  }
  return registry;
}

function stateFor(scopeKey: string): SessionState {
  const registry = stateRegistry();
  let state = registry.get(scopeKey);
  if (!state) {
    state = { enabled: true, declined: new Set<string>() };
    registry.set(scopeKey, state);
  }
  return state;
}

// 兼容旧的单参数公开 API；生产路径一律显式传入会话 scopeKey。
let legacyEnabled = true;
const legacyDeclined = new Set<string>();

export function setEnabled(value: boolean, scopeKey?: string): void {
  if (scopeKey === undefined) legacyEnabled = value;
  else stateFor(scopeKey).enabled = value;
}
export function isEnabled(scopeKey?: string): boolean {
  if (scopeKey === undefined) return legacyEnabled;
  // 未显式记录过状态的 scope 沿用旧全局默认，保持旧 API 行为兼容。
  return stateRegistry().get(scopeKey)?.enabled ?? legacyEnabled;
}

/**
 * Values the user DECLINED when capture asked.
 *
 * Keyed by the same 4-hex fingerprint the labels use, never the value: a decline is a
 * statement about a value, and storing the value to remember the statement would defeat
 * the extension's entire purpose. It also keeps the set bounded — a fingerprint is 2
 * bytes of decision, not a secret.
 *
 * 拒绝记忆按会话 scope 隔离；非 reload 的会话边界会重置，reload 保留。
 */
const MAX_DECLINED = 200;

function declinedFor(scopeKey?: string): Set<string> {
  return scopeKey === undefined ? legacyDeclined : stateFor(scopeKey).declined;
}

export function isDeclined(value: string, scopeKey?: string): boolean {
  return declinedFor(scopeKey).has(fingerprint(value));
}

/** Remember the decline, oldest-out at the cap so the set cannot grow without bound. */
export function declineValue(value: string, scopeKey?: string): void {
  const declined = declinedFor(scopeKey);
  if (declined.size >= MAX_DECLINED) declined.clear();
  declined.add(fingerprint(value));
}

export function declinedCount(scopeKey?: string): number {
  return declinedFor(scopeKey).size;
}

export function resetDeclined(scopeKey?: string): void {
  declinedFor(scopeKey).clear();
}

/** 新会话边界：开关回到默认开启，并清空拒绝记忆。 */
export function resetSessionState(scopeKey: string): void {
  stateRegistry().set(scopeKey, { enabled: true, declined: new Set<string>() });
}

/** 会话非 reload 结束后释放该会话的状态，避免 scope 键长期驻留。 */
export function forgetSessionState(scopeKey: string): void {
  stateRegistry().delete(scopeKey);
}

export function __sessionStateForTests(): Map<string, SessionState> {
  return stateRegistry();
}
