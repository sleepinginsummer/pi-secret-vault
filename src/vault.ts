import { MAX_REF_BYTES, envVarName, findEnvVarCollision, fingerprint, isValidName } from "./refs.ts";
import { maskPreview } from "./preview.ts";

export type SecretTier = "session" | "ambient";
/**
 * Where a value came from. `output` is a credential pi-secret found in a tool's OUTPUT and
 * stored itself so the model could keep using it as a ref (see ScrubOptions.adopt). It is
 * the one source nobody typed or approved, which is why it is told apart in every listing.
 */
export type SecretSource = "prompt" | "paste" | "file" | "output";

export interface VaultEntry {
  name: string;
  value: string;
  addedAt: number;
  tier: SecretTier;
  source: SecretSource;
  length: number;
  fingerprint: string;
  /**
   * A truncated, value-DERIVED label (`ghp_A1b2…Q7R8`) or undefined when the value is too
   * short for a preview to be safe. Computed once at insert time, so it travels with the
   * entry instead of every consumer re-deriving it from the value.
   *
   * This is a deliberate weakening of "receipts and listings are value-free by
   * construction": a few characters of a long secret now reach the transcript, which is
   * what makes them recognisable to the person who pasted them. The length gate in
   * src/preview.ts is what keeps that bounded, and short values keep the digest instead.
   */
  preview?: string;
  /**
   * Canonical paths of files this exact value was READ from (the `read` tool's raw output
   * contained it). The one place a ref may be expanded into a `write`/`edit`: putting a value
   * back into the file it came from puts nothing on disk that was not already there.
   */
  origins?: readonly string[];
  /** What the credential is for (scenario, URL, username). Sent to the model, so never value-derived. */
  remark?: string;
}

/** Debug-safe projection: hasOwnProperty("value") must be false. */
export interface PublicEntry {
  name: string;
  length: number;
  fingerprint: string;
  preview?: string;
  addedAt: number;
  tier: SecretTier;
  source: SecretSource;
  remark?: string;
}

interface InternalEntry extends Omit<VaultEntry, keyof PublicEntry> {
  __piSecretSecret?: never;
}

function toPublic(entry: VaultEntry): PublicEntry {
  return {
    name: entry.name,
    length: entry.length,
    fingerprint: entry.fingerprint,
    preview: entry.preview,
    addedAt: entry.addedAt,
    tier: entry.tier,
    source: entry.source,
    ...(entry.remark ? { remark: entry.remark } : {}),
  };
}

export class Vault {
  readonly #scopeKey: string;
  // `#map`, not `private map`: a TS `private` field is an ordinary own property at
  // runtime, so util.inspect(v, {customInspect:false}) and structuredClone(v) both
  // reach the values. A real private field is unreachable by either.
  #map = new Map<string, VaultEntry>();
  // 仅值、名字或顺序变化时替换；标识本身不包含任何凭据。
  #scrubCacheKey: object = {};
  #toVar: (n: string) => string;

  // `toVar` is injectable so the collision guard's throw is testable: a genuine
  // 64-bit collision cannot be found in a test, and vi.mock cannot fake it either
  // because the default resolver binds to this module's own `envVarName`.
  constructor(scopeKey: string, toVar: (n: string) => string = envVarName) {
    this.#scopeKey = scopeKey;
    this.#toVar = toVar;
  }

  /** An undefined remark keeps the one already under this name. */
  add(name: string, value: string, source: SecretSource, tier: SecretTier = "session", remark?: string): PublicEntry {
    if (!isValidName(name)) throw new Error(`invalid secret name: ${JSON.stringify(name)}`);
    // Two names must never share a shell variable, or a command asking for one
    // silently receives the other. Enforced at both name-entry points, add() and
    // rename(); expandBash can then assume distinctness.
    this.#assertNoCollision(name);

    if (!value || !value.trim()) throw new Error(`secret ${name} is empty`);
    if (Buffer.byteLength(value, "utf8") > MAX_REF_BYTES) {
      throw new Error(`secret ${name} is too large (>1MiB) — this looks like a file, not a token`);
    }
    const nextRemark = remark ?? this.#map.get(name)?.remark;
    const entry: VaultEntry = {
      name,
      value,
      addedAt: Date.now(),
      tier,
      source,
      length: value.length,
      fingerprint: fingerprint(value),
      preview: maskPreview(value),
      ...(nextRemark ? { remark: nextRemark } : {}),
    };
    this.#map.set(name, entry);
    this.#scrubCacheKey = {};
    // Projection, never the value-bearing entry: a failing toMatchObject on the
    // return would print the secret to CI.
    return toPublic(entry);
  }

  /**
   * A FROZEN COPY, never the live entry. The entry's `name` is the map key it was
   * stored under, and every collision guard computes over keys, so a caller that
   * could mutate `entry.name` would desynchronise the two: the entry would claim
   * a name the guards never see. Not a wrong-credential vector, but it is a
   * lie the rest of the code would believe. Callers only ever read fields.
   */
  get(name: string): VaultEntry | undefined {
    const entry = this.#map.get(name);
    return entry && Object.freeze({ ...entry });
  }
  has(name: string): boolean {
    return this.#map.has(name);
  }
  resolve(name: string): string | undefined {
    return this.#map.get(name)?.value;
  }
  addOrigin(name: string, path: string): void {
    const entry = this.#map.get(name);
    if (!entry || entry.origins?.includes(path)) return;
    this.#map.set(name, { ...entry, origins: [...(entry.origins ?? []), path] });
  }
  hasOrigin(name: string, path: string): boolean {
    return this.#map.get(name)?.origins?.includes(path) ?? false;
  }
  remove(name: string): boolean {
    const removed = this.#map.delete(name);
    if (removed) this.#scrubCacheKey = {};
    return removed;
  }
  setRemark(name: string, remark: string | undefined): boolean {
    const entry = this.#map.get(name);
    if (!entry) return false;
    const { remark: _old, ...rest } = entry;
    this.#map.set(name, remark ? { ...rest, remark } : rest);
    return true;
  }
  rename(oldName: string, newName: string): boolean {
    const entry = this.#map.get(oldName);
    if (!entry || !isValidName(newName) || this.#map.has(newName)) return false;
    // rename() is the SECOND place a name enters the vault; guarding only add()
    // would let `/sec rename` move a secret onto a colliding variable.
    this.#assertNoCollision(newName, oldName);
    this.#map.delete(oldName);
    this.#map.set(newName, { ...entry, name: newName });
    this.#scrubCacheKey = {};
    return true;
  }
  #assertNoCollision(name: string, ignore?: string): void {
    const clash = findEnvVarCollision(
      [...this.#map.keys()].filter((k) => k !== ignore),
      name,
      this.#toVar,
    );
    if (clash !== undefined) {
      throw new Error(`secret name ${name} collides with ${clash} in shell variable ${this.#toVar(name)}`);
    }
  }
  names(): string[] {
    return [...this.#map.keys()];
  }
  /** 同一版保管库跨字段、跨请求复用匹配规则；备注和来源路径不影响脱敏。 */
  scrubCacheKey(): object {
    return this.#scrubCacheKey;
  }
  values(): string[] {
    return [...this.#map.values()].map((e) => e.value);
  }
  findByValue(value: string): VaultEntry | undefined {
    return [...this.#map.values()].find((e) => e.value === value);
  }
  entries(): PublicEntry[] {
    return [...this.#map.values()].map(toPublic);
  }
  size(): number {
    return this.#map.size;
  }
  clear(): number {
    const n = this.#map.size;
    this.#map.clear();
    this.#scrubCacheKey = {};
    return n;
  }
  scope(): string {
    return this.#scopeKey;
  }

  /** Inspectable only from inside the module: keeps `value` off enumerable props. */
  [Symbol.for("nodejs.util.inspect.custom")](): PublicEntry[] {
    return this.entries();
  }

  toJSON(): PublicEntry[] {
    return this.entries();
  }
}

const VAULT_REGISTRY_KEY = Symbol.for("pi-secret-vault.registry");
function vaultRegistry(): Map<string, Vault> {
  const holder = globalThis as Record<symbol, unknown>;
  let registry = holder[VAULT_REGISTRY_KEY] as Map<string, Vault> | undefined;
  if (!registry) {
    registry = new Map<string, Vault>();
    holder[VAULT_REGISTRY_KEY] = registry;
  }
  return registry;
}
let currentScope: string | undefined;

/** 从扩展上下文取稳定的会话作用域键：会话文件优先，无文件时退回会话 id。 */
export function sessionScope(ctx?: {
  sessionManager?: {
    getSessionFile?: () => string | undefined;
    getSessionId?: () => string;
  };
}): string {
  const sm = ctx?.sessionManager;
  // 没有会话身份时必须显式失败，不能落到共享的 ephemeral:unknown 键共享状态。
  if (!sm) {
    throw new Error("pi-secret: session context has no sessionManager; refusing to share session state");
  }
  const file = typeof sm.getSessionFile === "function" ? sm.getSessionFile() : undefined;
  if (typeof file === "string" && file.length > 0) return file;
  const id = typeof sm.getSessionId === "function" ? sm.getSessionId() : undefined;
  if (typeof id === "string" && id.length > 0) return `ephemeral:${id}`;
  throw new Error("pi-secret: session context has neither a session file nor a session id; refusing to share session state");
}

export function vaultForSession(scopeKey: string): Vault {
  if (typeof scopeKey !== "string" || scopeKey.length === 0) {
    throw new Error("pi-secret: a non-empty session scope key is required");
  }
  const registry = vaultRegistry();
  let vault = registry.get(scopeKey);
  if (!vault) {
    vault = new Vault(scopeKey);
    registry.set(scopeKey, vault);
  }
  return vault;
}

/** 兼容旧 API；生产路径不要再依赖全局“活动会话”。 */
export function setActiveScopeKey(key: string | undefined): void {
  currentScope = key;
}
export function activeScopeKey(): string | undefined {
  return currentScope;
}

/**
 * The vault for whichever session is currently bound.
 *
 * 仅保留给旧调用方兼容；命令、补全、bash 与工具都应从自己的 ctx/vault 取会话。
 */
export function activeVault(): Vault {
  if (currentScope === undefined) throw new Error("pi-secret: no session scope bound (activeVault called before session_start)");
  return vaultForSession(currentScope);
}

/** 兼容旧 API；生产路径改用 dropSessionVault(vault.scope())。 */
export function dropActiveVault(): void {
  if (currentScope !== undefined) dropSessionVault(currentScope);
}

/** Wipe before deleting so a later registry dump cannot resurrect it. */
export function dropSessionVault(scopeKey: string): void {
  const registry = vaultRegistry();
  registry.get(scopeKey)?.clear();
  registry.delete(scopeKey);
}

/** 只读查询：该 vault 是否仍是当前已登记的会话 vault（会话关闭/禁用后为 false）。 */
export function isRegisteredSessionVault(vault: Vault): boolean {
  return vaultRegistry().get(vault.scope()) === vault;
}

export function __vaultRegistryForTests(): Map<string, Vault> {
  return vaultRegistry();
}

export type { InternalEntry };
