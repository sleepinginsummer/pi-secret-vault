import { readFileSync, realpathSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { resolve as resolvePath } from "node:path";
import type { ToolResultEvent } from "@earendil-works/pi-coding-agent";
import type { Vault } from "./vault.ts";
import { bashRefIssues, expandBash, expandRefs, findRefs } from "./substitute.ts";
import { envLineMode, redactAllText, scrubDeep, scrubText, type EnvLineMode, type ShapeAdopter, type ShapeHit } from "./scrub.ts";
import { applyCapture, findCandidates, suggestNames, type CapturedItem } from "./capture.ts";

import { MIN_SCRUBABLE_LENGTH, RESERVED_NAME, isValidName } from "./refs.ts";

const FFF_SEARCH = new Set(["grep_ff", "multi_grep_ff", "find_ff"]);
const BLOCKED_IN_PATH = new Set(["read", "grep", "find", "ls", ...FFF_SEARCH]);
const PRESERVED_DETAIL_KEYS: ReadonlySet<string> = new Set(["fullOutputPath"]);
const BLOCKED_IN_CONTENT = new Set(["write", "edit"]);

export interface ToolCallLike {
  toolName: string;
  input: Record<string, unknown>;
}

export interface InjectOutcome {
  blocked?: { reason: string };
  /** 只给用户看的提示（文档/测试目标的允许、参数里出现已存凭据的字面值），绝不进模型上下文。 */
  notify?: string;
  /** 提示级别：允许项是 info，字面值警告是 warning。 */
  notifyLevel?: "info" | "warning";
  expanded: string[];
  env: Record<string, string>;
}

// Said to the model at the wall, so it carries the fix, not only the rule (spec §12j). A
// model told only "out of scope" either gives up on a routine .env edit or rewrites the file
// by hand around the ref.
const FILE_WRITE_REASON =
  "pi-secret: a {{sec:NAME}} ref is written into a file only if it was read from that same file " +
  "with the read tool (it then goes back as the real value); here the file would store the " +
  "placeholder text instead. Fix: if this file holds the credential, open it with the read tool " +
  "(not cat or grep in bash) and retry; if it still refuses, the file does not hold that value. " +
  "If the user wants the credential placed in a new file, write it with bash, e.g. " +
  "printf '%s\\n' \"KEY={{sec:NAME}}\" >> FILE, and the shell substitutes the value. In source " +
  "code, read it from an environment variable instead of embedding it.";

/*
 * §12h: where quoting the ref SYNTAX is the norm, so the write gate must not fire.
 *
 * The guard is a correctness tripwire, not a boundary — the model can assemble the
 * literal at runtime and always could. What it actually catches is a masked value
 * being persisted into a file a consumer expects to hold a real credential, and that
 * mistake always resolves in the vault, or is the scrubber's reserved marker.
 * Documentation, tests, fixtures and templates quote the syntax on purpose; a name
 * that stores nothing cannot be a persisted value.
 */
const DOC_SEGMENT_RE = /(?:^|\/)(?:docs?|tests?|fixtures?|examples?)(?:\/|$)/i;
const DOC_SUFFIX_RE = /\.(?:markdown|md|example|sample|template)$/i;

/** Is this target documentation/test/fixture/template territory (§12h)? */
export function isDocPath(path: string): boolean {
  // Whole path segments only: `mydocs/x.env` and `testing/x` stay real targets,
  // because the segment must be bounded by start-or-slash on both sides.
  return DOC_SEGMENT_RE.test(path) || DOC_SUFFIX_RE.test(path);
}

/**
 * The path a file tool will actually touch, in one canonical form, so a `read` origin and a
 * later `write` target compare equal however the model spelled them. Mirrors pi's own
 * resolveToCwd (leading `@` stripped, `~` expanded, relative to cwd) and then follows
 * symlinks when the file exists, so `./.env` and a symlink to it are one file.
 */
export function canonicalPath(path: string, cwd: string): string {
  let p = path.startsWith("@") ? path.slice(1) : path;
  if (p === "~") p = homedir();
  else if (p.startsWith("~/")) p = homedir() + p.slice(1);
  const abs = resolvePath(cwd, p);
  try {
    return realpathSync(abs);
  } catch {
    return abs;
  }
}

/**
 * After a `read`, remember which vaulted values that file really contains (spec §12j).
 *
 * Checked against the RAW tool output, before scrubbing, and only for the literal value: a
 * file that merely quotes `{{sec:x}}` as text, or holds an encoding of it, does not count,
 * because expanding a ref there would put the value somewhere it never was. Call it after
 * scrubbing, so a credential adopted from this same read is already in the vault.
 */
export function recordReadOrigins(
  event: { toolName: string; input: Record<string, unknown>; content: unknown[] },
  vault: Vault,
  cwd: string,
): void {
  if (event.toolName !== "read" || typeof event.input.path !== "string") return;
  const raw = event.content
    .map((b) => (b && typeof b === "object" && typeof (b as { text?: unknown }).text === "string" ? (b as { text: string }).text : ""))
    .join("\n");
  if (!raw) return;
  const target = canonicalPath(event.input.path, cwd);
  for (const value of vault.values()) {
    if (value.length < MIN_SCRUBABLE_LENGTH || !raw.includes(value)) continue;
    const name = vault.findByValue(value)?.name;
    if (name) vault.addOrigin(name, target);
  }
}

interface RefHit {
  container: Record<string, unknown> | unknown[];
  key: string | number;
  name: string;
}

function deepFindRefs(value: unknown, hits: RefHit[] = []): RefHit[] {
  if (Array.isArray(value)) {
    // Strings inside arrays are leaves too: headers: ["a", "{{sec:x}}"] must expand.
    for (let i = 0; i < value.length; i++) {
      const item = value[i];
      if (typeof item === "string") {
        for (const r of findRefs(item)) hits.push({ container: value, key: i, name: r.name });
      } else {
        deepFindRefs(item, hits);
      }
    }
    return hits;
  }
  if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) {
      if (typeof v === "string") {
        for (const r of findRefs(v)) hits.push({ container: value as Record<string, unknown>, key: k, name: r.name });
      } else {
        deepFindRefs(v, hits);
      }
    }
  }
  return hits;
}

export function injectBashCommand(
  command: string,
  vault: Vault,
): { command: string; env: Record<string, string>; expanded: string[]; block?: { reason: string } } {
  const issues = bashRefIssues(command, vault);
  if (issues.length) {
    return { command, env: {}, expanded: [], block: { reason: issues[0]!.problem } };
  }
  const out = expandBash(command, (name) => vault.resolve(name));
  // Defense in depth. `expandBash` is the component that actually knows whether a
  // ref got substituted; the guard is a lexical pre-pass that has to be kept in
  // sync with it. Today they agree, but Task 15 phase 2 adds new lexical contexts
  // and a single disagreement would mean spawning with a literal `{{sec:…}}` —
  // the model would read that back as "$VAR" and try to "fix" it by asking the
  // user for the token, which is the one path this project exists to close.
  if (out.missing.length) {
    return {
      command,
      env: {},
      expanded: [],
      block: {
        reason:
          `could not expand sec:${out.missing.join(", ")} — this shell context cannot deliver the value. ` +
          "Move the ref outside it, or pass it through an environment variable instead.",
      },
    };
  }
  return { command: out.command, env: out.env, expanded: out.used };
}

/**
 * 命中要落在「独立的」位置上，而不是一段更长的同类数据里。
 *
 * 2026-12-06 06:27 与 06:51 两次 `bash` 整条被拒就是这里：密码是 6 位纯数字，而那两条命令里的
 * 白名单正则把 ASCII 字符逐一枚举（`...XYZ0…9_]`），枚举出来的数字串本身成了它的宿主。纯
 * `includes` 分不清「模型写出了值」和「值的字符恰好排在一起」。
 *
 * 判定按值自己的字符类：值全是数字就只看数字邻居，全是字母就只看字母邻居，混合值看字母数字。
 * 邻居同类 = 这次命中只是更长串中的一段，不算。真正的写入（`--password=值`、`user:值@host`、
 * 引号包裹、下划线拼接）邻接的都是分隔符，照旧命中。
 *
 * 已知取舍：`abc值def` 这种塞进更长字母数字串的写法不再触发。值写进参数时通常有分隔符包着，
 * 而这条检查本来就是纠错用的绊线（真正的防线是脱敏），不是边界。
 */
type LiteralNeighbourKind = "digit" | "letter" | "alnum";

const DECIMAL_DIGIT_RE = /^\p{Nd}$/u;
const LETTER_RE = /^\p{L}$/u;

function neighbourKind(value: string): LiteralNeighbourKind {
  if (/^\p{Nd}+$/u.test(value)) return "digit";
  if (/^\p{L}+$/u.test(value)) return "letter";
  return "alnum";
}

function isSameKind(ch: string, kind: LiteralNeighbourKind): boolean {
  const digit = DECIMAL_DIGIT_RE.test(ch);
  const letter = LETTER_RE.test(ch);
  if (kind === "digit") return digit;
  if (kind === "letter") return letter;
  return digit || letter;
}

function containsStandaloneLiteral(serialized: string, value: string): boolean {
  const kind = neighbourKind(value);
  for (let at = serialized.indexOf(value); at >= 0; at = serialized.indexOf(value, at + 1)) {
    const before = serialized[at - 1];
    const after = serialized[at + value.length];
    if (before !== undefined && isSameKind(before, kind)) continue;
    if (after !== undefined && isSameKind(after, kind)) continue;
    return true;
  }
  return false;
}

/**
 * Vaulted VALUES (not refs) appearing literally in a tool's arguments.
 *
 * The model is not supposed to ever hold a value — that is the entire contract —
 * so a literal here means something already leaked upstream (most likely a
 * `read` of a credential file with shape masking off, spec §12.13), or that the
 * characters merely coincided.
 *
 * It is reported to the USER as a warning and the call still runs. Refusing was the
 * original answer ("a value the model can see is a value it can write to disk"), but
 * on 2026-12-06 that refusal became a work blocker: a 6-digit password matched a
 * charset enumeration inside two `bash` commands and both were rejected for nothing.
 * The notice names the credential so the user can ask for the ref form; it must never
 * reach the model, which would only rewrite the command and retry. Blocking could not
 * contain the leak anyway — the value is already in the transcript, and a model that
 * wants to use one can assemble it from pieces.
 */
function literalSecretNames(vault: Vault, input: Record<string, unknown>): string[] {
  const serialized = JSON.stringify(input) ?? "";
  const names: string[] = [];
  for (const value of vault.values()) {
    if (value.length < MIN_SCRUBABLE_LENGTH) continue;
    if (!containsStandaloneLiteral(serialized, value)) continue;
    const entry = vault.findByValue(value);
    // An adopted value was only ever shown to the model as a ref. If the model types it
    // anyway, it knew it already (AWS's documented `AKIAIOSFODNN7EXAMPLE` is the usual
    // case, adopted from a docs page and then written into a test fixture). Blocking that
    // would refuse ordinary work over a value that came from the endpoint, not from us.
    if (!entry || entry.source === "output") continue;
    if (!names.includes(entry.name)) names.push(entry.name);
  }
  return names;
}

const NO_REF_TOOLS: ReadonlySet<string> = new Set(["sec_remark", "sec_request"]);

export function injectToolCall(
  toolName: string,
  input: Record<string, unknown>,
  vault: Vault,
  opts: { cwd?: string } = {},
): InjectOutcome {
  const literals = literalSecretNames(vault, input);
  if (literals.length) {
    // 只提示，不拦：命令照跑。提示只走用户界面，绝不进模型上下文 —— 模型收到这句只会
    // 把命令改写一遍再试，等于多一轮往返。
    return {
      expanded: [],
      env: {},
      notify:
        `pi-secret: ${toolName} carries the literal value of sec:${literals.join(", ")} — the call went through. ` +
        `Reference it as {{sec:${literals[0]}}} to deliver the value through the environment instead.`,
      notifyLevel: "warning",
    };
  }
  // Every other tool gets refs expanded in its arguments below. Here that would store the real
  // value as plaintext metadata, or show it in a prompt, so these arguments never expand.
  if (NO_REF_TOOLS.has(toolName) && findRefs(JSON.stringify(input) ?? "").length) {
    return {
      blocked: {
        reason:
          `sec: refs are not valid in ${toolName} arguments: a remark or reason is plain text that describes a credential. ` +
          "Pass the NAME on its own and describe what the credential is for.",
      },
      expanded: [],
      env: {},
    };
  }
  if (BLOCKED_IN_PATH.has(toolName)) {
    const serialized = JSON.stringify(input) ?? "";
    if (findRefs(serialized).length) {
      return {
        blocked: {
          reason:
            `sec: refs are not a valid path or pattern for ${toolName}: the value is never substituted there. ` +
            "Search for the key name (e.g. API_KEY) instead of the credential.",
        },
        expanded: [],
        env: {},
      };
    }
  }
  if (BLOCKED_IN_CONTENT.has(toolName)) {
    // §12h order: an address is never syntax; then the target class; then whether
    // the ref could actually be a persisted value. Every allow returns BEFORE the
    // expansion loop — substituting into a doc would create the one file on disk
    // that holds the value.
    const path = typeof input.path === "string" ? input.path : "";
    if (findRefs(path).length) {
      return {
        blocked: {
          reason:
            "a sec ref cannot be a file path — the literal placeholder would NAME the file, not deliver the value.",
        },
        expanded: [],
        env: {},
      };
    }
    const contentOnly = JSON.stringify(
      Object.fromEntries(Object.entries(input).filter(([k]) => k !== "path")),
    );
    const refs = findRefs(contentOnly ?? "");
    if (refs.length) {
      const doc = isDocPath(path);
      const resolving = refs.filter((r) => vault.has(r.name));
      // §12j: a ref whose value was READ from this very file may be written back to it.
      // That is what makes `read .env` → `edit .env` work when the file holds credentials:
      // the value goes back where it was and nowhere else, so nothing new lands on disk.
      const target = opts.cwd && path ? canonicalPath(path, opts.cwd) : undefined;
      const restorable = new Set(
        target ? resolving.filter((r) => vault.hasOrigin(r.name, target)).map((r) => r.name) : [],
      );
      const stranded = [...new Set(resolving.filter((r) => !restorable.has(r.name)).map((r) => r.name))];
      if (doc && !restorable.size) {
        const n = refs.length;
        return {
          expanded: [],
          env: {},
          notify:
            `pi-secret: ${n} sec ref${n === 1 ? "" : "s"} written literally to ${path} — ` +
            "documentation/test target: names only, no values were substituted.",
        };
      }
      if (stranded.length && !doc) {
        return {
          blocked: {
            reason:
              FILE_WRITE_REASON +
              ` (sec:${stranded.join(", ")} resolves in this session's vault)` +
              (restorable.size
                ? ` Only a ref read from this same file can be written back to it (sec:${[...restorable].join(", ")} can).`
                : ""),
          },
          expanded: [],
          env: {},
        };
      }
      // The scrubber's own marker is never prose in a real target: it means a
      // masked value — not a stored one, so it did not trip `resolving` — is on
      // its way into a file. The canary for this is a shape-masked token read
      // back from a tool result and dutifully persisted. Documentation may quote
      // the marker (the spec does); anything else may not.
      if (!doc && refs.some((r) => r.name === RESERVED_NAME)) {
        return {
          blocked: {
            reason:
              "pi-secret: this text carries {{sec:redacted}}, the marker for a masked value with " +
              "nothing behind it, so writing it stores the placeholder. Fix: ask the user to run " +
              "/sec add NAME and use {{sec:NAME}}, or tell them where the value needs to go. " +
              "(Quoting the marker as prose? Doc and test targets allow it; or quote a different " +
              "placeholder name.)",
          },
          expanded: [],
          env: {},
        };
      }
      if (restorable.size) {
        // Expand ONLY the restorable names, and never in `path`. Anything else stays literal:
        // non-resolving prose, and (in a doc target) a stranded name, exactly as before.
        const expanded: string[] = [];
        const resolveRestorable = (name: string): string | undefined =>
          restorable.has(name) ? vault.resolve(name) : undefined;
        for (const [key, value] of Object.entries(input)) {
          if (key === "path") continue;
          if (typeof value === "string") {
            const next = expandRefs(value, resolveRestorable);
            input[key] = next.text;
            for (const n of next.used) if (!expanded.includes(n)) expanded.push(n);
            continue;
          }
          for (const hit of deepFindRefs(value)) {
            const slot = (hit.container as Record<string | number, unknown>)[hit.key] as string;
            const next = expandRefs(slot, resolveRestorable);
            (hit.container as Record<string | number, unknown>)[hit.key] = next.text;
            for (const n of next.used) if (!expanded.includes(n)) expanded.push(n);
          }
        }
        return {
          expanded,
          env: {},
          notify: `pi-secret: wrote sec:${expanded.join(", ")} back into ${path}, the file ${expanded.length === 1 ? "it was" : "they were"} read from`,
        };
      }
      // Non-resolving prose in a non-doc target: quoting syntax nobody stores.
      return { expanded: [], env: {} };
    }
  }
  // bash is owned by the wrapped tool's spawnHook (Task 9). It must see the
  // ORIGINAL ref text — mutating it here would double-expand and drop the env.
  if (toolName === "bash") return { expanded: [], env: {} };
  const refs = deepFindRefs(input);
  if (!refs.length) return { expanded: [], env: {} };
  const resolve = (name: string): string | undefined => vault.resolve(name);
  const expanded: string[] = [];
  for (const hit of refs) {
    const slot = (hit.container as Record<string | number, unknown>)[hit.key] as string;
    const next = expandRefs(slot, resolve);
    (hit.container as Record<string | number, unknown>)[hit.key] = next.text;
    for (const n of next.used) if (!expanded.includes(n)) expanded.push(n);
  }
  return { expanded, env: {} };
}

/**
 * The most credentials one session will adopt from output. Past it, a shape match falls back
 * to the generic marker, so a huge dump of keys cannot grow the vault (and the per-string value
 * pass, which scales with vault size) without bound. Still masked either way.
 */
export const MAX_ADOPTED = 64;

function adoptedName(hit: ShapeHit, taken: ReadonlySet<string>): string | undefined {
  const raw =
    hit.kind === "kv" ? hit.key : hit.kind === "provider" ? hit.hint : hit.kind === "pem" ? "private_key" : "jwt";
  let base = (raw ?? "secret").toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 56);
  if (!base) base = "secret";
  if (!/^[a-z]/.test(base)) base = `s_${base}`;
  if (base === RESERVED_NAME) base = "secret";
  for (let n = 1; n < 1000; n++) {
    const name = n === 1 ? base : `${base}-${n}`;
    if (isValidName(name) && !taken.has(name)) return name;
  }
  return undefined;
}

/**
 * The adopter every scrub path with a vault uses (see ScrubOptions.adopt).
 *
 * Idempotent by value: a value already in the vault, whoever put it there, keeps its name, so
 * the streaming display, the final tool result, the snapshot file and every later `context`
 * pass all agree on one ref. `onAdopt` is told only about names that are NEW, which is what
 * the caller announces to the user.
 */
export function vaultAdopter(vault: Vault, onAdopt?: (name: string) => void): ShapeAdopter {
  return (hit) => {
    const existing = vault.findByValue(hit.value);
    if (existing) return existing.name;
    if (vault.entries().filter((e) => e.source === "output").length >= MAX_ADOPTED) return undefined;
    const name = adoptedName(hit, new Set(vault.names()));
    if (name === undefined) return undefined;
    try {
      vault.add(name, hit.value, "output");
    } catch {
      // Refused (shell-variable collision, oversize). Masked with the marker instead: the
      // one thing this must never do is leave the value visible.
      return undefined;
    }
    onAdopt?.(name);
    return name;
  };
}

export interface ScrubOutcome {
  content: unknown[];
  details?: unknown;
  structuredContent?: ToolResultEvent["structuredContent"];
  hits: number;
  /**
   * Binary payloads left untouched (image/audio blocks, long base64 runs). Counted so
   * the caller can tell the user, because "nothing was masked" and "we could not mask
   * a screenshot" look identical from the outside — and only one of them is true.
   */
  skippedBinary: number;
}

export function scrubToolResult(
  event: { toolName: string; content: unknown[]; details?: unknown; structuredContent?: ToolResultEvent["structuredContent"]; input?: Record<string, unknown> },
  vault: Vault,
  opts: { fileReads: boolean; adopt?: ShapeAdopter; strict?: boolean },
): ScrubOutcome {
  // Shape masking stays off for read/grep/find/ls unless the caller enabled it for
  // file reads — a source file containing `password=` would otherwise be corrupted.
  // Value-exact masking always applies.
  const applyShapes = opts.fileReads || !/^(?:read|grep|find|ls)$/.test(event.toolName);
  const shapeOpts = { shapes: applyShapes, adopt: opts.adopt, strict: opts.strict, envLines: applyShapes ? envLineMode(event.toolName, event.input) : undefined };
  try {
    const content = scrubDeep(event.content, vault, shapeOpts);
    // fullOutputPath is a POINTER, not model-facing text: masking it would strand the
    // unsanitised snapshot on disk (see ScrubOptions.preserveKeys).
    const details =
      event.details === undefined
        ? undefined
        : scrubDeep(event.details, vault, { ...shapeOpts, preserveKeys: PRESERVED_DETAIL_KEYS });
    // Pi 会在替换 content 时丢弃未随之返回的结构化数据。分行可能缺少文件名等脱敏依据，
    // 展示文本已被遮蔽时只返回安全文本，其余搜索结果对脚本字段再单独检查一次。
    const structured = FFF_SEARCH.has(event.toolName) && event.structuredContent !== undefined
      && !content.hits && !content.skippedBinary
      ? scrubDeep(event.structuredContent, vault, shapeOpts)
      : undefined;
    return {
      content: content.value as unknown[],
      details: details?.value,
      structuredContent: structured?.skippedBinary ? undefined : structured?.value,
      hits: content.hits + (details?.hits ?? 0) + (structured?.hits ?? 0),
      skippedBinary: content.skippedBinary + (details?.skippedBinary ?? 0) + (structured?.skippedBinary ?? 0),
    };
  } catch {
    // Fail closed (§11): an unverified block must not reach the model or the log.
    // Note the payload blocks are passed through rather than blanked — a fail-closed
    // image is a corrupt image, and corrupt is how this whole bug started.
    const masked = event.content.map((block) =>
      block && typeof block === "object" && "text" in block
        ? { ...(block as Record<string, unknown>), text: "{{sec:redacted}}" }
        : block,
    );
    return { content: masked, details: undefined, hits: 0, skippedBinary: 0 };
  }
}

export function scrubMessageText(text: string, vault: Vault, opts: { shapes: boolean }): string {
  try {
    return scrubText(text, vault, opts).text;
  } catch {
    return "{{sec:redacted}}";
  }
}

/**
 * scrubDeep with the §11 fail-closed fallback, for the hooks that guard the two
 * surfaces pi hands back UNCHANGED when a handler throws.
 *
 * Why this wrapper exists: `emitMessageEnd`, `emitContext` and
 * `emitBeforeProviderRequest` in pi's ExtensionRunner each wrap every handler in
 * try/catch, call `emitError`, and return the value they held before the failing
 * handler ran. So for those three hooks an exception is not a crash — it is a silent
 * skip of scrubbing, on the persisted assistant message and on the exact bytes sent
 * to the provider. `scrubToolResult` was already guarded; these were not, which is
 * the asymmetry a 2026-10-08 review found.
 *
 * The fallback over-redacts (every string becomes the marker). That is the intended
 * asymmetry: losing the model's context costs a turn, leaking the credential costs
 * the user. `onError` gets the error CLASS only — never its message — because a
 * thrown message can carry the very text that failed to scrub.
 */
export function scrubDeepFailClosed<T>(
  value: T,
  vault: Vault,
  opts: { shapes: boolean; adopt?: ShapeAdopter; strict?: boolean },
  onError?: (errorClass: string) => void,
): { value: T; hits: number } {
  try {
    return scrubDeep(value, vault, opts);
  } catch (error) {
    onError?.(
      error instanceof Error ? error.constructor.name : typeof error,
    );
    return { value: redactAllText(value), hits: 1 };
  }
}

/**
 * pi's bash truncation writes raw output to `details.fullOutputPath`. Rewrite that
 * file scrubbed in place; on ANY failure unlink it and DELETE the pointer — a stale
 * pointer to content we could not clean is worse than no pointer.
 */
export function scrubOutputSnapshot(details: unknown, vault: Vault, adopt?: ShapeAdopter, envLines?: EnvLineMode): void {
  if (!details || typeof details !== "object") return;
  const record = details as Record<string, unknown>;
  const path = record.fullOutputPath;
  if (typeof path !== "string" || !path) return;
  try {
    const raw = readFileSync(path, "utf8");
    const scrubbed = scrubText(raw, vault, { shapes: true, adopt, envLines }).text;
    writeFileSync(path, scrubbed);
  } catch {
    try {
      unlinkSync(path);
    } catch {
      // Already gone — the pointer must still be dropped.
    }
    delete record.fullOutputPath;
  }
}

export interface CaptureReceipt {
  name: string;
  fingerprint: string;
  /** Human-recognisable label: `ghp_A1b2…Q7R8`, or the digest for a short value. */
  label: string;
  length: number;
  source: "paste";
  /**
   * Why this was captured, when the reason is a judgement rather than a format.
   *
   * Absent for a keyword or provider-format hit, where the reason is self-evident from
   * the name. Present for a shape-only capture, and deliberately so: a receipt that said
   * only `sec:secret · len 21` is what made the 2026-10-09 over-capture impossible to
   * diagnose after the fact.
   */
  evidence?: string;
}

/** Which candidates a capture may apply. "evidenced" drops every shape-only guess. */
export type CaptureScope = "all" | "evidenced";

/**
 * The shape-only candidates in `text` — everything found on appearance alone.
 *
 * Split out from captureFromText because the CONFIRM decision has to be made before
 * anything is rewritten: the user has to see the guesses and answer before the sentence
 * they are in is modified, and by then findCandidates has already run.
 */
export function findGuesses(text: string) {
  return findCandidates(text, { guess: true }).filter((c) => c.confidence === "entropy");
}

export function captureFromText(
  text: string,
  vault: Vault,
  opts: { scope?: CaptureScope; guess?: boolean } = {},
): { text: string; captured: CaptureReceipt[] } {
  let candidates = findCandidates(text, { guess: opts.guess });
  if (opts.scope === "evidenced") candidates = candidates.filter((c) => c.confidence !== "entropy");
  if (!candidates.length) return { text, captured: [] };
  let names: string[];
  try {
    names = suggestNames(candidates, text, {
      taken: vault.names(),
      existingNameForValue: (value) => vault.findByValue(value)?.name,
    });
  } catch {
    // A suggestion bug must never cost the user their paste.
    return { text, captured: [] };
  }
  const items: CapturedItem[] = candidates.map((candidate, i) => ({ candidate, name: names[i]! }));
  const out = applyCapture(text, items);
  // Vault ONLY what applyCapture actually substituted — never a skipped name.
  const captured: CaptureReceipt[] = [];
  for (const item of out.captured) {
    try {
      const entry = vault.add(item.name, item.candidate.value, "paste");
      captured.push({
        name: entry.name,
        fingerprint: entry.fingerprint,
        label: entry.preview ?? `sha256:${entry.fingerprint}`,
        length: entry.length,
        source: "paste",
        evidence: item.candidate.evidence,
      });
    } catch {
      // A name the vault refuses (invalid, or colliding shell variable) must not
      // leave a ref sitting in the user's message pointing at nothing: they would
      // submit text referring to a secret that does not exist. Fall back to the
      // ORIGINAL text and report no capture — the safe direction is "nothing was
      // protected and nothing was claimed", never a dangling ref or a false receipt.
      return { text, captured: [] };
    }
  }
  return { text: out.text, captured };
}
