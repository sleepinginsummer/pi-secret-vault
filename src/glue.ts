import { lstatSync, readFileSync, realpathSync, unlinkSync, writeFileSync } from "node:fs";
import type { BigIntStats } from "node:fs";
import { homedir } from "node:os";
import { resolve as resolvePath } from "node:path";
import { fileURLToPath } from "node:url";
import { Worker } from "node:worker_threads";
import type { ToolResultEvent } from "@earendil-works/pi-coding-agent";
import { isRegisteredSessionVault, sessionScope, vaultForSession, type Vault } from "./vault.ts";
import type { SnapshotFileIdentity, SnapshotVaultEntry, SnapshotWorkerRequest, SnapshotWorkerResponse } from "./snapshot-worker.ts";
import { bashRefIssues, expandBash, expandRefs, findRefs } from "./substitute.ts";
import { envLineMode, redactAllText, scrubDeep, scrubRounds, scrubStructuredContent, scrubText, type EnvLineMode, type ShapeAdopter, type ShapeHit } from "./scrub.ts";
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

/** pi-secret 在 tool_call 通过 pi.events 问答取得的 Hashline 目标解析器。 */
export interface HashlinePathTarget {
  path: string;
}

export interface HashlineAnchorProvider {
  readonly version?: number;
  resolvePaths(scope: string, anchors: readonly unknown[]): ReadonlyArray<HashlinePathTarget | undefined | null>;
}

export interface InjectToolCallOptions {
  cwd?: string;
  /** 当前会话身份（会话文件路径或 ephemeral:<sessionId>）；缺省使用 vault.scope()。 */
  scope?: string;
  hashline?: HashlineAnchorProvider;
  /** 仅在 Hashline 内容工具确实含引用时才调用，避免普通工具触发 pi.events 问答。 */
  resolveHashline?: () => HashlineAnchorProvider | undefined;
}

/** Hashline 内容编辑：text/match/replacement 按真实锚点目标走写回校验，不能走通用展开。 */
const HASHLINE_CONTENT_TOOLS: ReadonlyMap<string, { anchors: readonly string[]; content: readonly string[] }> = new Map([
  ["replace", { anchors: ["remove_from", "remove_to"], content: ["text"] }],
  ["replace_match", { anchors: ["replace_from", "replace_to"], content: ["match", "replacement"] }],
  ["insert", { anchors: ["anchor"], content: ["text"] }],
]);
const HASHLINE_TRANSFER_TOOLS: ReadonlySet<string> = new Set(["copy", "move"]);

/**
 * 持久化参数 / 原样转交的工具：引用必须留在参数里，绝不展开成真实值。
 * codemode 源码也在此列；其中嵌套调用的工具仍各自经过 tool_call，由对应工具决定是否展开。
 * bash_background 只保留引用，是否支持由消费者/宿主决定。
 */
const NO_EXPAND_TOOL_NAMES: ReadonlySet<string> = new Set(["Agent", "steer_subagent", "codemode", "js", "js_reset", "todo"]);

function keepsRefsLiteral(toolName: string): boolean {
  if (NO_EXPAND_TOOL_NAMES.has(toolName)) return true;
  if (toolName.startsWith("schedule_")) return true;
  if (toolName.startsWith("team_") || toolName.startsWith("board_")) return true;
  if (toolName.startsWith("todo_")) return true;
  if (toolName.startsWith("bash_background")) return true;
  // pi-goal：create_goal/update_goal/get_goal、set_goal_tasks/update_goal_task、goal_*、propose_goal_draft……
  return toolName === "goal" || toolName.startsWith("goal_") || toolName.endsWith("_goal") || toolName.includes("_goal_");
}

function collectContentRefs(input: Record<string, unknown>, keys: readonly string[]): Array<{ name: string }> {
  const refs: Array<{ name: string }> = [];
  for (const key of keys) {
    const value = input[key];
    if (typeof value === "string") {
      for (const r of findRefs(value)) refs.push({ name: r.name });
    } else if (value !== undefined) {
      for (const hit of deepFindRefs(value)) refs.push({ name: hit.name });
    }
  }
  return refs;
}

/**
 * write/edit 与 Hashline 内容编辑共用的写回闸门。
 * target 为真实目标文件的规范路径；undefined 表示未确认，按非文档且不可写回处理。
 */
function gateContentWrite(
  input: Record<string, unknown>,
  keys: readonly string[],
  target: string | undefined,
  doc: boolean,
  displayPath: string,
  vault: Vault,
  unresolvedNote = "",
): InjectOutcome {
  const refs = collectContentRefs(input, keys);
  if (refs.length === 0) return { expanded: [], env: {} };
  const resolving = refs.filter((r) => vault.has(r.name));
  const restorable = new Set(target ? resolving.filter((r) => vault.hasOrigin(r.name, target)).map((r) => r.name) : []);
  const stranded = [...new Set(resolving.filter((r) => !restorable.has(r.name)).map((r) => r.name))];

  if (doc && !restorable.size) {
    const n = refs.length;
    return {
      expanded: [],
      env: {},
      notify:
        `pi-secret: ${n} sec ref${n === 1 ? "" : "s"} written literally to ${displayPath} — ` +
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
            : "") +
          (target ? "" : unresolvedNote),
      },
      expanded: [],
      env: {},
    };
  }
  // 脱敏器的保留标记不是普通 prose：非文档目标里的占位符写入必须拦住。
  if (!doc && refs.some((r) => r.name === RESERVED_NAME)) {
    const marker = "{{sec:" + RESERVED_NAME + "}}";
    return {
      blocked: {
        reason:
          `pi-secret: this text carries ${marker}, the marker for a masked value with ` +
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
    const expanded: string[] = [];
    const resolveRestorable = (name: string): string | undefined => (restorable.has(name) ? vault.resolve(name) : undefined);
    const expandSlot = (slot: string): string => {
      const next = expandRefs(slot, resolveRestorable);
      for (const n of next.used) if (!expanded.includes(n)) expanded.push(n);
      return next.text;
    };
    for (const key of keys) {
      const value = input[key];
      if (typeof value === "string") {
        input[key] = expandSlot(value);
      } else if (value !== undefined) {
        for (const hit of deepFindRefs(value)) {
          const slot = (hit.container as Record<string | number, unknown>)[hit.key];
          if (typeof slot === "string") (hit.container as Record<string | number, unknown>)[hit.key] = expandSlot(slot);
        }
      }
    }
    return {
      expanded,
      env: {},
      notify: `pi-secret: wrote sec:${expanded.join(", ")} back into ${displayPath}, the file ${expanded.length === 1 ? "it was" : "they were"} read from`,
    };
  }
  return { expanded: [], env: {} };
}

const ANCHOR_ROW_HEAD_RE = /^[+-]?[A-Za-z]{5}│/;
const NUMBERED_ANCHOR_HEAD_RE = /^\s*\d+\s*[:-]?\s*│\s*[A-Za-z]{5}│/;

/** 锚点字段若整段是引用、或引用在锚点前导里，直接拒绝；完整行锚点尾部的行文本引用原样保留、不展开。 */
function anchorFieldHasForbiddenRefs(raw: unknown): boolean {
  if (typeof raw !== "string" || findRefs(raw).length === 0) return false;
  const trimmed = raw.trim();
  return !(ANCHOR_ROW_HEAD_RE.test(trimmed) || NUMBERED_ANCHOR_HEAD_RE.test(trimmed));
}

function resolveHashlineTarget(
  provider: HashlineAnchorProvider | undefined,
  scope: string,
  anchors: readonly unknown[],
): string | undefined {
  if (!provider || anchors.length === 0) return undefined;
  let resolved: ReadonlyArray<HashlinePathTarget | undefined | null>;
  try {
    resolved = provider.resolvePaths(scope, anchors);
  } catch {
    return undefined;
  }
  if (!Array.isArray(resolved) || resolved.length !== anchors.length) return undefined;
  const paths = new Set<string>();
  for (const entry of resolved) {
    if (!entry || typeof entry.path !== "string" || entry.path.length === 0) return undefined;
    paths.add(entry.path);
  }
  return paths.size === 1 ? [...paths][0] : undefined;
}

function rejectPathOrAnchorRefs(
  toolName: string,
  input: Record<string, unknown>,
  anchorKeys: readonly string[],
): InjectOutcome | undefined {
  const path = typeof input.path === "string" ? input.path : "";
  if (findRefs(path).length) {
    return {
      blocked: { reason: "a sec ref cannot be a file path — the literal placeholder would NAME the file, not deliver the value." },
      expanded: [],
      env: {},
    };
  }
  for (const key of anchorKeys) {
    if (anchorFieldHasForbiddenRefs(input[key])) {
      return {
        blocked: {
          reason: `sec: refs are not valid anchors for ${toolName}: anchors address file lines and are never substituted with values. Put the ref only in the text being written.`,
        },
        expanded: [],
        env: {},
      };
    }
  }
  return undefined;
}

function injectHashlineContentCall(
  toolName: string,
  spec: { anchors: readonly string[]; content: readonly string[] },
  input: Record<string, unknown>,
  vault: Vault,
  opts: InjectToolCallOptions,
): InjectOutcome {
  const rejected = rejectPathOrAnchorRefs(toolName, input, spec.anchors);
  if (rejected) return rejected;
  // 没有内容引用就不需要确认写回目标，也不应向 Hashline 发问答事件。
  if (collectContentRefs(input, spec.content).length === 0) return { expanded: [], env: {} };
  let provider = opts.hashline;
  if (!provider && opts.resolveHashline) {
    try {
      provider = opts.resolveHashline();
    } catch {
      provider = undefined;
    }
  }
  const scope = opts.scope ?? vault.scope();
  const resolved = resolveHashlineTarget(provider, scope, spec.anchors.map((key) => input[key]));
  const cwd = opts.cwd ?? ".";
  const target = resolved ? canonicalPath(resolved, cwd) : undefined;
  const path = typeof input.path === "string" ? input.path : "";
  const displayPath = target ?? (path || "(unresolved hashline target)");
  return gateContentWrite(input, spec.content, target, target ? isDocPath(target) : false, displayPath, vault,
    " The real target could not be resolved from the anchors in this session.");
}

/** copy/move 在 tool_call 只处理路径/锚点里的引用并跳过通用展开；凭据传播由 Hashline 提交前回调检测。 */
function injectHashlineTransferCall(toolName: string, input: Record<string, unknown>): InjectOutcome {
  return rejectPathOrAnchorRefs(toolName, input, ["source_from", "source_to", "anchor"]) ?? { expanded: [], env: {} };
}

/**
 * copy/move 提交前的同会话只读检测（由 Hashline 直接调用，源行不经过事件总线）。
 * 用保管库里的全部已知值判断真实复制到的源行；不要求该值曾由 read 登记来源，
 * 所以 grep_ff 收下的凭据或未 read 的文件同样能识别。
 */
export interface TransferGuardInfo {
  sourcePath: string;
  destinationPath: string;
  sourceLines: readonly string[];
}

export function transferGuardReason(vault: Vault, info: TransferGuardInfo): string | undefined {
  if (!info.sourcePath || !info.destinationPath || info.sourcePath === info.destinationPath) return undefined;
  const text = Array.isArray(info.sourceLines) ? info.sourceLines.join("\n") : "";
  if (!text) return undefined;
  const names: string[] = [];
  for (const name of vault.names()) {
    const value = vault.resolve(name);
    if (typeof value !== "string" || value.length < MIN_SCRUBABLE_LENGTH || !text.includes(value)) continue;
    if (!names.includes(name)) names.push(name);
  }
  if (names.length === 0) return undefined;
  return (
    "pi-secret: copy/move would carry a known credential into another file; a credential read from a file may only be " +
    `written back to that same file. sec:${names.join(", ")} appears in the copied source lines and cannot be copied or ` +
    `moved to ${info.destinationPath}. Copy or move lines without known credentials; if the user wants the credential ` +
    "in another file, use bash so the shell substitutes it there."
  );
}

const TRANSFER_GUARD_CHANNEL = "pi-secret-vault:transfer-guard:v1";

export interface TransferGuardEvents {
  on?: (channel: string, handler: (data: unknown) => void) => unknown;
}

/** 在扩展工厂登记一次同会话只读检测回调：Hashline 只拿到函数，复制到的原文由它直接传入该函数。 */
export function registerTransferGuard(events: TransferGuardEvents | undefined): void {
  if (!events || typeof events.on !== "function" || typeof events !== "object") return;
  try {
    events.on(TRANSFER_GUARD_CHANNEL, (provide: unknown) => {
      if (typeof provide !== "function") return;
      (provide as (checker: unknown) => void)((ctx: unknown, info: unknown) => {
        if (!ctx || typeof ctx !== "object" || !info || typeof info !== "object") return undefined;
        const { sourcePath, destinationPath, sourceLines } = info as Partial<TransferGuardInfo>;
        if (typeof sourcePath !== "string" || typeof destinationPath !== "string" || !Array.isArray(sourceLines)) return undefined;
        const lines = sourceLines.filter((line): line is string => typeof line === "string");
        const v = vaultForSession(sessionScope(ctx as Parameters<typeof sessionScope>[0]));
        return transferGuardReason(v, { sourcePath, destinationPath, sourceLines: lines });
      });
    });
  } catch {
    // 登记失败不影响普通工具；没有回调时 Hashline 侧按未安装 pi-secret 正常执行。
  }
}

function applyLiteralWarning(outcome: InjectOutcome, warning: InjectOutcome | undefined): InjectOutcome {
  if (!warning) return outcome;
  // 阻止原因优先：混用 literal/ref 时仍要把写回来源校验结果交给模型。
  if (outcome.blocked) return outcome;
  if (outcome.notify && warning.notify) {
    return { ...outcome, notify: `${warning.notify} ${outcome.notify}`, notifyLevel: outcome.notifyLevel ?? warning.notifyLevel };
  }
  return outcome.notify ? outcome : warning;
}

export function injectToolCall(
  toolName: string,
  input: Record<string, unknown>,
  vault: Vault,
  opts: InjectToolCallOptions = {},
): InjectOutcome {
  const literals = literalSecretNames(vault, input);
  const literalWarning: InjectOutcome | undefined = literals.length
    ? {
        expanded: [],
        env: {},
        notify:
          `pi-secret: ${toolName} carries the literal value of sec:${literals.join(", ")} — the call went through. ` +
          `Reference it as {{sec:${literals[0]}}} to deliver the value through the environment instead.`,
        notifyLevel: "warning",
      }
    : undefined;
  const hashlineContent = HASHLINE_CONTENT_TOOLS.get(toolName);
  // 普通工具保持只警告的早退；写文件类工具混用 literal/ref 时继续做写回来源校验。
  if (literalWarning && !BLOCKED_IN_CONTENT.has(toolName) && !hashlineContent) return literalWarning;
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
    const path = typeof input.path === "string" ? input.path : "";
    if (findRefs(path).length) {
      return {
        blocked: { reason: "a sec ref cannot be a file path — the literal placeholder would NAME the file, not deliver the value." },
        expanded: [],
        env: {},
      };
    }
    const keys = Object.keys(input).filter((key) => key !== "path");
    const target = opts.cwd && path ? canonicalPath(path, opts.cwd) : undefined;
    return applyLiteralWarning(gateContentWrite(input, keys, target, isDocPath(path), path, vault), literalWarning);
  }
  if (hashlineContent) {
    return applyLiteralWarning(injectHashlineContentCall(toolName, hashlineContent, input, vault, opts), literalWarning);
  }
  if (HASHLINE_TRANSFER_TOOLS.has(toolName)) return injectHashlineTransferCall(toolName, input);
  if (keepsRefsLiteral(toolName)) return { expanded: [], env: {} };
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


interface FullOutputLink {
  structured: Record<string, unknown>;
}

// bash 快照清理成功后结构化结果里的 full_output_path 仍指向已脱敏文件；清理失败删掉
// details.fullOutputPath 时，通过这个弱引用同步删掉 structuredContent.full_output_path，
// 不让脚本拿到一个已经指向不存在文件的路径。弱引用不改变任何结果的枚举/序列化形状。
const fullOutputLinks = new WeakMap<object, FullOutputLink>();


function isResultRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/**
 * 结构化结果里的文件行如果没有路径依据（例如 `results[].lines` 缺少 `path`），内容文本
 * 可能只是靠 `=== .env ===` 分组头才被按键名遮蔽；此时脚本字段无法判断所属文件，不能
 * 保证按键名检查覆盖到它，只能退回安全文本。基础模式本身已经是 whole/config 时不受影响。
 */
function structuredRowsLackPathContext(value: unknown, baseEnv: EnvLineMode | undefined): boolean {
  if (baseEnv === "whole" || baseEnv === "config") return false;
  const stack: Array<{ value: unknown; hasPath: boolean }> = [{ value, hasPath: false }];
  while (stack.length) {
    const current = stack.pop()!;
    if (Array.isArray(current.value)) {
      for (const item of current.value) {
        if (item !== null && typeof item === "object") stack.push({ value: item, hasPath: current.hasPath });
      }
      continue;
    }
    if (!isResultRecord(current.value)) continue;
    const node = current.value;
    const hasPath = current.hasPath || (typeof node.path === "string" && node.path.length > 0);
    if (Array.isArray(node.lines) && !hasPath) return true;
    for (const child of Object.values(node)) {
      if (child !== null && typeof child === "object") stack.push({ value: child, hasPath });
    }
  }
  return false;
}

/** 结构化结果里的路径指针被脱敏改写时要整体降级，不能留下指向错误位置的路径。 */
function structuredFullOutputPathChanged(original: unknown, scrubbed: unknown): boolean {
  if (!isResultRecord(original)) return false;
  const before = original.full_output_path;
  if (typeof before !== "string" || !before) return false;
  if (!isResultRecord(scrubbed)) return true;
  return scrubbed.full_output_path !== before;
}

function linkStructuredFullOutput(details: unknown, structured: unknown): void {
  if (!isResultRecord(details) || !isResultRecord(structured)) return;
  const detailPath = details.fullOutputPath;
  const structuredPath = structured.full_output_path;
  if (typeof detailPath !== "string" || typeof structuredPath !== "string" || detailPath !== structuredPath) return;
  fullOutputLinks.set(details, { structured });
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
  const isFff = FFF_SEARCH.has(event.toolName);
  try {
    // content/details/structuredContent 共用同一次 scrubRounds 的采用状态与提供者：
    // 后一个字段发现的凭据能让前面字段里它的编码形式也被重扫，同时内层 scrubDeep /
    // scrubStructuredContent 看到已包装的 adopt 只跑单趟，不再重复嵌套多轮。
    const { content: contentResult, details: detailsResult, structured: structuredResult } = scrubRounds(
      vault,
      shapeOpts,
      (provider, passOpts) => {
        const content = scrubDeep(event.content, provider, passOpts);
        // fullOutputPath is a POINTER, not model-facing text: masking it would strand the
        // unsanitized snapshot on disk (see ScrubOptions.preserveKeys).
        const details =
          event.details === undefined
            ? undefined
            : scrubDeep(event.details, provider, { ...passOpts, preserveKeys: PRESERVED_DETAIL_KEYS });
        // 结构化结果按对象上的 path 做逐文件按键名脱敏；FFF 保持原有降级条件（展示文本
        // 被遮蔽或含二进制时只返回安全文本），其余工具在检查通过后保留脱敏结构。
        const canScrubStructured = event.structuredContent !== undefined
          && (!isFff || (content.hits === 0 && content.skippedBinary === 0));
        const structured = canScrubStructured
          ? scrubStructuredContent(event.structuredContent, provider, passOpts)
          : undefined;
        return { content, details, structured };
      },
    );
    const fffDegrade = isFff && (contentResult.hits > 0 || contentResult.skippedBinary > 0);
    const structuredSafe =
      structuredResult !== undefined
      && structuredResult.skippedBinary === 0
      && !fffDegrade
      && contentResult.skippedBinary === 0
      && !structuredRowsLackPathContext(event.structuredContent, shapeOpts.envLines)
      && !structuredFullOutputPathChanged(event.structuredContent, structuredResult.value);
    const structuredValue = structuredSafe ? structuredResult.value : undefined;
    const detailsValue = detailsResult?.value;
    if (structuredSafe) linkStructuredFullOutput(detailsValue, structuredValue);
    return {
      content: contentResult.value as unknown[],
      details: detailsValue,
      structuredContent: structuredValue as ToolResultEvent["structuredContent"],
      hits: contentResult.hits + (detailsResult?.hits ?? 0) + (structuredResult?.hits ?? 0),
      skippedBinary: contentResult.skippedBinary + (detailsResult?.skippedBinary ?? 0) + (structuredResult?.skippedBinary ?? 0),
    };
  } catch {
    // Fail closed (§11): an unverified block must not reach the model or the log.
    // Note the payload blocks are passed through rather than blanked — a fail-closed
    // image is a corrupt image, and corrupt is how this whole bug started.
    // details 必须是 undefined 以外的安全值：SDK runner 只在 handlerResult.details !== undefined
    // 时覆盖原值，返回 undefined 会把未脱敏的 details 原样留下。这里用 null 覆盖；同时
    // index.ts 的 `out.details ?? event.details` 仍能用原 details 清理磁盘快照。
    const masked = event.content.map((block) =>
      block && typeof block === "object" && "text" in block
        ? { ...(block as Record<string, unknown>), text: "{{sec:redacted}}" }
        : block,
    );
    return { content: masked, details: null, hits: 0, skippedBinary: 0 };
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

export const SNAPSHOT_WORKER_THRESHOLD_BYTES = 256 * 1024;

function snapshotWorkerSupported(): boolean {
  if (typeof Worker !== "function") return false;
  const ts = (process.features as { typescript?: unknown }).typescript;
  if (ts !== "strip" && ts !== "transform") return false;
  // Node 拒绝在 node_modules 下做原生 TypeScript stripping，发布包走同步兼容路径。
  return !/(?:^|[\\/])node_modules(?:[\\/]|$)/.test(fileURLToPath(new URL(".", import.meta.url)));
}

export function snapshotIdentity(stats: BigIntStats): SnapshotFileIdentity {
  return {
    dev: stats.dev,
    ino: stats.ino,
    size: stats.size,
    mtimeNs: stats.mtimeNs,
    ctimeNs: stats.ctimeNs,
  };
}

export function sameSnapshotIdentity(a: SnapshotFileIdentity, b: SnapshotFileIdentity): boolean {
  return a.dev === b.dev && a.ino === b.ino && a.size === b.size && a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs;
}

function logSnapshotFailure(category: string): void {
  const safe = category.replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 40) || "unknown";
  try {
    console.error(`pi-secret: snapshot scrub failed (${safe})`);
  } catch {
    // Logging must never break the fail-closed cleanup path.
  }
}

/** 只接受普通文件，返回 lstat 身份；符号链接/目录/缺失都不进入改写路径。 */
function inspectSnapshotFile(path: string): SnapshotFileIdentity | undefined {
  try {
    const stats = lstatSync(path, { bigint: true });
    return stats.isFile() ? snapshotIdentity(stats) : undefined;
  } catch {
    return undefined;
  }
}

function dropSnapshotPointers(record: Record<string, unknown>): void {
  delete record.fullOutputPath;
  // 快照已删除/不可信，结构化结果里的 full_output_path 必须同步去掉，不能留下悬空指针。
  const link = fullOutputLinks.get(record);
  if (link) {
    delete link.structured.full_output_path;
    fullOutputLinks.delete(record);
  }
}

/** 只在路径仍是同一普通文件时删除；无论身份是否匹配都同步移除两个指针。 */
function discardSnapshot(
  record: Record<string, unknown>,
  path: string,
  identity: SnapshotFileIdentity,
  category: string,
): void {
  try {
    const current = lstatSync(path, { bigint: true });
    if (current.isFile() && sameSnapshotIdentity(snapshotIdentity(current), identity)) unlinkSync(path);
  } catch {
    // 路径已消失或不可读：没有验证身份时绝不删除。
  }
  dropSnapshotPointers(record);
  logSnapshotFailure(category);
}

function scrubOutputSnapshotSync(
  record: Record<string, unknown>,
  path: string,
  vault: Vault,
  adopt: ShapeAdopter | undefined,
  envLines: EnvLineMode | undefined,
  identity: SnapshotFileIdentity,
): void {
  try {
    const raw = readFileSync(path, "utf8");
    const scrubbed = scrubText(raw, vault, { shapes: true, adopt, envLines }).text;
    const current = inspectSnapshotFile(path);
    if (!current || !sameSnapshotIdentity(current, identity)) throw new Error("snapshot changed before write");
    writeFileSync(path, scrubbed);
  } catch {
    discardSnapshot(record, path, identity, "sync");
  }
}

function snapshotVaultEntries(vault: Vault): SnapshotVaultEntry[] {
  const entries: SnapshotVaultEntry[] = [];
  for (const name of vault.names()) {
    const entry = vault.get(name);
    if (entry) entries.push({ name, value: entry.value, source: entry.source });
  }
  return entries;
}

function mergeSnapshotAdoptions(
  vault: Vault,
  adopted: SnapshotVaultEntry[],
  wasRegistered: boolean,
  onAdopted?: (name: string) => void,
): boolean {
  if (!adopted.length) return true;
  // 会话在 worker 运行期间被关闭/禁用（vault 已从注册表移除）时，不能把新值灌回旧 vault。
  if (wasRegistered && !isRegisteredSessionVault(vault)) return false;
  const toAdd: SnapshotVaultEntry[] = [];
  let outputCount = vault.entries().filter((entry) => entry.source === "output").length;
  for (const item of adopted) {
    if (typeof item.name !== "string" || typeof item.value !== "string") return false;
    const existing = vault.get(item.name);
    if (existing) {
      // 并发修改过同名条目：值相同就不覆盖（保留现有备注/来源），值不同则失败关闭。
      if (existing.value !== item.value) return false;
      continue;
    }
    if (toAdd.some((entry) => entry.name === item.name)) return false;
    if (item.source === "output") {
      if (outputCount >= MAX_ADOPTED) return false;
      outputCount++;
    }
    toAdd.push(item);
  }
  for (let i = 0; i < toAdd.length; i++) {
    const item = toAdd[i]!;
    try {
      vault.add(item.name, item.value, item.source, "session");
    } catch {
      for (let j = 0; j < i; j++) vault.remove(toAdd[j]!.name);
      return false;
    }
  }
  try {
    for (const item of toAdd) onAdopted?.(item.name);
  } catch {
    for (const item of toAdd) vault.remove(item.name);
    return false;
  }
  return true;
}

function scrubOutputSnapshotInWorker(
  record: Record<string, unknown>,
  path: string,
  vault: Vault,
  adoptEnabled: boolean,
  envLines: EnvLineMode | undefined,
  identity: SnapshotFileIdentity,
  onAdopted: ((name: string) => void) | undefined,
): Promise<void> {
  let entries: SnapshotVaultEntry[];
  try {
    entries = snapshotVaultEntries(vault);
  } catch {
    discardSnapshot(record, path, identity, "entries");
    return Promise.resolve();
  }
  const wasRegistered = isRegisteredSessionVault(vault);
  const request: SnapshotWorkerRequest = {
    path,
    entries,
    envLines,
    adopt: adoptEnabled,
    identity,
  };
  let worker: Worker;
  try {
    worker = new Worker(new URL("./snapshot-worker.ts", import.meta.url), {
      execArgv: [],
      workerData: request,
    });
  } catch {
    // 原生 TS 可用时初始化失败也必须失败关闭，不能回退主线程阻塞大计算。
    discardSnapshot(record, path, identity, "worker-init");
    return Promise.resolve();
  }
  return new Promise<void>((resolve) => {
    let settled = false;
    const finish = (response: SnapshotWorkerResponse | undefined, failureCategory: string) => {
      if (settled) return;
      settled = true;
      if (!response || response.ok !== true) {
        const category = response?.ok === false ? response.errorClass : failureCategory;
        discardSnapshot(record, path, identity, category);
        resolve();
        return;
      }
      const current = inspectSnapshotFile(path);
      if (!current || !sameSnapshotIdentity(current, response.file)) {
        discardSnapshot(record, path, response.file, "file-changed");
        resolve();
        return;
      }
      let merged = false;
      try {
        merged = mergeSnapshotAdoptions(vault, response.adopted, wasRegistered, onAdopted);
      } catch {
        merged = false;
      }
      if (!merged) discardSnapshot(record, path, response.file, "adoption");
      resolve();
    };
    worker.once("message", (message: SnapshotWorkerResponse) => finish(message, "worker"));
    worker.once("error", () => finish(undefined, "worker-error"));
    worker.once("exit", () => finish(undefined, "worker-exit"));
  });
}

/**
 * pi's bash truncation writes raw output to `details.fullOutputPath`. Rewrite that
 * file scrubbed in place; on ANY failure drop the pointer (and unlink only while the
 * path is still the verified regular file) — a stale pointer to content we could
 * not clean is worse than no pointer.
 *
 * 大文件在支持内置 TypeScript 的本地 Node 上交给 worker 线程读取、脱敏并原地改写，
 * 主线程只按原名称合入新采用的凭据；小文件、没有路径、旧 Node 或发布包
 * node_modules 下保留原来的同步路径。返回 Promise 时生产入口必须 await。
 */
export function scrubOutputSnapshot(
  details: unknown,
  vault: Vault,
  adopt?: ShapeAdopter,
  envLines?: EnvLineMode,
  onAdopted?: (name: string) => void,
): void | Promise<void> {
  if (!details || typeof details !== "object") return;
  const record = details as Record<string, unknown>;
  const path = record.fullOutputPath;
  if (typeof path !== "string" || !path) return;
  const identity = inspectSnapshotFile(path);
  if (!identity) {
    dropSnapshotPointers(record);
    logSnapshotFailure("missing-file");
    return;
  }
  if (identity.size <= BigInt(SNAPSHOT_WORKER_THRESHOLD_BYTES) || !snapshotWorkerSupported()) {
    scrubOutputSnapshotSync(record, path, vault, adopt, envLines, identity);
    return;
  }
  return scrubOutputSnapshotInWorker(record, path, vault, adopt !== undefined, envLines, identity, onAdopted).catch(() => {
    discardSnapshot(record, path, identity, "worker-rejected");
  });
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
