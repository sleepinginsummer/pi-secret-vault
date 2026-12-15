import { createHmac, randomBytes } from "node:crypto";
import { MIN_SCRUBABLE_LENGTH, derivedForms, RESERVED_NAME } from "./refs.ts";
import {
  PROVIDER_PREFIXES,
  BOUNDED_PROVIDER_SOURCE,
  SENSITIVE_NAME_SOURCE,
  TOKEN_LEFT,
  TOKEN_RIGHT,
  isDigestShaped,
  isPlaceholderValue,
  isPlausibleJwt,
  isPlausibleProviderToken,
  isConfigFilePath,
  isPlausibleUrlPassword,
  isSecretAssignment,
  isSensitiveFilePath,
  hasExampleMarker,
  hasSecretReferencePrefix,
  looksLikeEnvSecretName,
  looksLikeSecretReference,
  looksRandom,
  matchesProviderFormat,
} from "./entropy.ts";

export interface SecretProvider {
  values(): string[];
  findByValue(value: string): { name: string } | undefined;
  /** 返回当前值和名字集合独有的缓存标识；任一变化都必须换新对象。 */
  scrubCacheKey?(): object;
}

export interface ScrubOptions {
  /** Shape masking. Default true. Disable for file-content reads to avoid corrupting write-back. */
  shapes?: boolean;
  /**
   * Keys whose string values are left EXACTLY as they are, however credential-shaped
   * they look.
   *
   * Exists for `details.fullOutputPath`, which is a filesystem pointer rather than
   * model-facing text. Scrubbing it is not merely useless: if the path matches a
   * shape, the pointer handed to `scrubOutputSnapshot` no longer exists, the rewrite
   * fails, and the fail-closed branch deletes the pointer — correct for the model, but
   * it leaves the UNSCRUBBED snapshot on disk with nothing pointing at it. A masked
   * pointer converts a leak into an invisible one.
   */
  preserveKeys?: ReadonlySet<string>;
  /**
   * Turns a shape match into a USABLE ref instead of the generic marker.
   *
   * Without it a credential that shows up in tool output and is not in the vault becomes
   * `{{sec:redacted}}`. The endpoint never sees it, but the model is stuck: it cannot use
   * the value, and the only way to "get it back" (od, xxd, slicing) is a leak. A session on
   * 2026-10-10 spent seven thinking blocks doing exactly that. With an adopter the value
   * goes into the session vault and the model reads `{{sec:aws_secret_access_key}}`, which
   * it can put straight into its next command. The endpoint still sees no plaintext.
   *
   * This gives the model no capability it did not already have. The value was in output
   * the model's own command produced, so bash could reach it anyway.
   *
   * Return undefined to fall back to the generic marker (cap reached, name refused).
   */
  adopt?: ShapeAdopter;
  /** `--sec-strict`: also mask any `key=value` whose key contains a sensitive word. */
  strict?: boolean;
  /**
   * Key-name masking for credential files. `whole`: the text IS such a file (or `env` output).
   * `prefixed`: only lines a grep attributes to such a file (`.env:3:API_KEY=...`).
   */
  envLines?: EnvLineMode;
}

/**
 * `config`: a config file (application.yml, ...). The key name is checked AND the value is judged,
 * so `password: ${DB_PASS}` survives while a real password does not.
 */
export type EnvLineMode = "whole" | "config" | "prefixed";

/** One shape match the scrubber is about to mask, with whatever names it. */
export interface ShapeHit {
  value: string;
  kind: "kv" | "provider" | "jwt" | "pem";
  /** The key on the left of a `key=value` / `key: value` match (`AWS_SECRET_ACCESS_KEY`). */
  key?: string;
  /** The provider table's hint for a provider-format match (`github`, `openai`). */
  hint?: string;
}

export type ShapeAdopter = (hit: ShapeHit) => string | undefined;

/** Result of a scrub pass over a string. */
export interface ScrubResult {
  text: string;
  /**
   * Number of masked *regions* replaced, NOT the count of distinct secrets redacted.
   * Two encodings of the same vault secret at separate offsets count as 2; a raw
   * value plus one of its encodings landing on the same span count as 1 (the batch
   * dedup keeps only the longest winning span). Task 8 receipts must not read this
   * field as "N secrets redacted" — it is `maskedSpanCount`.
   */
  hits: number;
}

const GENERIC = `{{sec:${RESERVED_NAME}}}`;

/**
 * Anchored provider formats, most specific prefix first so `dckr_pat_` wins over
 * `pat_`-like forms and `sk-ant-` wins over `sk-`.
 *
 * Built as an array of single-line sources joined with `|`, and NOT as a
 * multi-line String.raw template. A template literal here embeds real newlines and
 * indentation into the pattern, so `(?:\n  dckr_pat_…` would demand a newline before
 * every token and match nothing — a silent, total failure of shape scrubbing. There
 * is no `x` (verbose) flag in this V8 to make the readable form work:
 * `new RegExp(src, "gx")` throws SyntaxError at module load.
 */
const PREFIX_RE = BOUNDED_PROVIDER_SOURCE;

const PEM_RE = String.raw`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`;
const JWT_RE = `${TOKEN_LEFT}` + String.raw`eyJ[A-Za-z0-9_\-]{5,}\.eyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{8,}` + TOKEN_RIGHT;
// `&` is deliberately ALLOWED in the value class. Excluding it produced partial
// masking: `aws_secret_access_key=wJal…EXAMPLEKEY&more` masked up to the `&` and
// leaked the rest of a real secret in the clear. Over-masking a URL-ish tail costs
// nothing; under-masking a password costs the whole design.
// Backslash is likewise ALLOWED now (Req 11): a value terminated at `\` leaked the
// post-backslash tail in the clear — the same partial-mask class of failure the `&`
// regression test exists to prevent. `<` and `>` stay excluded — a value class that
// swallows angle brackets eats markup; that residual limit is documented, not
// broadened here.
// The `(?!\{\{sec:)` before the capture is load-bearing, not decoration.
// `scrubText` runs the value pass FIRST, so by the time shapes see the text a known
// secret is already `{{sec:NAME}}`. Without the lookahead, KV_RE happily captures its
// own marker (`password={{sec:gh_pat}}` -> `password={{sec:redacted}}`), which destroys
// the name the model needs to reuse the ref, and makes scrubbing non-idempotent: any
// text scrubbed twice loses every name permanently. Verified by measurement: without it
// `password=<real gh token>` degrades on the second pass; with it the name survives and
// genuine KV-shaped secrets (`api_key = wJalrXUt…`) still mask to the generic marker.
// The word list is shared with `entropy.ts` (§12g's classifier is its third consumer): a name that
// says "token" or "api_key" is a secret-shaped name in every context this project has, and two
// copies of that judgement is the drift the design keeps paying for.
// The two run bounds are not cosmetic and not optional: without them this pattern is
// O(n²) in the length of a single word-character run, because at every start position
// the engine consumes the whole run with the leading `*` and then backtracks one
// character at a time looking for a keyword that is not there. Measured 2026-10-10:
// `maskShapes` on 1MB of `a` did not finish in 6 seconds; with {0,32} bounds it is
// 191ms. Reachable from any tool result carrying one long unbroken word — a minified
// bundle on one line, a hex dump, a token blob — and a hang on the outbound path is a
// turn that never completes, which is exactly the failure this project refuses to cause.
// 32 is generous for a key NAME; the value class below is untouched.
const KV_RE = String.raw`[A-Za-z0-9_\-]{0,32}(?:${SENSITIVE_NAME_SOURCE})[A-Za-z0-9_\-]{0,32}["']?\s*[=:]\s*["']?(?!\{\{sec:)([^\s"'<>]{8,})`;

/**
 * Excluded wholesale. The git-SHA rule matters most: pi prints 40-hex commit
 * hashes constantly and masking them would break normal work.
 *
 * Matched ANCHORED against the whole candidate, never as an overlap search. An
 * unanchored deny test is a false negative in the dangerous direction: the Slack
 * token `xoxb-123456789012-…` contains the 7-hex run `6789012`, and an Anthropic
 * key with a long hex tail contains a 40-hex run, so either would have been left
 * fully visible to a logging endpoint. Only a candidate that IS entirely a
 * digest-shaped token is exempt.
 */

/**
 * Default-on shapes: formats that identify themselves. Case-SENSITIVE on purpose; with `i`
 * every lower-case `akia…` or `SK-…` run would count as a provider token.
 */
const SHAPE_RE = new RegExp(`(?:${PEM_RE}|${JWT_RE}|${PREFIX_RE})`, "g");
/** Only with `--sec-strict`: a sensitive word beside a value says little about the value. */
const STRICT_KV_RE = new RegExp(KV_RE, "gi");
const AUTH_HEADER_RE = /\b(?:Authorization["']?\s*[:=]\s*["']?\s*(?:Bearer|Basic|token)\s+|Bearer\s+)([A-Za-z0-9._~+/-]{16,}={0,2})/gi;
const URL_PASSWORD_RE = /\b[a-z][a-z0-9+.-]*:\/\/([^\s/:@"'<>]+):([^\s/@"'<>]+)@/gi;
/**
 * `KEY=value`, `export KEY=value`, `"key": "value",` — optionally behind a grep `path:12:` prefix
 * and a line marker: `12:`, or `enzda│` / `  3:│ enzda│` from pi-hashline-edit-pro's read and grep.
 */
const ENV_LINE_RE = /^((?:[^\s:]+:\d+[:-])?[ \t]*(?:\d+(?: │ |[:-]│ ))?(?:[+\-]?(?:\d+[:|\t]|[A-Za-z0-9#:]{1,16}[│┃|])[ \t]*)?)((?:export\s+)?["']?([A-Za-z_][A-Za-z0-9_.-]*)["']?[ \t]*[=:][ \t]*["']?)([^\s"'#,]+)(["']?,?[ \t]*)$/gm;

/**
 * Single source of truth for the whitespace set (Req 17). `stripWhitespace` and
 * `buildOrigPos` both derive from `WS`, so a future "cleanup" to `/\s+/` on one side
 * cannot silently shift offsets and mask the wrong span — the dangerous failure mode
 * is a whitespace set that swallows more/less than the index map expects. This is the
 * exact set `[ \t\n\r\f\v]`; NBSP and U+2028 are deliberately NOT whitespace here.
 */
const WS = /[ \t\n\r\f\v]/;
const WHITESPACE_RE = new RegExp(WS.source, "g");

/** Longest-first so a containing secret wins over a contained one. */
function byLengthDesc(a: string, b: string): number {
  return b.length - a.length;
}

/**
 * A form + the token that replaces it. `kind` is inferred from the form's VALUE
 * (Req 15), never its position in the `derivedForms` array, so a future reorder or
 * pre-filter of `derivedForms` cannot flip a raw value to an encoding (or vice versa)
 * and silently reintroduce the Req 12 prose-mangling bug.
 */
interface Form {
  form: string;
  token: string;
  kind: "raw" | "encoding";
  /** A head/tail window of a longer encoding (Task 16). A match means "this
   *  secret's encoding is present but CUT"; the span is then grown over
   *  `alphabet` so the whole visible run is masked, not just the window. */
  window?: boolean;
  alphabet?: RegExp;
}

/**
 * Task 16 — truncation-aware masking.
 *
 * An encoding is only masked today when the WHOLE form appears. pi's bash tool
 * truncates to the last 5000 lines / 50KB and can return a PARTIAL last line, so
 * the surviving fragment is usually the TAIL: measured, an 88-char encoding cut at
 * 84 leaves 94% of it visible and nothing masked.
 *
 * Two guards keep windowing from becoming a prose-eater. `WINDOW_MIN_FORM` stops
 * short encodings being windowed at all — an 8-byte secret's base64 is 12 chars and
 * its prefix is plausible inside ordinary text, so that case stays on the
 * whole-form match. And the extension below can only GROW a match that an exact
 * 24-char window already proved, so it never turns prose into a match.
 */
const SHORT_VALUE_LENGTH = 12;
const WINDOW_MIN_FORM = 40;
/** Length of each window: two per encoding (head and tail), not one per cut point. */
const WINDOW_SIZE = 24;

/**
 * Characters that can belong to an encoding — the bound on run extension.
 * Checked hex-first: hex's alphabet is a subset of base64's, so the order is what
 * keeps a hex run from extending across adjacent base64-looking text.
 */
function alphabetFor(form: string): RegExp {
  if (/^[0-9a-f]+$/i.test(form)) return /[0-9a-fA-F]/;
  if (form.includes("-") || form.includes("_")) return /[A-Za-z0-9_-]/;
  return /[A-Za-z0-9+/=]/;
}

interface Span {
  start: number;
  end: number;
  token: string;
}

/**
 * Whitespace-stripped copy of `text` (the shared scan buffer, Req 13). When the text
 * contains no whitespace, returns the text itself so callers can skip offset mapping.
 */
function stripWhitespace(text: string): string {
  if (!WS.test(text)) return text;
  WHITESPACE_RE.lastIndex = 0;
  return text.replace(WHITESPACE_RE, "");
}

/**
 * Original offset of the i-th non-whitespace character. Built LAZILY (Req 13) only
 * when an encoding form actually matches — the common case (secrets absent from a tool
 * result) never pays this cost. Shares the `WS` class with stripWhitespace (Req 17).
 */
function buildOrigPos(text: string): number[] {
  const len = text.length;
  const out: number[] = [];
  for (let i = 0; i < len; i++) {
    const ch = text[i]!;
    if (WS.test(ch)) continue;
    out[out.length] = i;
  }
  return out;
}

/** The single matching primitive both maskValues and scrubText share. */
function maskForms(text: string, forms: Form[]): ScrubResult {
  if (!text || forms.length === 0) return { text, hits: 0 };

  // Req 13: one stripped buffer for the whole text, reused by every encoding form.
  const stripped = stripWhitespace(text);
  const noWhitespace = stripped === text;
  let origPos: number[] | null = null;

  // Collect every occurrence, all in ORIGINAL offset space so raw (text coords) and
  // encoding (stripped coords mapped back) spans coexist.
  const spans: Span[] = [];
  for (const { form, token, kind, window, alphabet } of forms) {
    if (form.length < MIN_SCRUBABLE_LENGTH) continue;
    const search = kind === "raw" ? text : stripped;
    let idx = search.indexOf(form);
    if (idx === -1) continue;
    if (kind === "encoding" && !noWhitespace && origPos === null) origPos = buildOrigPos(text);
    const extensibleWindow = Boolean(window && alphabet && kind === "encoding");
    let lastExtendedRight = -1;
    let lastExtendedContiguous = false;
    for (;;) {
      // 同一连续段内已被上次 window 扩展覆盖的命中复用完全相同的 (s, e)，
      // 跳过重复向两端扫描；跨空白时原文本不连续，不跳过以免丢失独立 span。
      const coveredWindow =
        extensibleWindow && idx + form.length <= lastExtendedRight && lastExtendedContiguous;
      if (!coveredWindow) {
        // A window match proves the encoding is present but cut. Mask the whole
        // visible run rather than the window alone, so any cut point is covered:
        // extend outward over the encoding's own alphabet. Operating on `search`
        // (the whitespace-stripped buffer for encodings) is what makes this
        // whitespace-tolerant, which matters because tools wrap and truncate.
        let s = idx;
        let e = idx + form.length;
        if (extensibleWindow) {
          // Extend over the encoding's own alphabet, but NEVER across whitespace.
          // The stripped buffer makes whitespace invisible, so two characters can be
          // adjacent here and far apart in the original; consult the original offsets
          // and stop at a gap. Without this, `<encoding> and then some prose` masks the
          // prose as well, because "and" is entirely base64-alphabet. Over-masking is
          // the worse failure: it makes ordinary output unreadable, and unreadable
          // output is how users start pasting tokens by hand (plan's stop rule).
          const contiguous = (k: number): boolean => noWhitespace || origPos![k] === origPos![k - 1]! + 1;
          while (e < search.length && alphabet!.test(search[e]!) && contiguous(e)) e++;
          while (s > 0 && alphabet!.test(search[s - 1]!) && contiguous(s)) s--;
          lastExtendedRight = e;
          lastExtendedContiguous =
            noWhitespace || (origPos![e - 1]! - origPos![s]!) === e - 1 - s;
        }
        if (kind === "raw" || noWhitespace) {
          // A short value is matched as a whole token: `abc123` must not eat `xabc1234`.
          const shortRaw = kind === "raw" && form.length < SHORT_VALUE_LENGTH;
          const glued = shortRaw && (/[A-Za-z0-9_]/.test(search[s - 1] ?? "") || /[A-Za-z0-9_]/.test(search[e] ?? ""));
          // contiguous: stripped===text so stripped-index == text-index
          if (!glued) spans.push({ start: s, end: e, token });
        } else {
          const start = origPos![s]!;
          const end = (origPos![e - 1] ?? start) + 1;
          spans.push({ start, end, token });
        }
      }
      idx = search.indexOf(form, idx + form.length);
      if (idx === -1) break;
    }
  }

  // 普通文本通常没有命中，避免为每个字段分配与文本等长的覆盖缓冲区。
  if (spans.length === 0) return { text, hits: 0 };
  // Fast path, and it is the whole fix: the previous version scanned the accepted
  // list per candidate, which is O(hits²). Measured 2026-10-10: 623ms at 8000 hits and
  // 32.6 SECONDS at 60000 — a 4MB log repeating a vaulted value froze the turn, in
  // tool_result, in context, and in the streaming bash display.
  //
  // A coverage bitmap instead. It is not just faster, it is linear: one form of length
  // f occurring k times in a buffer of length L satisfies k·f ≤ L, so marking every
  // span costs O(L) per form and O(forms · L) overall. The longest-first order is kept,
  // so "a containing secret wins over a contained one" is unchanged — a later, shorter
  // span is skipped because its bytes are already covered.
  spans.sort((a, b) => (b.end - b.start) - (a.end - a.start));
  const covered = new Uint8Array(text.length);
  const accepted: Span[] = [];
  for (const s of spans) {
    let clash = false;
    for (let i = s.start; i < s.end; i++) {
      if (covered[i]) {
        clash = true;
        break;
      }
    }
    if (clash) continue;
    for (let i = s.start; i < s.end; i++) covered[i] = 1;
    accepted.push(s);
  }

  // Apply in ONE pass, not one splice per span.
  //
  // This was the real quadratic term, and finding it mattered more than the dedup
  // above: the old loop rebuilt the whole string per accepted span, right-to-left, so
  // 60000 hits over a 4MB buffer copied ~240GB and took 32.6 seconds. The dedup rewrite
  // alone did not move that number at all — measured, not assumed, which is how the
  // second hotspot was found. Spans are disjoint by construction now, so a single
  // left-to-right emit with a cursor is exactly equivalent and is O(text length).
  accepted.sort((a, b) => a.start - b.start);
  const parts: string[] = [];
  let cursor = 0;
  for (const s of accepted) {
    parts.push(text.slice(cursor, s.start), s.token);
    cursor = s.end;
  }
  parts.push(text.slice(cursor));
  return { text: parts.join(""), hits: accepted.length };
}

/** Build the candidate form set for a set of secrets, longest form first. */
function collectForms(secrets: readonly string[], tokenFor: (value: string) => string): Form[] {
  const forms: Form[] = [];

  /**
   * Register one encoding plus, when it is long enough to be safe, a head and a
   * tail window (Task 16). Every encoding goes through here — including the
   * unpadded and uppercase-hex variants derived below — because a truncated
   * `base64 -w0 | tr -d '='` or a truncated uppercase-hex encoding is exactly as
   * exposed as a truncated padded one, and windowing only the first form of each
   * kind would have left those two silently unmasked.
   */
  const addEncoding = (form: string, token: string): void => {
    forms.push({ form, token, kind: "encoding" });
    if (form.length < WINDOW_MIN_FORM) return;
    const alphabet = alphabetFor(form);
    forms.push({ form: form.slice(0, WINDOW_SIZE), token, kind: "encoding", window: true, alphabet });
    forms.push({ form: form.slice(-WINDOW_SIZE), token, kind: "encoding", window: true, alphabet });
  };

  for (const value of secrets) {
    if (value.length < MIN_SCRUBABLE_LENGTH) continue;
    const token = tokenFor(value);
    // `form === value` identifies the raw value form by VALUE, not array index (Req 15).
    for (const form of derivedForms(value)) {
      if (form.length < MIN_SCRUBABLE_LENGTH) continue;
      const kind: "raw" | "encoding" = form === value ? "raw" : "encoding";
      if (kind === "raw") {
        // NEVER window a raw value: that is the prose-mangling class spec §12.10
        // records, and an 8-character vault entry makes it reachable.
        forms.push({ form, token, kind });
        continue;
      }
      addEncoding(form, token);
      // Req 14: standard base64 with padding stripped (`base64 -w0 | tr -d '='`).
        // Among encodings only padded standard base64 ends with `=`, so this is
        // index-free and survives a derivedForms reorder.
        if (form.endsWith("=")) {
          const unpadded = form.replace(/=+$/, "");
          // Req 16: re-state the MIN invariant here (unreachable today: an 8-byte
          // value yields >= 11 unpadded base64 chars), so a future encoding whose
          // padding strip could undercut the floor is caught at the push.
          if (unpadded.length >= MIN_SCRUBABLE_LENGTH) {
            addEncoding(unpadded, token);
          }
        }
        // Req 10: uppercase hex twin (hex encoding only) — still a derived form
        // keyed to the same name, never an entropy scan of arbitrary hex runs.
        if (/^[0-9a-f]+$/.test(form)) {
          addEncoding(form.toUpperCase(), token);
        }
    }
  }
  forms.sort((a, b) => byLengthDesc(a.form, b.form));
  return forms;
}

// 以保管库的版本对象为弱键；修改或清空后，旧规则可随旧标识一起被回收。
const formCache = new WeakMap<object, Form[]>();

function vaultForms(vault: SecretProvider, tokenFor: (value: string) => string): Form[] {
  const key = vault.scrubCacheKey?.();
  const cached = key && formCache.get(key);
  if (cached) return cached;
  const forms = collectForms(vault.values(), tokenFor);
  // 没有提供变更标识的调用方仍逐次读取，不能猜测它的值或名字是否改变。
  if (key) formCache.set(key, forms);
  return forms;
}

// 无命中文本以内容指纹做干净结果缓存，避免长上下文每轮重复扫描同一批字符串：
// 1. 版本隔离：桶挂在 vault.scrubCacheKey() 的版本对象上，值/名字/清空变化都会换新标识，
//    旧桶随旧标识被回收，绝不会把旧版本的"干净"结论带到新版本。
// 2. 有限容量：每个版本桶最多 CLEAN_CACHE_LIMIT 条，超出按插入顺序淘汰最早条目。
// 3. 不持有凭据：键是带每进程随机密钥的 HMAC 摘要，缓存不保存原文、脱敏输出或凭据明文。
// 4. 不跳过最终检查：只有完整跑完 value/shape/env 各趟且 hits === 0 的结果才写入，
//    有命中的文本不缓存；任何版本或选项变化都会得到不同的桶/键并重新检查。
// 5. 不信任可变对象：缓存按字符串内容摘要索引，不按对象身份缓存；对象被改写后字符串
//    内容变化，摘要随之变化，下一次遍历仍会重新检查。
const CLEAN_CACHE_LIMIT = 2048;
const CLEAN_CACHE_MIN_LENGTH = 16;
const CLEAN_CACHE_MAC_KEY = randomBytes(32);
const cleanCache = new WeakMap<object, Map<string, true>>();

function cleanCacheDigest(text: string, opts: ScrubOptions): string {
  const h = createHmac("sha256", CLEAN_CACHE_MAC_KEY);
  h.update(`${opts.shapes === false ? 0 : 1}:${opts.strict ? 1 : 0}:${opts.envLines ?? ""}`);
  h.update("\0");
  h.update(String(text.length));
  h.update("\0");
  // utf16le 按 JS 代码单元原样编码，保留孤立代理字符；utf8 会把它们改写成 U+FFFD，
  // 让不同字符串得到同一摘要而误用干净缓存。
  h.update(text, "utf16le");
  return h.digest("base64url");
}

export function maskValues(text: string, secrets: readonly string[]): ScrubResult {
  return maskForms(text, collectForms(secrets, () => GENERIC));
}

import { REF_RE } from "./refs.ts";

/**
 * Spans of refs ALREADY present in the text, so the shape pass can leave their
 * interiors alone.
 *
 * This exists because `scrubText` runs the value pass first: by the time shapes see
 * the buffer, the value has already become `{{sec:NAME}}`. The KV alternative had a
 * `(?!\{\{sec:)` lookahead, but PREFIX_RE / JWT_RE / PEM_RE had no equivalent — so a
 * secret whose NAME is itself credential-shaped (reachable by typing
 * `/sec add sk-aaaa…`; isValidName allows it) was destroyed by our own scrubber in
 * the same pass that created it, becoming `{{sec:{{sec:redacted}}}}`. Stable and
 * idempotent, and useless: the name the model needs in order to reuse the secret is
 * gone, which breaks the design's round-trip property for that entry.
 *
 * A span check rather than another lookahead per alternative, because the prefix
 * family is a dozen branches and a guard written inside one of them is a guard that
 * silently stops applying to the other eleven.
 */
function existingRefSpans(text: string): Array<[number, number]> {
  const spans: Array<[number, number]> = [];
  REF_RE.lastIndex = 0;
  for (let m = REF_RE.exec(text); m !== null; m = REF_RE.exec(text)) {
    spans.push([m.index, m.index + m[0].length]);
  }
  return spans;
}

/** 单调区间游标：按递增偏移查询，只前进不回退；每个 pass 各自新建，状态不共享。 */
function createRefSpanCursor(text: string): (start: number, end: number) => boolean {
  const spans = existingRefSpans(text);
  let i = 0;
  return (start, end) => {
    while (i < spans.length && spans[i]![1] <= start) i++;
    const span = spans[i];
    return span !== undefined && span[0] < end;
  };
}

const PROVIDER_ANCHORED = PROVIDER_PREFIXES.map((p) => ({ re: new RegExp(`^(?:${p.source})$`), hint: p.hint }));
const KV_KEY_RE = /([A-Za-z0-9_\-]+)["']?\s*[=:]\s*["']?$/;

function describeHit(match: string, captured: string | undefined): ShapeHit {
  if (captured !== undefined) {
    const key = KV_KEY_RE.exec(match.slice(0, match.length - captured.length))?.[1];
    return { value: captured, kind: "kv", key };
  }
  if (match.startsWith("-----BEGIN")) return { value: match, kind: "pem" };
  const provider = PROVIDER_ANCHORED.find((p) => p.re.test(match));
  if (provider) return { value: match, kind: "provider", hint: provider.hint };
  return { value: match, kind: "jwt" };
}

export function maskShapes(
  text: string,
  adopt?: ShapeAdopter,
  opts: { strict?: boolean } = {},
): ScrubResult & { adopted: string[] } {
  const adopted: string[] = [];
  const adoptedSet = new Set<string>();
  let hits = 0;
  /** Replace `target` inside `match` with a ref, adopting it when an adopter is present. */
  const mask = (match: string, target: string, hit: ShapeHit): string => {
    hits++;
    let token = GENERIC;
    if (adopt) {
      const name = adopt(hit);
      if (name !== undefined) {
        token = `{{sec:${name}}}`;
        if (!adoptedSet.has(target)) {
          adoptedSet.add(target);
          adopted.push(target);
        }
      }
    }
    const at = match.lastIndexOf(target);
    return match.slice(0, at) + token + match.slice(at + target.length);
  };
  /** One pass. Spans are recomputed because the previous pass changed the text. */
  const pass = (input: string, re: RegExp, on: (match: string, groups: Array<string | undefined>) => string): string => {
    const overlapsRef = createRefSpanCursor(input);
    return input.replace(re, (match: string, ...rest: unknown[]) => {
      const offsetAt = rest.findIndex((r) => typeof r === "number");
      const offset = rest[offsetAt] as number;
      if (overlapsRef(offset, offset + match.length)) return match;
      return on(match, rest.slice(0, offsetAt) as Array<string | undefined>);
    });
  };

  let out = pass(text, SHAPE_RE, (match) => {
    if (match.startsWith("-----BEGIN")) return mask(match, match, describeHit(match, undefined));
    if (match.startsWith("eyJ")) return isPlausibleJwt(match) ? mask(match, match, describeHit(match, undefined)) : match;
    return isPlausibleProviderToken(match) ? mask(match, match, describeHit(match, undefined)) : match;
  });
  out = pass(out, AUTH_HEADER_RE, (match, [value]) =>
    value && looksRandom(value) ? mask(match, value, { value, kind: "kv", key: "auth_token" }) : match,
  );
  out = pass(out, URL_PASSWORD_RE, (match, [user, password]) =>
    password && isPlausibleUrlPassword(password, user) ? mask(match, password, { value: password, kind: "kv", key: "url_password" }) : match,
  );
  if (opts.strict) {
    out = pass(out, STRICT_KV_RE, (match, [captured]) => {
      if (!captured || captured.length < MIN_SCRUBABLE_LENGTH || isDigestShaped(captured)) return match;
      if (!matchesProviderFormat(captured) && (hasSecretReferencePrefix(captured) || isPlaceholderValue(captured))) return match;
      return mask(match, captured, describeHit(match, captured));
    });
  }
  return { text: out, hits, adopted };
}

type EnvLineLevel = "whole" | "config";

function envLineLevel(mode: EnvLineMode, file: string | undefined): EnvLineLevel | undefined {
  if (mode === "whole" || (file && isSensitiveFilePath(file))) return "whole";
  if (mode === "config" || (file && isConfigFilePath(file))) return "config";
  return undefined;
}

/** 线性去掉 `=== path ===` 头尾的 `===` 与空白，避免尾部正则在大段空白上回溯。 */
function sectionHeaderText(text: string, start: number): string {
  const end = text.indexOf("\n", start);
  const raw = text.slice(start + 4, end < 0 ? undefined : end);
  let header = raw.trimEnd();
  if (header.endsWith("===")) header = header.slice(0, -3).trimEnd();
  return header.trim();
}

/**
 * `=== path ===` 分段扫描器：随行偏移单调前进，缓存下一分段位置与当前段分类，
 * 不在每行重新检索余下文本；调用方每行按递增偏移查询。
 */
function createEnvSectionScanner(text: string, mode: EnvLineMode): (offset: number) => EnvLineLevel | undefined {
  const fallbackLevel = envLineLevel(mode, undefined);
  const levelFor = (start: number): EnvLineLevel | undefined => envLineLevel(mode, sectionHeaderText(text, start));
  let currentStart = text.startsWith("=== ") ? 0 : -1;
  let currentLevel = currentStart === 0 ? levelFor(0) : fallbackLevel;
  let nextHeader = text.indexOf("\n=== ");
  return (offset: number): EnvLineLevel | undefined => {
    while (nextHeader !== -1 && nextHeader <= offset) {
      currentStart = nextHeader + 1;
      currentLevel = levelFor(currentStart);
      nextHeader = text.indexOf("\n=== ", nextHeader + 1);
    }
    return currentStart >= 0 && currentStart < offset ? currentLevel : fallbackLevel;
  };
}

/**
 * Key-name masking, for credential files only. Here the name is real evidence: a value under
 * `DB_PASSWORD` in `.env` is the password however it looks. In source code the same rule
 * rewrites `token: session.accessToken`, which is why it never runs there.
 */
export function maskEnvLines(
  text: string,
  mode: EnvLineMode,
  adopt?: ShapeAdopter,
): ScrubResult & { adopted: string[] } {
  const adopted: string[] = [];
  const adoptedSet = new Set<string>();
  let hits = 0;
  const overlapsRef = createRefSpanCursor(text);
  // 大段无文件头的输出只在首次需要分段时建扫描器并逐段前进。
  let sectionLevelAt: ((offset: number) => EnvLineLevel | undefined) | undefined;
  const out = text.replace(ENV_LINE_RE, (line, lead: string, key: string, name: string, value: string, tail: string, offset: number) => {
    // whole 模式无需查文件；其余模式行内路径优先于 `=== path ===` 分段头。
    let level: EnvLineLevel | undefined;
    if (mode === "whole") {
      level = "whole";
    } else {
      const inlineFile = /^(.+?):\d+[:-]/.exec(lead)?.[1];
      if (inlineFile !== undefined) {
        level = envLineLevel(mode, inlineFile);
      } else {
        if (!sectionLevelAt) sectionLevelAt = createEnvSectionScanner(text, mode);
        level = sectionLevelAt(offset);
      }
    }
    if (!level || !looksLikeEnvSecretName(name)) return line;
    if (level === "config" && !isSecretAssignment(name, value)) return line;
    if (overlapsRef(offset, offset + line.length)) return line;
    if (value.length < MIN_SCRUBABLE_LENGTH || isPlaceholderValue(value) || looksLikeSecretReference(value) || hasExampleMarker(value)) return line;
    hits++;
    let token = GENERIC;
    const adoptedName = adopt?.({ value, kind: "kv", key: name });
    if (adoptedName !== undefined) {
      token = `{{sec:${adoptedName}}}`;
      if (!adoptedSet.has(value)) {
        adoptedSet.add(value);
        adopted.push(value);
      }
    }
    return `${lead}${key}${token}${tail}`;
  });
  return { text: out, hits, adopted };
}

/** Should this tool call's output get key-name masking, and how much of it? */
export function envLineMode(toolName: string, input: Record<string, unknown> | undefined): EnvLineMode | undefined {
  const classify = (p: string): EnvLineMode | undefined => (isSensitiveFilePath(p) ? "whole" : isConfigFilePath(p) ? "config" : undefined);
  const path = typeof input?.path === "string" ? input.path : "";
  // 读写与编辑工具的输出（含 write 的 Hashline 自动预览、edit/replace 的锚点行）按目标
  // 文件路径判定；凭据文件整行按键名脱敏，配置文件还要判断值。
  if (
    toolName === "read" || toolName === "write" || toolName === "edit" ||
    toolName === "outline" || toolName === "replace" || toolName === "replace_match" ||
    toolName === "insert" || toolName === "copy" || toolName === "move" || toolName === "undo_last_change"
  ) return classify(path);
  if (toolName === "grep" || toolName === "grep_ff" || toolName === "multi_grep_ff") return classify(path) ?? "prefixed";
  if (toolName !== "bash") return undefined;
  const command = typeof input?.command === "string" ? input.command : "";
  if (/(?:^|[;&|]\s*)(?:printenv|env|export -p|set)\s*(?:$|[;&|])/m.test(command)) return "whole";
  const modes = command.split(/[\s;&|<>"'=]+/).filter(Boolean).map(classify);
  return modes.includes("whole") ? "whole" : modes.includes("config") ? "config" : "prefixed";
}

export function scrubText(text: string, vault: SecretProvider, opts: ScrubOptions = {}): ScrubResult {
  if (!text) return { text, hits: 0 };
  let cacheVersion: object | undefined;
  let cacheKey: string | undefined;
  let cacheBucket: Map<string, true> | undefined;
  if (text.length >= CLEAN_CACHE_MIN_LENGTH) {
    const version = vault.scrubCacheKey?.();
    if (version) {
      cacheVersion = version;
      cacheKey = cleanCacheDigest(text, opts);
      cacheBucket = cleanCache.get(version);
      if (cacheBucket?.has(cacheKey)) {
        // LRU：命中后移到队尾，容量淘汰只丢最久未用的条目。
        cacheBucket.delete(cacheKey);
        cacheBucket.set(cacheKey, true);
        return { text, hits: 0 };
      }
    }
  }
  let out = text;
  let hits = 0;

  // Name-exact pass first: a vault value masks to its own ref so the model can reuse it.
  // Shares maskForms with maskValues (Req 9/10/12/13) so the two passes cannot drift
  // apart — one buffer, one dedup, one application loop.
  const tokenFor = (value: string): string => {
    const name = vault.findByValue(value)?.name;
    return name ? `{{sec:${name}}}` : GENERIC;
  };
  const r = maskForms(out, vaultForms(vault, tokenFor));
  if (r.hits) {
    out = r.text;
    hits += r.hits;
  }

  if (opts.shapes !== false) {
    const shapes = maskShapes(out, opts.adopt, { strict: opts.strict });
    if (opts.envLines) {
      const env = maskEnvLines(shapes.text, opts.envLines, opts.adopt);
      shapes.text = env.text;
      shapes.hits += env.hits;
      const seenAdopted = new Set(shapes.adopted);
      for (const value of env.adopted) {
        if (seenAdopted.has(value)) continue;
        seenAdopted.add(value);
        shapes.adopted.push(value);
      }
    }
    if (shapes.hits) {
      out = shapes.text;
      hits += shapes.hits;
    }
    // A value adopted just now may ALSO appear where no shape fires: `TOKEN=abc…` on one
    // line and a bare `abc…` (or its base64) on the next. The shape pass only masked the
    // first. A second value pass over the newly vaulted values covers the rest, which the
    // generic marker never could, because it had no value to search for.
    if (shapes.adopted.length) {
      const again = maskForms(out, collectForms(shapes.adopted, tokenFor));
      out = again.text;
      hits += again.hits;
    }
  }
  if (hits === 0 && cacheVersion && cacheKey) {
    if (!cacheBucket) {
      cacheBucket = new Map();
      cleanCache.set(cacheVersion, cacheBucket);
    }
    cacheBucket.set(cacheKey, true);
    if (cacheBucket.size > CLEAN_CACHE_LIMIT) {
      const oldest = cacheBucket.keys().next().value;
      if (oldest !== undefined) cacheBucket.delete(oldest);
    }
  }
  return { text: out, hits };
}

/**
 * Values this walk must not treat as containers, because rebuilding them is LOSSY.
 *
 * The walk shallow-clones every container to avoid mutating the caller's graph. That is
 * safe for plain objects and arrays and catastrophic for everything else: spreading a
 * Buffer or a Uint8Array yields `{0:.., 1:..}`, and a Date yields `{}` — silent
 * corruption of data pi-secret has no business rewriting, on the same path that must
 * never produce an invalid request. Found while auditing for exactly that class of bug.
 *
 * Class instances that are NOT listed here are still walked and still cloned, because
 * their enumerable string properties are what a JSON payload carries — leaving them
 * alone would let a secret ride out inside one, which is the failure this project
 * exists to prevent.
 */
function isOpaque(n: unknown): boolean {
  return (
    ArrayBuffer.isView(n) ||
    n instanceof ArrayBuffer ||
    n instanceof Date ||
    n instanceof RegExp ||
    n instanceof Map ||
    n instanceof Set
  );
}

/**
 * Is this string leaf a BINARY PAYLOAD rather than text pi-secret may rewrite?
 *
 * Rewriting a payload is not "over-masking" — it is CORRUPTION, and the corruption is
 * what breaks the workflow. Measured 2026-10-10: reading a PNG made maskShapes match
 * the AWS access-key rule (case-insensitively, `AkIA8BxxiyzGikq3xhqm`) inside the
 * base64, so the tool result carried 4 substituted spans. The base64 no longer
 * decoded (272079 bytes instead of 272106) and the very next provider request came
 * back `400 invalid_request`. Four masked "secrets" and a dead turn.
 *
 * pi cannot redact pixels — this layer has no OCR and inventing one would be a
 * different product. So the only correct behaviour is to pass the payload through
 * byte-identical and say so out loud (the caller notifies), rather than to pretend
 * it masked one.
 *
 * Three rules, because none of them alone is enough:
 *  - STRUCTURAL (block): a `data` field whose block declares a non-text `mimeType`, or a
 *    `type` of image/audio. That is exactly the shape pi's read tool emits
 *    (`{type:"image", data, mimeType, note}`), and the `note` beside it is still
 *    prose, so it keeps being scrubbed.
 *  - STRUCTURAL (wire): a data URL that declares a non-text type. openai-completions and
 *    openai-responses put an image in `image_url.url` (or a bare `image_url`) as
 *    `data:image/jpeg;base64,…` — no `data` key, no `mimeType` sibling — so the block rule
 *    above cannot see it and the content rule below cannot either, because the prefix
 *    breaks the run. Measured 2026-11-08: three AWS-key shapes inside one 238 KB
 *    screenshot, 12 characters substituted, and every request carrying that image came
 *    back `400 … Invalid base64 data`. The session file stayed clean (the damage happens
 *    on the way out), so retrying the same image failed identically.
 *  - CONTENT: an unbroken base64 run long enough that no prose can be, measured on the
 *    payload after any `data:…;base64,` prefix. The bound is 2048 characters because the
 *    shortest thing this must catch in practice is a small screenshot's payload, and the
 *    longest thing that must NOT be exempted is an ordinary token — a 20-character AWS
 *    key is masked, as the test pins.
 */
const BINARY_PAYLOAD_MIN = 2048;
const BASE64_RUN = /^[A-Za-z0-9+/_-]+={0,2}$/;
/**
 * `data:<mime>;…;base64,<payload>`. Group 1 is the declared mime type, empty when the data
 * URL omits one; the payload starts after the first `,`.
 */
const DATA_URL_RE = /^data:([^;,]*)[^,]*;base64,/i;

function isBinaryPayload(parent: Record<string, unknown> | unknown[], key: string, value: string): boolean {
  if (key === "data" && !Array.isArray(parent)) {
    const mime = parent.mimeType;
    if (typeof mime === "string" && mime !== "" && !/^text\//i.test(mime)) return true;
    const type = parent.type;
    if (typeof type === "string" && /^(?:image|audio|video)$/i.test(type)) return true;
  }
  // STRUCTURAL, wire form: a data URL that declares a non-text payload carries the same
  // evidence as the block's `mimeType` above, so it is exempt at any size. A `text/…` (or
  // mime-less) data URL falls through and is judged by its payload below.
  const dataUrl = DATA_URL_RE.exec(value);
  const dataMime = (dataUrl?.[1] ?? "").toLowerCase();
  if (dataMime !== "" && !/^text\//.test(dataMime)) return true;
  // CONTENT, measured on the payload only: the `data:…;base64,` prefix must not hide a long
  // run from the test, or the whole data URL is rewritten as prose.
  const payload = dataUrl ? value.slice(value.indexOf(",") + 1) : value;
  if (payload.length < BINARY_PAYLOAD_MIN) return false;
  if (payload.length % 4 === 1) return false;
  return BASE64_RUN.test(payload);
}

/**
 * One iterative deep-walk shared by scrubDeep and redactAllText.
 *
 * EXPLICIT STACK, NOT RECURSION, and that is load-bearing rather than stylistic. The
 * recursive version died at ~5000 levels with `RangeError: Maximum call stack size
 * exceeded` (measured, not theoretical — a model can emit a tool-call argument nested
 * that deep). A throw inside a pi extension handler is NOT a crash: every one of
 * `emitContext` and `emitBeforeProviderRequest` wraps each handler in try/catch,
 * calls `emitError`, and returns the value it held BEFORE the failing handler ran. So
 * the stack overflow was scrubbing being silently skipped on exactly the surface this
 * design forbids from failing open — the bytes handed to the provider. An
 * unbounded-depth walk turns that class of bug from "impossible" into "reachable".
 *
 * 写时复制：只在某条路径上的字符串真的被改写时才拷贝对应容器，没命中时返回原对象；
 * 非字符串叶子与键顺序保持不变。
 */
type WalkContainer = Record<string, unknown> | unknown[];

interface WalkFrame {
  src: WalkContainer;
  dst: WalkContainer;
  cloned: boolean;
  keys: string[] | null;
  length: number;
  i: number;
  envLines: EnvLineMode | undefined;
  parent: WalkFrame | null;
  key: string | number | null;
}

function isWalkContainer(n: unknown): n is WalkContainer {
  return !isOpaque(n) && (Array.isArray(n) || (n !== null && typeof n === "object"));
}

function cloneContainer(n: WalkContainer): WalkContainer {
  return Array.isArray(n) ? n.slice() : { ...(n as Record<string, unknown>) };
}

function readWalkChild(n: WalkContainer, key: string | number): unknown {
  return Array.isArray(n) ? n[key as number] : (n as Record<string, unknown>)[key as string];
}

function writeWalkChild(n: WalkContainer, key: string | number, value: unknown): void {
  if (Array.isArray(n)) n[key as number] = value;
  else (n as Record<string, unknown>)[key as string] = value;
}

/**
 * 结构化结果里的文件行没有 `path:12:` 前缀，不能靠字符串自身判断是否来自 `.env`
 * 或配置文件。按所在对象的 `path` 字段推导按键名脱敏的模式；推导不出时沿用父级/基础模式。
 */
function structuredEnvLines(
  node: WalkContainer,
  inherited: EnvLineMode | undefined,
  pathAware: boolean,
): EnvLineMode | undefined {
  if (!pathAware || Array.isArray(node)) return inherited;
  const path = (node as Record<string, unknown>).path;
  if (typeof path !== "string" || !path) return inherited;
  return envLineMode("read", { path }) ?? inherited;
}

/**
 * One iterative deep-walk shared by scrubDeep and redactAllText.
 *
 * EXPLICIT STACK, NOT RECURSION, and that is load-bearing rather than stylistic. The
 * recursive version died at ~5000 levels with `RangeError: Maximum call stack size
 * exceeded` (measured, not theoretical — a model can emit a tool-call argument nested
 * that deep). A throw inside a pi extension handler is NOT a crash: every one of
 * `emitContext` and `emitBeforeProviderRequest` wraps each handler in try/catch,
 * calls `emitError`, and returns the value it held BEFORE the failing handler ran. So
 * the stack overflow was scrubbing being silently skipped on exactly the surface this
 * design forbids from failing open — the bytes handed to the provider. An
 * unbounded-depth walk turns that class of bug from "impossible" into "reachable".
 *
 * 写时复制：只有某个字符串真的被改写时才浅拷贝其所在容器及祖先容器；没有命中时直接返回
 * 原对象引用，不再为整段长上下文分配一份等大的副本。非字符串叶子与键顺序保持不变。
 */
function walkDeep<T>(
  value: T,
  onString: (s: string, envLines: EnvLineMode | undefined) => string,
  onHit?: () => void,
  preserveKeys?: ReadonlySet<string>,
  onSkipBinary?: () => void,
  pathAwareEnv = false,
  initialEnvLines?: EnvLineMode,
): T {
  if (!isWalkContainer(value)) {
    if (typeof value === "string") return onString(value, initialEnvLines) as T;
    return value;
  }

  const makeFrame = (
    src: WalkContainer,
    parent: WalkFrame | null,
    key: string | number | null,
    inherited: EnvLineMode | undefined,
  ): WalkFrame => ({
    src,
    dst: src,
    cloned: false,
    keys: Array.isArray(src) ? null : Object.keys(src),
    length: Array.isArray(src) ? src.length : 0,
    i: 0,
    envLines: structuredEnvLines(src, inherited, pathAwareEnv),
    parent,
    key,
  });
  const ensureClone = (frame: WalkFrame): void => {
    if (frame.cloned) return;
    frame.dst = cloneContainer(frame.src);
    frame.cloned = true;
  };

  const root = makeFrame(value, null, null, initialEnvLines);
  const stack: WalkFrame[] = [root];
  while (stack.length) {
    const frame = stack[stack.length - 1]!;
    let key: string | number | undefined;
    if (frame.keys === null) {
      if (frame.i < frame.length) key = frame.i++;
    } else if (frame.i < frame.keys.length) {
      key = frame.keys[frame.i++]!;
    }
    if (key === undefined) {
      stack.pop();
      if (frame.parent && frame.cloned) {
        ensureClone(frame.parent);
        writeWalkChild(frame.parent.dst, frame.key!, frame.dst);
      }
      continue;
    }
    if (preserveKeys?.has(String(key))) continue;
    const child = readWalkChild(frame.src, key);
    if (typeof child === "string") {
      // A payload is not text. Rewriting one corrupts it (see isBinaryPayload), so it
      // is skipped entirely — both passes, fail-closed included — and counted, because
      // silence here would read as "pi-secret checked and found nothing".
      if (isBinaryPayload(frame.src, String(key), child)) {
        onSkipBinary?.();
        continue;
      }
      const next = onString(child, frame.envLines);
      if (next !== child) {
        ensureClone(frame);
        writeWalkChild(frame.dst, key, next);
      }
    } else if (isWalkContainer(child)) {
      stack.push(makeFrame(child, frame, key, frame.envLines));
    }
    // Non-string, non-container leaves are already carried over by the frame's source;
    // nothing to visit.
  }
  onHit?.();
  return root.cloned ? (root.dst as T) : value;
}

interface ScrubPassResult<T> {
  value: T;
  hits: number;
  skippedBinary: number;
}

interface AdoptedValue {
  value: string;
  name: string;
}

const MAX_ADOPTION_ROUNDS = 4;

function scrubProviderWithAdopted(vault: SecretProvider, adopted: AdoptedValue[]): SecretProvider {
  const extras = adopted.filter((entry) => !vault.findByValue(entry.value));
  if (extras.length === 0) return vault;
  const version = {};
  const names = new Map(extras.map((entry) => [entry.value, entry.name]));
  return {
    values: () => [...vault.values(), ...extras.map((entry) => entry.value)],
    findByValue: (value) =>
      vault.findByValue(value) ?? (names.has(value) ? { name: names.get(value)! } : undefined),
    scrubCacheKey: () => version,
  };
}

function scrubPass<T>(
  value: T,
  vault: SecretProvider,
  opts: ScrubOptions | undefined,
  pathAwareEnv: boolean,
): ScrubPassResult<T> {
  let hits = 0;
  let skippedBinary = 0;
  const baseOpts = opts ?? {};
  const optionCache = new Map<EnvLineMode | undefined, ScrubOptions>();
  const optionsFor = (envLines: EnvLineMode | undefined): ScrubOptions => {
    if (envLines === baseOpts.envLines) return baseOpts;
    const cached = optionCache.get(envLines);
    if (cached) return cached;
    const next: ScrubOptions = { ...baseOpts, envLines };
    optionCache.set(envLines, next);
    return next;
  };
  const scrubbed = walkDeep(
    value,
    (s, envLines) => {
      const r = scrubText(s, vault, optionsFor(envLines));
      hits += r.hits;
      return r.text;
    },
    undefined,
    baseOpts.preserveKeys,
    () => {
      skippedBinary++;
    },
    pathAwareEnv,
    baseOpts.envLines,
  );
  return { value: scrubbed, hits, skippedBinary };
}

const preWrappedAdopters = new WeakSet<ShapeAdopter>();

/**
 * 采用新凭据后统一跑多轮：如果前面的字段先被处理，它里面可能藏着后面才发现的凭据的
 * 编码形式（base64/hex/截断窗口），单趟扫描会按字段顺序漏检。只要本轮有新的采用值或
 * 保管库版本变化，就用完整后的值集重扫同一批原始输入；用最终一轮的计数，避免二进制
 * 跳过被重复统计。若多轮仍不稳定则抛错，交给上层的失败关闭兜底。
 *
 * 工具结果把 content/details/structuredContent 放进同一次 run 里，共用这里的采用状态与
 * 提供者；已经包装过的 adopt 登记在 preWrappedAdopters，内层 scrubDeep 看到后只跑单趟，
 * 不会重复嵌套开轮。
 */
export function scrubRounds<T>(
  vault: SecretProvider,
  opts: ScrubOptions | undefined,
  run: (provider: SecretProvider, passOpts: ScrubOptions) => T,
): T {
  if (!opts || !opts.adopt || preWrappedAdopters.has(opts.adopt)) {
    return run(vault, opts ?? {});
  }
  const adoptCallback = opts.adopt;
  const adopted: AdoptedValue[] = [];
  const seen = new Set<string>();
  const adopt: ShapeAdopter = (hit) => {
    const name = adoptCallback(hit);
    if (name !== undefined && !seen.has(hit.value)) {
      seen.add(hit.value);
      adopted.push({ value: hit.value, name });
    }
    return name;
  };
  preWrappedAdopters.add(adopt);
  const wrappedOpts: ScrubOptions = { ...opts, adopt };
  let provider: SecretProvider = vault;
  for (let round = 0; round < MAX_ADOPTION_ROUNDS; round++) {
    const versionBefore = vault.scrubCacheKey?.();
    const adoptedBefore = adopted.length;
    const result = run(provider, wrappedOpts);
    const versionChanged = vault.scrubCacheKey?.() !== versionBefore;
    if (adopted.length === adoptedBefore && !versionChanged) return result;
    provider = scrubProviderWithAdopted(vault, adopted);
  }
  throw new Error("pi-secret: secret adoption did not stabilize");
}

function scrubWithAdoption<T>(
  value: T,
  vault: SecretProvider,
  opts: ScrubOptions | undefined,
  pathAwareEnv: boolean,
): ScrubPassResult<T> {
  if (!opts || !opts.adopt || preWrappedAdopters.has(opts.adopt)) {
    return scrubPass(value, vault, opts, pathAwareEnv);
  }
  return scrubRounds(vault, opts, (provider, passOpts) => scrubPass(value, provider, passOpts, pathAwareEnv));
}

export function scrubDeep<T>(
  value: T,
  vault: SecretProvider,
  opts?: ScrubOptions,
): { value: T; hits: number; skippedBinary: number } {
  return scrubWithAdoption(value, vault, opts, false);
}

/**
 * 与 scrubDeep 相同，但会按结构化结果对象上的 `path` 推导逐文件的按键名脱敏模式，
 * 让 grep/read 结果里的行即使没有 `path:line:` 前缀也按所属文件（如 `.env`）处理。
 */
export function scrubStructuredContent<T>(
  value: T,
  vault: SecretProvider,
  opts?: ScrubOptions,
): { value: T; hits: number; skippedBinary: number } {
  return scrubWithAdoption(value, vault, opts, true);
}

/**
 * The keys a redaction must NOT touch, because the provider validates them.
 *
 * Fail-closed used to replace every string in the payload. That is correct for prose and
 * fatal for structure: `role: "user"` becomes `role: "{{sec:redacted}}"` and the request
 * is rejected — so the one time the fallback fires it converts a redaction into a 400,
 * which is precisely the workflow break this project refuses to cause. These fields are
 * enums and identifiers, never prose, so nothing is lost by leaving them alone.
 */
const STRUCTURAL_KEYS: ReadonlySet<string> = new Set([
  "role",
  "type",
  "mimeType",
  "name",
  "id",
  "toolCallId",
  "tool_call_id",
  "index",
  "status",
  "model",
  "api",
  "provider",
  "stopReason",
  "finish_reason",
]);

/**
 * Redact one string, keeping any JSON inside it parseable.
 *
 * A tool call's `arguments` can travel as a JSON *string*, and a bare marker in that
 * position is not valid JSON — another 400 from the last-resort path. Parsing and
 * re-serialising with the leaves redacted keeps the field usable and loses no
 * protection: the secret was inside a string leaf either way.
 */
function redactStringKeepingJson(s: string): string {
  const t = s.trimStart();
  if (t.startsWith("{") || t.startsWith("[")) {
    try {
      return JSON.stringify(walkDeep(JSON.parse(s) as unknown, () => GENERIC));
    } catch {
      // Not JSON after all; fall through to the plain marker.
    }
  }
  return GENERIC;
}

/**
 * The fail-closed fallback (spec §11): replace every string leaf with the redaction
 * marker, using the same unbounded-depth walk so it cannot itself throw. Used when
 * scrubDeep raises — over-redacting costs the model some context, under-redacting
 * costs the user the credential, so the bias is deliberate and one-directional.
 *
 * Bounded by the two rules above: binary payloads pass through (rewriting them would
 * corrupt the image) and the provider's structural fields are preserved (rewriting them
 * would reject the request). Prose — the only place a secret can actually hide — is
 * still redacted wholesale.
 */
export function redactAllText<T>(value: T): T {
  return walkDeep(value, redactStringKeepingJson, undefined, STRUCTURAL_KEYS);
}
