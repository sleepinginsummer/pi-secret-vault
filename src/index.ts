import { envLineMode } from "./scrub.ts";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { dropSessionVault, sessionScope, vaultForSession, type Vault } from "./vault.ts";
import {
  captureFromText,
  findGuesses,
  injectToolCall,
  registerTransferGuard,
  scrubDeepFailClosed,
  scrubOutputSnapshot,
  recordReadOrigins,
  scrubToolResult,
  vaultAdopter,
  type CaptureScope,
} from "./glue.ts";
import { bashIsOwnedByPiSecret, registerSecureBash } from "./tools/bash.ts";
import { createSecListTool } from "./tools/sec-list.ts";
import { createSecRequestTool } from "./tools/sec-request.ts";
import { createSecRemarkTool } from "./tools/sec-remark.ts";
import { bashRedirectWarning } from "./redirect.ts";
import { createSecAutocompleteProvider } from "./autocomplete.ts";
import { RECEIPT_TYPE, buildReceiptComponent, type Receipt, type ReceiptItem } from "./receipt.ts";
import { fingerprint } from "./refs.ts";
import { isEnabled, isDeclined, declineValue, resetSessionState, forgetSessionState } from "./state.ts";
import { registerCommands } from "./commands.ts";
import { registerSecretConsumers } from "./consumers.ts";
import { withPiSecretPrompt } from "./prompt.ts";
import { syncVault } from "./persist.ts";

export const VERSION = "0.5.0";

/**
 * "Session" means one session FILE (spec §7). Keying the vault by it is what makes
 * `/reload` survive — pi re-evaluates this module on reload, so ordinary module
 * state is destroyed — while `/new`, `/fork` and `/resume` land on a different key
 * and therefore a different vault.
 */
// 会话作用域 helper 已移到 vault.ts（sessionScope），命令和工具共用同一实现。

/**
 * 从 ctx 取会话 vault；不再使用全局 activeVault，避免同 cwd 多个会话互相覆盖活动会话。
 * 同步问题按会话记录，每个会话各自提示一次。
 */
const lastSyncProblems = new Map<string, string | undefined>();
function vault(ctx: ExtensionContext): Vault {
  const scope = sessionScope(ctx);
  const v = vaultForSession(scope);
  const problem = syncVault(v);
  // Told once per distinct problem: this runs in every hook.
  if (problem && problem !== lastSyncProblems.get(scope) && ctx.hasUI) {
    try {
      ctx.ui.notify(problem, "error");
    } catch {
      /* a notice is not worth failing the hook over */
    }
  }
  lastSyncProblems.set(scope, problem);
  return v;
}

/** 当前扩展上下文所属会话的开关状态。 */
function enabledFor(ctx: ExtensionContext): boolean {
  return isEnabled(sessionScope(ctx));
}

/** 极端兜底：会话身份缺失时绝不能抛给 SDK 后继续出站；由各钩子显式失败关闭。 */
function hasSessionScope(ctx: ExtensionContext): boolean {
  try {
    sessionScope(ctx);
    return true;
  } catch {
    return false;
  }
}

/** 工具 execute 的 ctx 来自当前会话；测试/旧宿主缺 sessionManager 时退回注册时的 ctx。 */
function vaultFromToolCtx(fallback: ExtensionContext, ctx?: ExtensionContext): Vault {
  return vault(ctx?.sessionManager ? ctx : fallback);
}
/**
 * The receipt is for auditability, not correctness: if it cannot be written the
 * capture is still valid, so a throwing appendEntry must never cost the user their
 * (already vaulted) secret or abort the turn.
 */
function appendReceipt(pi: ExtensionAPI, captured: ReceiptItem[]): void {
  try {
    pi.appendEntry(RECEIPT_TYPE, { captured } satisfies Receipt);
  } catch {
    /* best-effort: the capture already happened and the vault already holds it */
  }
}

function strictEnabled(pi: ExtensionAPI): boolean {
  try {
    return pi.getFlag("sec-strict") === true;
  } catch {
    return false;
  }
}

function fileReadsEnabled(pi: ExtensionAPI): boolean {
  try {
    return Boolean(pi.getFlag("sec-file-reads"));
  } catch {
    return false;
  }
}

/**
 * Among extensions the FIRST registration of a tool name wins, so another loaded
 * extension can take `bash` from us silently: refs would then reach the child as
 * literal `{{sec:…}}` text with no error from pi at all. That is worth saying out
 * loud, once per session, but never at the cost of failing session start.
 */
/**
 * Tracks whether pi's provider-level payload hook actually ran. See the `turn_end`
 * handler for why this is measured rather than assumed.
 */
// provider hook 观测状态随扩展实例（每个会话一份）隔离，不放在模块级。
function ownsBash(pi: ExtensionAPI): boolean {
  try {
    return bashIsOwnedByPiSecret(pi);
  } catch {
    return true;
  }
}

/**
 * The shape-only candidates, as one question a person can answer.
 *
 * Every field is a REASON we think this is a secret and nothing that says it is: no
 * keyword, no provider format, just length and character distribution. Showing that
 * plainly is the point — the alternative is what a receipt said on 2026-10-09,
 * `sec:secret · len 21`, which gave the reader no way to tell a guess from a fact.
 */
function guessSummary(guesses: Array<{ value: string; evidence?: string }>): string {
  const lines = guesses.map((g, i) => {
    const parts = [`len ${g.value.length}`, `sha ${fingerprint(g.value)}`, g.evidence ?? ""];
    return `  ${i + 1}. ${parts.filter(Boolean).join(" · ")}`;
  });
  return [
    "possible secret, but nothing but its shape says so",
    "",
    ...lines,
    "",
    "Capture? yes = replace with a secret reference. no = send your text unchanged.",
    "Declining remembers this value: it will not ask again this session.",
  ].join("\n");
}

/**
 * The capture policy on the input path.
 *
 * A capture backed by evidence — a provider prefix, a keyword, a flag, a Chinese password
 * word — is applied without asking, exactly as before. A capture backed only by shape is
 * ASKED about first, because rewriting someone's sentence on a guess is the one failure
 * that is both silent and unrecoverable: the rewrite happens before the message is
 * persisted, so the original text is gone from the session file afterwards.
 *
 * Where asking is impossible — `pi --print`, an RPC client with no dialogs, or the flag
 * turned off — the guess is DROPPED rather than applied. Dropping is the safe direction
 * for automation: the value reaches the endpoint unmasked, which is a false negative
 * someone can see in the request, while an unattended false positive silently rewrites
 * work the user can no longer reconstruct.
 */
async function decideScope(
  text: string,
  ctx: ExtensionContext,
  confirmGuesses: boolean,
): Promise<{ scope: CaptureScope; leftAlone: number }> {
  const scope = sessionScope(ctx);
  const pending = findGuesses(text).filter((c) => !isDeclined(c.value, scope));
  if (!pending.length) return { scope: "all", leftAlone: 0 };
  // Flag off is the user opting OUT of the gate, which restores the old behaviour of
  // applying every guess. It is NOT the same as having no way to ask: see below.
  if (!confirmGuesses) return { scope: "all", leftAlone: 0 };
  // No dialog-capable UI (pi --print, an RPC client): there is nobody to answer the
  // question, so the guess is DROPPED rather than applied unattended. The value reaches
  // the endpoint unmasked, which is a false negative visible in the request, while an
  // unattended false positive silently rewrites work the user cannot reconstruct.
  if (!ctx.hasUI) return { scope: "evidenced", leftAlone: pending.length };
  const approved = await ctx.ui.confirm("pi-secret: capture a possible secret?", guessSummary(pending));
  if (approved) return { scope: "all", leftAlone: 0 };
  for (const g of pending) declineValue(g.value, scope);
  return { scope: "evidenced", leftAlone: pending.length };
}

/**
 * The adopter for the hooks that see the whole conversation (`context`, the provider
 * payload). Whatever first lands in the vault from there is announced by name, same as
 * from tool_result: an adopted credential is the one entry nobody typed. A repeat is
 * silent, because the adopter reports only names that are new.
 */
function announcingAdopter(v: Vault, ctx: ExtensionContext) {
  return vaultAdopter(v, (name) => {
    if (!ctx.hasUI) return;
    try {
      ctx.ui.notify(`pi-secret: stored sec:${name} from the conversation for this session`, "info");
      ctx.ui.setStatus("pi-secret", `sec: ${v.size()} active`);
    } catch {
      /* a notice is not worth failing the request over */
    }
  });
}

export default function piSecret(pi: ExtensionAPI): void {
  // 工厂只注册一次：Hashline copy/move 提交前通过同会话事件问答拿到只读检测回调。
  registerTransferGuard(pi.events);
  // 每个扩展实例（对应一个会话）各自的 provider hook 观测状态。
  let providerHookFired = false;
  let providerHookWarned = false;
  /**
   * DEFAULT TRUE, which inverts the original design.
   *
   * It shipped as opt-in because masking a credential file's contents was assumed to
   * break the edit round-trip: the model reads `~/.aws/credentials`, gets masked shapes,
   * and can no longer write the file back faithfully. That reasoning was right about the
   * cost and wrong about its size, because of something the original analysis missed:
   * shape masking already applied to EVERY other source of file content. Only
   * `read`/`grep`/`find`/`ls` were excluded, and `cat ~/.aws/credentials` through bash
   * was masked all along. So the flag was closing one side door while leaving the front
   * one open by default — and spec §13.3 called that front door the largest hole in the
   * design.
   *
   * Turning it OFF is still meaningful and is now the escape hatch rather than the
   * default: a user who needs to round-trip a credential-bearing file through
   * read → edit can turn it off and accept that the raw contents reach the endpoint.
   */
  pi.registerFlag("sec-strict", {
    description: "Also mask key=value by key name everywhere and offer shape-only guesses (more false positives)",
    type: "boolean",
    default: false,
  });

  pi.registerFlag("sec-file-reads", {
    description: "Mask credential shapes in read/grep/find/ls output (default on; turn off only to round-trip a credential file through edit)",
    type: "boolean",
    default: true,
  });

  /**
   * Ask before rewriting a prompt on a SHAPE-ONLY match.
   *
   * Default true. Tier 1 (a provider prefix) and tier 2 (a keyword, a flag, a Chinese
   * password word) are evidence and are applied silently; tier 3 is a guess, and a guess
   * that rewrites your sentence costs more than a keystroke. Turn it off for the old
   * behaviour — every guess applied without asking.
   */
  pi.registerFlag("sec-confirm-guess", {
    description: "Ask before capturing a secret that only its shape suggests (default on)",
    type: "boolean",
    default: true,
  });

  pi.on("session_start", async (event, ctx) => {
    const scope = sessionScope(ctx);
    // A reload rebuilds the extension but not the process, so these two must not be
    // sticky across sessions or the warning would never fire for a later session.
    providerHookFired = false;
    providerHookWarned = false;
    if (event.reason !== "reload") {
      // 非 reload 是新会话边界：清掉该会话的拒绝记忆/开关并丢弃旧内存 vault，避免继承。
      resetSessionState(scope);
      dropSessionVault(scope);
      lastSyncProblems.delete(scope);
    }
    registerSecureBash(pi, ctx.cwd, { vault: () => vault(ctx) });
    pi.registerTool(createSecListTool((toolCtx) => vaultFromToolCtx(ctx, toolCtx)));
    pi.registerTool(createSecRequestTool((toolCtx) => vaultFromToolCtx(ctx, toolCtx)));
    pi.registerTool(createSecRemarkTool((toolCtx) => vaultFromToolCtx(ctx, toolCtx)));
    // spec §5's discovery surface: `{{sec:` completes from the vault. It lives on the UI
    // context, not the ExtensionAPI, so it is registered here rather than at load.
    try {
      // WRAPPER, not replacement: pi calls the factory with the provider already
      // installed (its built-in command/file provider, or another extension's wrapper)
      // and uses the RESULT. Returning a standalone provider silently discards the
      // built-in completion chain — `/` commands, `@` files and Tab file completion all
      // answer null — so `current` must be threaded through.
      // 补全读取本会话 ctx 对应的 vault，不再读取全局活动会话。
      ctx.ui.addAutocompleteProvider((current) => createSecAutocompleteProvider(() => vault(ctx), current));
    } catch {
      // Headless (no UI context): there is no editor to complete in.
    }

    if (!ownsBash(pi)) {
      // Best-effort, like appendReceipt above: a UI context without notify must not cost
      // the user their session, and this is a diagnostic rather than something they can act
      // on mid-startup anyway.
      try {
        ctx.ui.notify(
          "pi-secret: another extension owns `bash`, so {{sec:…}} refs will NOT expand. " +
            "Extension load order decides this — first registration of a tool name wins — " +
            "so load pi-secret before the other extension, or disable it.",
          "error",
        );
      } catch {
        /* no UI to tell; the failure mode is visible anyway the moment a ref is used */
      }
    }
    if (ctx.hasUI) ctx.ui.setStatus("pi-secret", `sec: ${vault(ctx).size()} active`);
  });

  pi.on("session_shutdown", async (event, ctx) => {
    const reason = (event as { reason?: string }).reason;
    const scope = sessionScope(ctx);
    // reload 保留该会话的 vault 与状态；其他原因只清理本会话，不能误清其他并发会话。
    if (reason !== "reload") {
      dropSessionVault(scope);
      forgetSessionState(scope);
      lastSyncProblems.delete(scope);
    }
    if (ctx.hasUI) ctx.ui.setStatus("pi-secret", undefined);
  });

  /**
   * The model's guide to pi-secret (src/prompt.ts, spec §12k). Only while on: with /sec off
   * nothing is substituted or masked, and a prompt describing refs would be false.
   */
  pi.on("before_agent_start", async (event, ctx) => {
    if (!enabledFor(ctx)) return undefined;
    return { systemPrompt: withPiSecretPrompt(event.systemPrompt) };
  });

  pi.on("input", async (event, ctx) => {
    if (!hasSessionScope(ctx)) return { action: "handled" as const };
    if (!enabledFor(ctx) || event.source === "extension") return undefined;
    let confirmGuesses = true;
    try {
      confirmGuesses = pi.getFlag("sec-confirm-guess") !== false;
    } catch {
      /* no flag support: keep the safer default */
    }
    const strict = strictEnabled(pi);
    const { scope, leftAlone } = strict
      ? await decideScope(event.text, ctx, confirmGuesses)
      : { scope: "evidenced" as const, leftAlone: 0 };
    const out = captureFromText(event.text, vault(ctx), { scope, guess: strict });
    if (out.captured.length) {
      appendReceipt(pi, out.captured);
      ctx.ui.notify(
        out.captured
          .map((c) => `captured sec:${c.name} · ${c.label} · len ${c.length}${c.evidence ? ` · ${c.evidence}` : ""}`)
          .join("\n"),
        "info",
      );
    }
    if (leftAlone > 0) {
      // Said out loud on purpose: a silent no-op looks identical to a detector that
      // simply did not fire, and the user cannot tell those apart.
      ctx.ui.notify(
        `pi-secret: left ${leftAlone} possible secret(s) in your text (no keyword, shape only)`,
        "warning",
      );
    }
    if (out.captured.length && ctx.hasUI) ctx.ui.setStatus("pi-secret", `sec: ${vault(ctx).size()} active`);
    if (!out.captured.length) return undefined;
    // The value is already in the vault and the text now carries only the ref, so
    // this transform runs BEFORE persistence — nothing sensitive reaches the file.
    return { action: "transform" as const, text: out.text };
  });


/** 通过 pi.events 同会话问答，取得 Hashline 的锚点目标解析器（不同 cwd/reload 的工厂不会互相覆盖）。 */
function resolveHashlineProvider(pi: ExtensionAPI) {
  const bus = pi.events;
  if (!bus || typeof bus.emit !== "function") return undefined;
  let provider: { resolvePaths(scope: string, anchors: readonly unknown[]): ReadonlyArray<{ path: string } | undefined | null> } | undefined;
  bus.emit("pi-hashline-edit-pro:anchor-targets:v1", (candidate: unknown) => {
    if (candidate && typeof candidate === "object" && typeof (candidate as { resolvePaths?: unknown }).resolvePaths === "function") {
      provider = candidate as typeof provider;
    }
  });
  return provider;
}

  pi.on("tool_call", async (event, ctx) => {
    if (!hasSessionScope(ctx)) {
      return { block: true, reason: "pi-secret: session identity is missing, so this tool call was refused." };
    }
    const enabled = enabledFor(ctx);
    if (event.toolName === "bash" && enabled) {
      // spec §9's notify-only row. The command still runs — blocking would break
      // `printf '%s' {{sec:x}} > ~/.netrc`, which is a real thing to want, and the file it
      // lands in is outside our protection anyway.
      //
      // The warning goes to ctx.ui.notify ONLY. It must never enter model context: a model
      // told "your command wrote a masked ref to a file" reliably tries to fix it by
      // rewriting the file, which is exactly the corruption this row exists to avoid. So
      // this hook still returns undefined on the warn path.
      const rawCommand = (event.input as { command?: unknown }).command;
      const warning = bashRedirectWarning(typeof rawCommand === "string" ? rawCommand : "");
      if (warning) ctx.ui.notify(warning.message, "warning");
    }
    if (!enabled) return undefined;
    const out = injectToolCall(event.toolName, event.input as Record<string, unknown>, vault(ctx), {
      cwd: ctx.cwd,
      scope: sessionScope(ctx),
      resolveHashline: () => resolveHashlineProvider(pi),
    });
    // §12h: deliberate allows on doc/test targets tell the USER (names only, no
    // values) — same channel and same rule as the redirect warning above.
    // 提示级别由 injectToolCall 决定：文档/测试目标允许写引用是 info，参数里出现已存
    // 凭据的字面值是 warning（调用照常执行）。
    if (out.notify && ctx.hasUI) ctx.ui.notify(out.notify, out.notifyLevel ?? "info");
    if (out.blocked) return { block: true, reason: out.blocked.reason };
    return undefined;
  });

  pi.on("tool_result", async (event, ctx) => {
    if (!hasSessionScope(ctx)) {
      return {
        content: [
          {
            type: "text" as const,
            text: "pi-secret: session identity is missing; the tool result was withheld for safety.",
          },
        ],
        details: { error: "missing-session-identity" },
        isError: true,
      };
    }
    const v = vault(ctx);
    const adopted: string[] = [];
    // Gated on the switch, unlike the scrub itself: `/sec off` empties the vault on purpose,
    // and adopting here would quietly refill it. Masking still happens, with the marker.
    const enabled = enabledFor(ctx);
    const adopt = enabled ? vaultAdopter(v, (name) => adopted.push(name)) : undefined;
    const out = scrubToolResult(
      { toolName: event.toolName, content: event.content as unknown[], details: event.details, structuredContent: event.structuredContent, input: event.input as Record<string, unknown> },
      v,
      { fileReads: fileReadsEnabled(pi), adopt, strict: strictEnabled(pi) },
    );
    // pi writes an UNSCRUBBED snapshot when bash truncates, and hands the model a
    // path to read it from — rewrite or drop it before the result is persisted.
    await scrubOutputSnapshot(
      out.details ?? event.details,
      v,
      adopt,
      envLineMode(event.toolName, event.input as Record<string, unknown>),
      enabled ? (name) => adopted.push(name) : undefined,
    );
    // After the scrub, so a credential adopted from this read already has a vault entry.
    if (enabled) try {
      recordReadOrigins(
        { toolName: event.toolName, input: event.input as Record<string, unknown>, content: event.content as unknown[] },
        v,
        ctx.cwd,
      );
    } catch {
      /* best-effort: without an origin a write-back is refused, which is the old behaviour */
    }
    if (out.hits && ctx.hasUI) {
      // Never interpolate event.input here: it carries EXPANDED args with real values.
      // Names only, and the user sees them: an adopted credential is the one vault entry
      // nobody typed, so it is announced rather than appearing silently in /sec list.
      const stored = adopted.length ? ` — stored as ${adopted.map((n) => `sec:${n}`).join(", ")} for this session` : "";
      ctx.ui.notify(`pi-secret masked ${out.hits} secret occurrence(s) in ${event.toolName} output${stored}`, "info");
    }
    if (adopted.length && ctx.hasUI) ctx.ui.setStatus("pi-secret", `sec: ${v.size()} active`);
    // A screenshot cannot be scrubbed — masking base64 corrupts the image and the
    // provider rejects the request — so image and other binary payloads pass through
    // byte-identical. Saying so is the whole point: a silent pass-through reads as
    // "checked, found nothing", and this is the one case where that is false.
    if (out.skippedBinary && ctx.hasUI) {
      ctx.ui.notify(
        `pi-secret left ${out.skippedBinary} binary payload(s) in ${event.toolName} unscrubbed — ` +
          "image/audio content is never filtered, so a secret visible inside a screenshot still reaches the provider",
        "info",
      );
    }
    // Returned unconditionally, including when hits === 0: this hook is the primary
    // guarantee (it runs before the result message is built and persisted), so the
    // caller must never be left deciding what to do with unsanitised text.
    return { content: out.content as never, details: out.details as never, structuredContent: out.structuredContent, isError: event.isError };
  });

  pi.on("context", async (event, ctx) => {
    if (!hasSessionScope(ctx)) return { messages: [] };
    if (!enabledFor(ctx)) return undefined;
    // Adopts too: content that reached context without passing tool_result (`!` user bash,
    // a session from before pi-secret, `sec-file-reads` off) gets usable refs, not the marker.
    const v = vault(ctx);
    const out = scrubDeepFailClosed(event.messages as unknown, v, { shapes: true, strict: strictEnabled(pi), adopt: announcingAdopter(v, ctx) }, (cls) =>
      ctx.ui.notify(`pi-secret: context scrub failed closed (${cls})`, "error"),
    );
    return out.hits ? { messages: out.value as never } : undefined;
  });

  /**
   * NOTHING is hooked on the model's own output. Deliberate, not an omission.
   *
   * The contract is one-directional: a secret must never REACH the endpoint. Text
   * that came FROM the model is left exactly as the model produced it — no
   * `message_end` rewrite, no compaction-summary rewrite, no on-disk mending of
   * the session file. `context` and `before_provider_request` already scrub that
   * same text on the way out, so filtering it again here bought nothing outbound
   * and cost a rewritten transcript: a literal the model echoed (only reachable
   * after a leak upstream, e.g. `sec-file-reads` off) used to be replaced in the
   * session JSONL, /export and /resume. It now stays verbatim there, and still
   * never leaves the machine.
   */
  pi.on("before_provider_request", (event, ctx) => {
    // Recorded BEFORE the enabled check on purpose: this measures whether the HOST
    // provides the hook, which is a property of the provider, not of our switch. A
    // deliberate `/sec off` must not read as a provider defect — and that case is
    // suppressed separately in turn_end.
    providerHookFired = true;
    if (!hasSessionScope(ctx)) {
      try {
        ctx.abort();
      } catch {
        /* abort is best-effort; the empty payload still fails closed */
      }
      return {} as never;
    }
    if (!enabledFor(ctx)) return undefined;
    // Last mile: the bytes actually leaving the machine. Note the layering, because it is
    // not uniform: `context` fires on EVERY provider request, while this hook only exists
    // where the provider's own api invokes onPayload (all of pi-ai 0.85.1's do; the faux
    // provider does not, which is why the canary harness has to inject the callback
    // itself). The durable guarantee is context + message_end + tool_result; this is a
    // provider-dependent extra layer, and `turn_end` below measures whether it exists.
    const v = vault(ctx);
    const out = scrubDeepFailClosed(event.payload as unknown, v, { shapes: true, strict: strictEnabled(pi), adopt: announcingAdopter(v, ctx) }, (cls) =>
      ctx.ui.notify(`pi-secret: provider payload scrub failed closed (${cls})`, "error"),
    );
    return out.hits ? (out.value as never) : undefined;
  });

  pi.on("turn_end", async (_event, ctx) => {
    if (providerHookFired || providerHookWarned || !enabledFor(ctx)) return;
    providerHookWarned = true;
    ctx.ui.notify(
      "pi-secret: this provider never invoked the payload hook, so the provider-level net is absent. " +
        "The transcript, tool results and model context are still scrubbed — only the final " +
        "provider-specific request body is not double-checked.",
      "warning",
    );
  });

  pi.registerEntryRenderer(RECEIPT_TYPE, (entry, _options, theme) =>
    buildReceiptComponent(entry.data as Receipt, theme),
  );



  registerCommands(pi);
  registerSecretConsumers(pi, vault, enabledFor);
}
