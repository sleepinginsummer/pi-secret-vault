import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import type { Vault } from "./vault.ts";
import type { SecretProvider } from "./scrub.ts";
import { scrubDeep } from "./scrub.ts";
import { bashRefIssues } from "./substitute.ts";
import { findRefs } from "./refs.ts";
import { injectBashCommand } from "./glue.ts";

/** 与独立审查插件、Pi Web 后台命令宿主的每会话事件协议；消息里只传 sessionId 和同步回调，不传库或明文。 */
export const REVIEW_EVENT = "pi-secret:review-v1";
export const BACKGROUND_CAPABILITY_EVENT = "pi-secret:background-capability-v1";
export const BACKGROUND_RUNTIME_EVENT = "pi-secret:background-runtime-v1";
export const CONSUMER_PROTOCOL_VERSION = 1;

export type SecretConsumerScrub = <T>(value: T) => T;

export interface BackgroundSecretExpansion {
  command: string;
  env: Record<string, string>;
}

export interface BackgroundSecretRuntime {
  /** 在真正启动子进程那一瞬展开本次命令；返回的 env 只交给子进程，不落记录。 */
  expand: () => BackgroundSecretExpansion | { blocked: string };
  scrub: SecretConsumerScrub;
  release?: () => void;
}

export type VaultResolver = (ctx: ExtensionContext) => Vault;
export type EnabledResolver = (ctx: ExtensionContext) => boolean;

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function sessionIdOf(ctx: ExtensionContext | undefined): string | undefined {
  const id = ctx?.sessionManager?.getSessionId?.();
  return typeof id === "string" && id.length > 0 ? id : undefined;
}

/** 后台命令按行脱敏与截断，多行凭据可能被行边界截漏，直接拒绝（改用前台 bash）。 */
function multiLineRefNames(command: string, vault: Vault): string[] {
  const names: string[] = [];
  for (const ref of findRefs(command)) {
    if (names.includes(ref.name)) continue;
    const value = vault.resolve(ref.name);
    if (value !== undefined && (value.includes("\n") || value.includes("\r"))) names.push(ref.name);
  }
  return names;
}

function createScrubber(provider: SecretProvider): SecretConsumerScrub {
  // 覆盖 shapes、严格键值、已有值（含派生编码）。失败直接抛出，由调用方 abort/拒绝。
  return <T>(value: T): T => scrubDeep(value, provider, { shapes: true, strict: true }).value;
}

/** 后台命令运行期间会话可能先退出；用简洁不可变快照兜住已有值，finish 后由宿主立即 release。 */
function snapshotProvider(vault: Vault): { provider: SecretProvider; release: () => void } {
  const entries: Array<{ name: string; value: string }> = [];
  const seen = new Set<string>();
  for (const name of vault.names()) {
    const value = vault.resolve(name);
    if (value === undefined || seen.has(value)) continue;
    seen.add(value);
    entries.push({ name, value });
  }
  const values = entries.map((entry) => entry.value);
  const nameByValue = new Map(entries.map((entry) => [entry.value, entry.name]));
  let key: object = {};
  return {
    provider: {
      values: () => values,
      findByValue: (value) => {
        const name = nameByValue.get(value);
        return name === undefined ? undefined : { name };
      },
      scrubCacheKey: () => key,
    },
    release: () => {
      values.length = 0;
      nameByValue.clear();
      key = {};
    },
  };
}

/** 只有命令带引用时才向宿主发无数据能力查询；旧宿主没有应答就明确拒绝，不把模板交给 shell。 */
function hostSupportsBackground(
  events: ExtensionAPI["events"] | undefined,
  hasEvents: boolean,
  sessionId: string,
): boolean {
  if (!hasEvents || !events || typeof events.emit !== "function") return false;
  let supported = false;
  try {
    events.emit(BACKGROUND_CAPABILITY_EVENT, {
      sessionId,
      accept(reply: unknown) {
        if (isRecord(reply) && reply.version === CONSUMER_PROTOCOL_VERSION) supported = true;
      },
    });
  } catch {
    return false;
  }
  return supported;
}

/**
 * 注册每会话消费者：
 * - review-v1：独立审查插件同步取回 scrub 闭包；禁用或出错时不会调用 accept。
 * - background-runtime-v1：Pi Web 后台命令取回本次命令的 expand/scrub 闭包。
 * - tool_call：bash_background 带 sec 引用时校验宿主能力与引用，拒绝旧宿主或无效引用。
 * pi.events 可选，旧宿主和现有 mock 仍可正常加载。
 */
export function registerSecretConsumers(
  pi: ExtensionAPI,
  vault: VaultResolver,
  enabled: EnabledResolver,
): () => void {
  const events = (pi as Partial<ExtensionAPI>).events;
  const hasEvents = Boolean(events && typeof events.on === "function" && typeof events.emit === "function");
  let ctx: ExtensionContext | undefined;
  const unsubscribes: Array<() => void> = [];

  const subscribe = (channel: string, handler: (data: unknown) => void): void => {
    if (!hasEvents) return;
    const off = events!.on(channel, handler);
    if (typeof off === "function") unsubscribes.push(off);
  };

  if (hasEvents) {
    subscribe(REVIEW_EVENT, (data) => {
      // 同步应答：调用方 emit 返回时 accept 必须已经执行。
      if (!isRecord(data)) return;
      const { sessionId, accept } = data;
      if (typeof sessionId !== "string" || typeof accept !== "function") return;
      if (!ctx || sessionIdOf(ctx) !== sessionId || !enabled(ctx)) return;
      const v = vault(ctx);
      const snapshot = snapshotProvider(v);
      // 审查可能在 /sec off 或会话退出后继续运行：只用独立快照，无需 release，随审查 GC。
      accept(createScrubber(snapshot.provider));
    });

    subscribe(BACKGROUND_RUNTIME_EVENT, (data) => {
      if (!isRecord(data)) return;
      const { sessionId, command, accept } = data;
      if (typeof sessionId !== "string" || typeof command !== "string" || typeof accept !== "function") return;
      if (findRefs(command).length === 0) return;
      if (!ctx || sessionIdOf(ctx) !== sessionId || !enabled(ctx)) return;
      const sessionCtx = ctx;
      const v = vault(sessionCtx);
      if (bashRefIssues(command, v).length > 0) return;
      if (multiLineRefNames(command, v).length > 0) return;
      const snapshot = snapshotProvider(v);
      accept({
        expand() {
          if (!enabled(sessionCtx)) {
            return { blocked: "pi-secret is disabled for this session, so {{sec:…}} refs are not expanded." };
          }
          const out = injectBashCommand(command, v);
          return out.block ? { blocked: out.block.reason } : { command: out.command, env: out.env };
        },
        scrub: createScrubber(snapshot.provider),
        release: snapshot.release,
      });
    });
  }

  const on = typeof pi.on === "function" ? pi.on.bind(pi) : undefined;
  if (on) {
    on("session_start", (_event, context) => {
      ctx = context;
    });
    on("session_shutdown", () => {
      ctx = undefined;
    });
    on("tool_call", (event, context) => {
      if (context) ctx = context;
      if (event.toolName !== "bash_background") return undefined;
      const input = isRecord(event.input) ? event.input : {};
      const command = typeof input.command === "string" ? input.command : "";
      if (findRefs(command).length === 0) return undefined;
      if (!enabled(context)) {
        return { block: true, reason: "pi-secret is disabled for this session, so {{sec:…}} refs are not expanded. Run /sec on to re-enable them." };
      }
      const sessionId = sessionIdOf(context);
      if (!sessionId || !hostSupportsBackground(events, hasEvents, sessionId)) {
        return {
          block: true,
          reason:
            "pi-secret: this pi-web host does not support secret refs in background commands. " +
            "Refusing to run the literal {{sec:…}} template; run the command with bash instead.",
        };
      }
      const issues = bashRefIssues(command, vault(context));
      if (issues.length > 0) return { block: true, reason: issues[0]!.problem };
      const multiline = multiLineRefNames(command, vault(context));
      if (multiline.length > 0) {
        return {
          block: true,
          reason: `pi-secret: background commands cannot reference multi-line secret values (sec:${multiline.join(", ")}); use the bash tool instead.`,
        };
      }
      return undefined;
    });
  }

  return () => {
    for (const off of unsubscribes.splice(0)) off();
  };
}
