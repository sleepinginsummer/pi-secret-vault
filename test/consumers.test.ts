import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { describe, expect, it } from "vitest";
import {
  BACKGROUND_CAPABILITY_EVENT,
  BACKGROUND_RUNTIME_EVENT,
  CONSUMER_PROTOCOL_VERSION,
  registerSecretConsumers,
  REVIEW_EVENT,
  type BackgroundSecretRuntime,
} from "../src/consumers.ts";
import { Vault } from "../src/vault.ts";

const VALUE = "synthetic-consumer-value-9f3a2b7c";
const SHAPE = `ghp_${"aB3cD4eF5gH6".repeat(3)}`;
const STRICT_VALUE = "Abcdef12".repeat(4);

type Handler = (data: unknown) => void;

function fakeEvents() {
  const listeners = new Map<string, Set<Handler>>();
  const emitted: Array<{ channel: string; data: unknown }> = [];
  const errors: unknown[] = [];
  return {
    emitted,
    errors,
    on(channel: string, handler: Handler) {
      const set = listeners.get(channel) ?? new Set<Handler>();
      set.add(handler);
      listeners.set(channel, set);
      return () => set.delete(handler);
    },
    emit(channel: string, data: unknown) {
      emitted.push({ channel, data });
      for (const handler of [...(listeners.get(channel) ?? [])]) {
        try {
          handler(data);
        } catch (error) {
          // 模拟 SDK EventBus：处理异常被吞掉，accept 不会被补调。
          errors.push(error);
        }
      }
    },
  };
}

function fakePi(withEvents = true) {
  const events = fakeEvents();
  const handlers = new Map<string, Array<(event: unknown, ctx: ExtensionContext) => unknown>>();
  const api = {
    events: withEvents ? events : undefined,
    on(event: string, fn: (payload: unknown, ctx: ExtensionContext) => unknown) {
      const list = handlers.get(event) ?? [];
      list.push(fn);
      handlers.set(event, list);
      return () => {
        const current = handlers.get(event);
        if (!current) return;
        const index = current.indexOf(fn);
        if (index >= 0) current.splice(index, 1);
      };
    },
    getFlag() {
      return undefined;
    },
  };
  const fire = (event: string, payload: unknown, ctx: ExtensionContext) => {
    let result: unknown;
    for (const handler of handlers.get(event) ?? []) result = handler(payload, ctx);
    return result;
  };
  return { pi: api as unknown as ExtensionAPI, events, fire, handlers };
}

function fakeCtx(sessionId: string): ExtensionContext {
  return {
    cwd: process.cwd(),
    hasUI: false,
    sessionManager: {
      getSessionId: () => sessionId,
      getSessionFile: () => `/tmp/${sessionId}.jsonl`,
    },
    ui: { notify() {}, setStatus() {} },
  } as unknown as ExtensionContext;
}

function setup(options: { enabled?: boolean; sessionId?: string; withEvents?: boolean } = {}) {
  const { enabled = true, sessionId = "s1", withEvents = true } = options;
  const ctx = fakeCtx(sessionId);
  const vault = new Vault(`consumers-${sessionId}`);
  vault.add("demo", VALUE, "prompt");
  const { pi, events, fire } = fakePi(withEvents);
  let isEnabled = enabled;
  const dispose = registerSecretConsumers(
    pi,
    (context) => {
      if (!context || context !== ctx) throw new Error("unexpected context");
      return vault;
    },
    () => isEnabled,
  );
  fire("session_start", { reason: "startup" }, ctx);
  return {
    pi,
    events,
    fire,
    ctx,
    vault,
    dispose,
    setEnabled: (value: boolean) => {
      isEnabled = value;
    },
  };
}

function requestReview(events: ReturnType<typeof fakeEvents>, sessionId: string) {
  let accepted: ((value: unknown) => unknown) | undefined;
  let acceptedDuringEmit = false;
  events.emit(REVIEW_EVENT, {
    sessionId,
    accept(scrub: (value: unknown) => unknown) {
      accepted = scrub;
      acceptedDuringEmit = true;
    },
  });
  return { accepted, acceptedDuringEmit };
}

describe("pi-secret 消费者", () => {
  it("pi.events 缺失时仍可加载，带引用的 bash_background 被拒绝", () => {
    const ctx = fakeCtx("s1");
    const { pi, fire } = fakePi(false);
    const vault = new Vault("no-events");
    vault.add("demo", VALUE, "prompt");
    expect(() => registerSecretConsumers(pi, () => vault, () => true)).not.toThrow();
    fire("session_start", { reason: "startup" }, ctx);
    const out = fire("tool_call", { toolName: "bash_background", toolCallId: "t1", input: { command: "echo {{sec:demo}}" } }, ctx) as
      | { block?: boolean; reason?: string }
      | undefined;
    expect(out?.block).toBe(true);
    expect(out?.reason).toContain("does not support");
  });

  it("review 事件同步应答，闭包覆盖 shapes、严格键值与已有值", () => {
    const { events } = setup();
    const { accepted, acceptedDuringEmit } = requestReview(events, "s1");
    expect(acceptedDuringEmit).toBe(true);
    expect(accepted).toBeTypeOf("function");
    const scrub = accepted as (value: unknown) => unknown;
    expect(scrub(VALUE)).toBe("{{sec:demo}}");
    expect(scrub(Buffer.from(VALUE).toString("base64"))).toBe("{{sec:demo}}");
    expect(scrub(`token ${SHAPE} end`)).toBe("token {{sec:redacted}} end");
    expect(scrub(`password = "${STRICT_VALUE}"`)).toBe('password = "{{sec:redacted}}"');
    expect(scrub({ nested: [VALUE, SHAPE] })).toEqual({ nested: ["{{sec:demo}}", "{{sec:redacted}}"] });
  });

  it("review 事件拒绝错误会话、禁用状态和解析异常，不调用 accept", () => {
    const { events, setEnabled } = setup();
    expect(requestReview(events, "other").accepted).toBeUndefined();
    setEnabled(false);
    expect(requestReview(events, "s1").accepted).toBeUndefined();
    setEnabled(true);

    const ctx = fakeCtx("s1");
    const { pi, events: brokenEvents, fire } = fakePi(true);
    registerSecretConsumers(
      pi,
      () => {
        throw new Error("vault unavailable");
      },
      () => true,
    );
    fire("session_start", { reason: "startup" }, ctx);
    expect(requestReview(brokenEvents, "s1").accepted).toBeUndefined();
    expect(brokenEvents.errors.length).toBeGreaterThan(0);
  });

  it("review 的 scrub 失败直接抛出", () => {
    const { events } = setup();
    const { accepted } = requestReview(events, "s1");
    expect(accepted).toBeTypeOf("function");
    const hostile: Record<string, unknown> = {};
    Object.defineProperty(hostile, "x", {
      enumerable: true,
      get() {
        throw new Error("boom");
      },
    });
    expect(() => (accepted as (value: unknown) => unknown)(hostile)).toThrow();
  });

  it("tool_call 只在带引用时查询宿主能力，旧宿主被明确拒绝", () => {
    const { fire, events, ctx } = setup();
    const withoutRefs = fire("tool_call", { toolName: "bash_background", toolCallId: "t0", input: { command: "echo hello" } }, ctx);
    expect(withoutRefs).toBeUndefined();
    expect(events.emitted.filter((item) => item.channel === BACKGROUND_CAPABILITY_EVENT)).toHaveLength(0);

    const blocked = fire("tool_call", {
      toolName: "bash_background",
      toolCallId: "t1",
      input: { command: "echo {{sec:demo}}" },
    }, ctx) as { block?: boolean; reason?: string } | undefined;
    expect(blocked?.block).toBe(true);
    expect(blocked?.reason).toContain("does not support");
    const queries = events.emitted.filter((item) => item.channel === BACKGROUND_CAPABILITY_EVENT);
    expect(queries).toHaveLength(1);
    expect(JSON.stringify(queries[0]!.data)).not.toContain(VALUE);
  });

  it("新版宿主回应能力查询后放行，无效引用仍被拒绝", () => {
    const { fire, events, ctx } = setup();
    events.on(BACKGROUND_CAPABILITY_EVENT, (data) => {
      const query = data as { sessionId: string; accept: (reply: unknown) => void };
      expect(query.sessionId).toBe("s1");
      query.accept({ version: CONSUMER_PROTOCOL_VERSION });
    });
    const allowed = fire("tool_call", {
      toolName: "bash_background",
      toolCallId: "t1",
      input: { command: "echo {{sec:demo}}" },
    }, ctx);
    expect(allowed).toBeUndefined();

    const missing = fire("tool_call", {
      toolName: "bash_background",
      toolCallId: "t2",
      input: { command: "echo {{sec:missing}}" },
    }, ctx) as { block?: boolean; reason?: string } | undefined;
    expect(missing?.block).toBe(true);
    expect(missing?.reason).toContain("not found");
  });

  it("derived runtime 在事件中同步给出闭包，展开只用环境变量且不暴露库读取", () => {
    const { events } = setup();
    const command = "printf '%s' '{{sec:demo}}'";
    let accepted = false;
    let runtime: BackgroundSecretRuntime | undefined;
    events.emit(BACKGROUND_RUNTIME_EVENT, {
      sessionId: "s1",
      command,
      accept(candidate: BackgroundSecretRuntime) {
        accepted = true;
        runtime = candidate;
      },
    });
    expect(accepted).toBe(true);
    expect(runtime).toBeDefined();
    const request = events.emitted.find((item) => item.channel === BACKGROUND_RUNTIME_EVENT);
    expect(JSON.stringify(request?.data)).not.toContain(VALUE);
    expect(Object.keys(runtime!).sort()).toEqual(["expand", "release", "scrub"]);
    expect("resolve" in runtime!).toBe(false);
    expect("values" in runtime!).toBe(false);

    const expansion = runtime!.expand();
    expect("blocked" in expansion).toBe(false);
    if ("blocked" in expansion) return;
    expect(expansion.command).not.toContain(VALUE);
    expect(expansion.command).toContain("__PISEC_");
    expect(Object.values(expansion.env)).toContain(VALUE);
    expect(runtime!.scrub(VALUE)).toBe("{{sec:demo}}");

    // 会话先退出/清空库，快照仍能在运行期遮住已注入的值；release 后清空快照。
    events; // keep reference
  });

  it("derived runtime 禁用、错误会话、异常与非法引用都不接受，expand 会再次检查禁用", () => {
    const { setEnabled, events } = setup();
    setEnabled(false);
    let accepted = false;
    events.emit(BACKGROUND_RUNTIME_EVENT, {
      sessionId: "s1",
      command: "echo '{{sec:demo}}'",
      accept() {
        accepted = true;
      },
    });
    expect(accepted).toBe(false);
    setEnabled(true);

    events.emit(BACKGROUND_RUNTIME_EVENT, {
      sessionId: "other",
      command: "echo '{{sec:demo}}'",
      accept() {
        accepted = true;
      },
    });
    expect(accepted).toBe(false);

    events.emit(BACKGROUND_RUNTIME_EVENT, {
      sessionId: "s1",
      command: "echo '{{sec:missing}}'",
      accept() {
        accepted = true;
      },
    });
    expect(accepted).toBe(false);

    let runtime: BackgroundSecretRuntime | undefined;
    events.emit(BACKGROUND_RUNTIME_EVENT, {
      sessionId: "s1",
      command: "echo '{{sec:demo}}'",
      accept(candidate: BackgroundSecretRuntime) {
        runtime = candidate;
      },
    });
    expect(runtime).toBeDefined();
    setEnabled(false);
    const blocked = runtime!.expand();
    expect("blocked" in blocked && blocked.blocked).toContain("disabled");
  });

  it("后台运行期快照在清空会话库后仍遮住已有值，release 清掉快照", () => {
    const { events, vault } = setup();
    let runtime: BackgroundSecretRuntime | undefined;
    events.emit(BACKGROUND_RUNTIME_EVENT, {
      sessionId: "s1",
      command: "echo '{{sec:demo}}'",
      accept(candidate: BackgroundSecretRuntime) {
        runtime = candidate;
      },
    });
    expect(runtime).toBeDefined();
    vault.clear();
    expect(runtime!.scrub(VALUE)).toBe("{{sec:demo}}");
    runtime!.release?.();
    // release 后不再保留旧值快照（形状规则仍然生效）。
    expect(runtime!.scrub(VALUE)).toBe(VALUE);
    expect(runtime!.scrub(SHAPE)).toBe("{{sec:redacted}}");
  });

  it("review 闭包使用独立快照：会话清空库后仍遮住旧值", () => {
    const { events, vault } = setup();
    const { accepted } = requestReview(events, "s1");
    expect(accepted).toBeTypeOf("function");
    const scrub = accepted as (value: unknown) => unknown;
    vault.clear();
    expect(scrub(VALUE)).toBe("{{sec:demo}}");
    expect(scrub(SHAPE)).toBe("{{sec:redacted}}");
  });

  it("后台引用多行凭据值被拒绝，避免按行截漏", () => {
    const ctx = fakeCtx("s1");
    const vault = new Vault("multiline");
    vault.add("pem", "line-one\nline-two", "prompt");
    const { pi, events, fire } = fakePi(true);
    events.on(BACKGROUND_CAPABILITY_EVENT, (data) => {
      (data as { accept: (reply: unknown) => void }).accept({ version: CONSUMER_PROTOCOL_VERSION });
    });
    registerSecretConsumers(pi, (context) => {
      if (context !== ctx) throw new Error("unexpected context");
      return vault;
    }, () => true);
    fire("session_start", { reason: "startup" }, ctx);

    const blocked = fire("tool_call", {
      toolName: "bash_background",
      toolCallId: "t1",
      input: { command: "echo '{{sec:pem}}'" },
    }, ctx) as { block?: boolean; reason?: string } | undefined;
    expect(blocked?.block).toBe(true);
    expect(blocked?.reason).toContain("multi-line");

    let accepted = false;
    events.emit(BACKGROUND_RUNTIME_EVENT, {
      sessionId: "s1",
      command: "echo '{{sec:pem}}'",
      accept() {
        accepted = true;
      },
    });
    expect(accepted).toBe(false);
  });
});
