import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { runSecCommand } from "../src/commands.ts";
import piSecret from "../src/index.ts";
import { setStoreForTests, syncVault } from "../src/persist.ts";
import {
  declineValue,
  forgetSessionState,
  isDeclined,
  isEnabled,
  resetDeclined,
  resetSessionState,
  setEnabled,
} from "../src/state.ts";
import { fileKeyProvider, SecretStore } from "../src/store.ts";
import { createSecListTool } from "../src/tools/sec-list.ts";
import { dropSessionVault, sessionScope, vaultForSession, Vault } from "../src/vault.ts";

const VALUE_A = "synthetic-value-alpha-123456";
const VALUE_B = "synthetic-value-bravo-654321";

let dir: string;
let store: SecretStore;
const scopes: string[] = [];

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "pi-secret-isolation-"));
  store = new SecretStore(join(dir, "store"), fileKeyProvider(join(dir, "store")));
  setStoreForTests(store);
});

afterEach(() => {
  for (const scope of scopes.splice(0)) {
    dropSessionVault(scope);
    forgetSessionState(scope);
  }
  resetDeclined();
  setStoreForTests(undefined);
  rmSync(dir, { recursive: true, force: true });
});

function newScope(name: string): string {
  const scope = join(dir, `${name}.jsonl`);
  scopes.push(scope);
  resetSessionState(scope);
  return scope;
}

function fakeConfig() {
  const handlers = new Map<string, Array<(event: unknown, ctx: ExtensionContext) => unknown>>();
  const commands = new Map<string, { handler: (args: string, ctx: ExtensionContext) => Promise<void> }>();
  const tools = new Map<string, unknown>();
  const api = {
    registerFlag() {},
    on(event: string, fn: (event: unknown, ctx: ExtensionContext) => unknown) {
      const list = handlers.get(event) ?? [];
      list.push(fn);
      handlers.set(event, list);
    },
    registerCommand(name: string, options: { handler: (args: string, ctx: ExtensionContext) => Promise<void> }) {
      commands.set(name, options);
    },
    registerTool(tool: { name: string }) {
      tools.set(tool.name, tool);
    },
    registerEntryRenderer() {},
    appendEntry() {},
    getFlag() {
      return undefined;
    },
    getAllTools() {
      return [];
    },
  };
  return { api: api as unknown as ExtensionAPI, handlers, commands, tools };
}

function fakeCtx(scope: string, id: string): ExtensionContext {
  const notices: string[] = [];
  const ctx = {
    cwd: dir,
    hasUI: false,
    mode: "print",
    sessionManager: {
      getSessionFile: () => scope,
      getSessionId: () => id,
    },
    ui: {
      notify: (message: string) => notices.push(message),
      setStatus() {},
      addAutocompleteProvider() {},
    },
  };
  return ctx as unknown as ExtensionContext;
}

describe("多会话状态隔离", () => {
  it("开关与拒绝记忆按会话 scope 独立", () => {
    const a = newScope("state-a");
    const b = newScope("state-b");
    setEnabled(false, a);
    expect(isEnabled(a)).toBe(false);
    expect(isEnabled(b)).toBe(true);

    declineValue(VALUE_A, a);
    expect(isDeclined(VALUE_A, a)).toBe(true);
    expect(isDeclined(VALUE_A, b)).toBe(false);
    expect(isDeclined(VALUE_A)).toBe(false);

    resetDeclined(a);
    expect(isDeclined(VALUE_A, a)).toBe(false);
  });

  it("/sec off 只关闭当前会话并只清当前 vault", async () => {
    const a = newScope("cmd-a");
    const b = newScope("cmd-b");
    const vaultA = vaultForSession(a);
    const vaultB = vaultForSession(b);
    vaultA.add("only_a", VALUE_A, "prompt");
    vaultB.add("only_b", VALUE_B, "prompt");

    const notices: string[] = [];
    const ctx = {
      hasUI: false,
      ui: { notify: (message: string) => notices.push(message) },
    } as unknown as ExtensionContext;

    await runSecCommand("off", vaultA, ctx as never);
    expect(isEnabled(a)).toBe(false);
    expect(isEnabled(b)).toBe(true);
    expect(vaultA.size()).toBe(0);
    expect(vaultB.resolve("only_b")).toBe(VALUE_B);
    expect(vaultForSession(b)).toBe(vaultB);

    await runSecCommand("on", vaultA, ctx as never);
    expect(isEnabled(a)).toBe(true);
    expect(isEnabled(b)).toBe(true);
  });

  it("syncVault 只受本会话开关影响", () => {
    const a = newScope("sync-a");
    const b = newScope("sync-b");
    store.put("shared", VALUE_A, "prompt");
    setEnabled(false, a);
    syncVault(vaultForSession(a));
    syncVault(vaultForSession(b));
    expect(vaultForSession(a).has("shared")).toBe(false);
    expect(vaultForSession(b).resolve("shared")).toBe(VALUE_A);
  });

  it("sec 工具按 execute ctx 的会话读取 vault", async () => {
    const a = newScope("tool-a");
    const b = newScope("tool-b");
    vaultForSession(a).add("alpha", VALUE_A, "prompt");
    vaultForSession(b).add("bravo", VALUE_B, "prompt");
    const tool = createSecListTool((ctx) => vaultForSession(sessionScope(ctx!)));
    const ctxA = fakeCtx(a, "id-a");
    const ctxB = fakeCtx(b, "id-b");
    const outA = await tool.execute("t-a", {}, undefined, undefined, ctxA as never);
    const outB = await tool.execute("t-b", {}, undefined, undefined, ctxB as never);
    const textA = JSON.stringify(outA.content);
    const textB = JSON.stringify(outB.content);
    expect(textA).toContain("alpha");
    expect(textA).not.toContain("bravo");
    expect(textB).toContain("bravo");
    expect(textB).not.toContain("alpha");
  });

  it("同一工厂实例化两个会话：A /sec off 不影响 B，reload 保留 B 的值", async () => {
    const scopeA = newScope("factory-a");
    const scopeB = newScope("factory-b");
    const ctxA = fakeCtx(scopeA, "id-a");
    const ctxB = fakeCtx(scopeB, "id-b");
    const configA = fakeConfig();
    const configB = fakeConfig();
    piSecret(configA.api);
    piSecret(configB.api);

    const emit = async (config: ReturnType<typeof fakeConfig>, event: string, payload: unknown, ctx: ExtensionContext) => {
      for (const handler of config.handlers.get(event) ?? []) await handler(payload, ctx);
    };

    await emit(configA, "session_start", { reason: "startup" }, ctxA);
    await emit(configB, "session_start", { reason: "startup" }, ctxB);
    vaultForSession(scopeA).add("only_a", VALUE_A, "prompt");
    vaultForSession(scopeB).add("only_b", VALUE_B, "prompt");

    const secCommand = configA.commands.get("sec")!;
    await secCommand.handler("off", ctxA as never);
    expect(isEnabled(scopeA)).toBe(false);
    expect(isEnabled(scopeB)).toBe(true);
    expect(vaultForSession(scopeA).size()).toBe(0);
    expect(vaultForSession(scopeB).resolve("only_b")).toBe(VALUE_B);

    expect(await (configA.handlers.get("before_agent_start")![0] as never as (e: unknown, c: ExtensionContext) => Promise<unknown>)({ systemPrompt: "base" }, ctxA)).toBeUndefined();
    expect(await (configB.handlers.get("before_agent_start")![0] as never as (e: unknown, c: ExtensionContext) => Promise<unknown>)({ systemPrompt: "base" }, ctxB)).toEqual({
      systemPrompt: expect.stringContaining("pi_secret"),
    });

    // B reload 保留会话 vault 与开关；A 非 reload 关闭不能误清 B。
    await emit(configB, "session_shutdown", { reason: "reload" }, ctxB);
    await emit(configB, "session_start", { reason: "reload" }, ctxB);
    expect(vaultForSession(scopeB).resolve("only_b")).toBe(VALUE_B);
    expect(isEnabled(scopeB)).toBe(true);

    await emit(configA, "session_shutdown", { reason: "quit" }, ctxA);
    expect(vaultForSession(scopeB).resolve("only_b")).toBe(VALUE_B);
    expect(isEnabled(scopeB)).toBe(true);
  });

  it("缺少会话身份时 sessionScope 明确报错，不落到共享作用域", () => {
    expect(() => sessionScope(undefined as never)).toThrow(/sessionManager/);
    expect(() => sessionScope({} as never)).toThrow(/sessionManager/);
    expect(() => sessionScope({ sessionManager: {} } as never)).toThrow(/neither a session file nor a session id/);
    expect(() =>
      sessionScope({ sessionManager: { getSessionFile: () => undefined, getSessionId: () => "" } } as never),
    ).toThrow(/neither a session file nor a session id/);

    const a = sessionScope({ sessionManager: { getSessionFile: () => undefined, getSessionId: () => "id-1" } });
    const b = sessionScope({ sessionManager: { getSessionFile: () => undefined, getSessionId: () => "id-2" } });
    expect(a).toBe("ephemeral:id-1");
    expect(b).toBe("ephemeral:id-2");
    expect(a).not.toBe(b);
    expect(() => vaultForSession("")).toThrow(/scope/);
  });

  it("同一会话文件重新打开按新会话重置，SDK reload 保留状态", async () => {
    const scope = newScope("reopen-file");
    const emit = async (config: ReturnType<typeof fakeConfig>, event: string, payload: unknown, ctx: ExtensionContext) => {
      for (const handler of config.handlers.get(event) ?? []) await handler(payload, ctx);
    };

    // 第一次打开：关闭并留下拒绝记忆，然后正常退出。
    const first = fakeConfig();
    piSecret(first.api);
    const ctx1 = fakeCtx(scope, "id-1");
    await emit(first, "session_start", { reason: "startup" }, ctx1);
    vaultForSession(scope).add("only_once", VALUE_A, "prompt");
    setEnabled(false, scope);
    declineValue(VALUE_A, scope);
    await emit(first, "session_shutdown", { reason: "quit" }, ctx1);

    // 同一文件重新打开：是新的会话，不能继承关闭状态、临时值或拒绝记忆。
    const second = fakeConfig();
    piSecret(second.api);
    const ctx2 = fakeCtx(scope, "id-2");
    await emit(second, "session_start", { reason: "startup" }, ctx2);
    expect(isEnabled(scope)).toBe(true);
    expect(vaultForSession(scope).size()).toBe(0);
    expect(isDeclined(VALUE_A, scope)).toBe(false);

    // SDK reload（同文件）保留该会话的 vault、关闭状态与拒绝记忆。
    vaultForSession(scope).add("kept", VALUE_B, "prompt");
    setEnabled(false, scope);
    declineValue(VALUE_B, scope);
    await emit(second, "session_shutdown", { reason: "reload" }, ctx2);
    await emit(second, "session_start", { reason: "reload" }, ctx2);
    expect(isEnabled(scope)).toBe(false);
    expect(vaultForSession(scope).resolve("kept")).toBe(VALUE_B);
    expect(isDeclined(VALUE_B, scope)).toBe(true);
  });

  it("模块重新评估后的 SDK reload 仍共享按会话登记的状态", async () => {
    const scope = newScope("reload-module");
    const vault = vaultForSession(scope);
    vault.add("kept", VALUE_A, "prompt");
    setEnabled(false, scope);
    declineValue(VALUE_A, scope);

    vi.resetModules();
    const freshState = await import("../src/state.ts");
    const freshVault = await import("../src/vault.ts");
    expect(freshState.isEnabled(scope)).toBe(false);
    expect(freshState.isDeclined(VALUE_A, scope)).toBe(true);
    expect(freshVault.vaultForSession(scope)).toBe(vault);
    expect(freshVault.sessionScope({ sessionManager: { getSessionFile: () => scope, getSessionId: () => "id" } })).toBe(scope);
  });

  it("缺少会话身份时各出站钩子失败关闭，不抛给 SDK", async () => {
    const config = fakeConfig();
    piSecret(config.api);
    const variants = [
      { hasUI: false, cwd: dir, ui: { notify() {}, setStatus() {} }, abort: vi.fn() },
      { hasUI: false, cwd: dir, sessionManager: {}, ui: { notify() {}, setStatus() {} }, abort: vi.fn() },
    ];
    for (const bad of variants) {
      const ctx = bad as unknown as ExtensionContext;
      const call = async (name: string, event: unknown) => {
        const handler = config.handlers.get(name)?.[0];
        expect(handler, name).toBeDefined();
        return await handler!(event, ctx);
      };
      expect(await call("input", { type: "input", text: "hello", source: "rpc" })).toEqual({ action: "handled" });
      expect(await call("tool_call", { type: "tool_call", toolCallId: "t", toolName: "read", input: { path: "x" } })).toMatchObject({
        block: true,
      });
      const toolResult = (await call("tool_result", {
        type: "tool_result",
        toolName: "read",
        content: [{ type: "text", text: VALUE_A }],
        details: { original: true },
        isError: false,
        input: {},
      })) as { content?: unknown; details?: unknown; isError?: boolean };
      expect(toolResult.isError).toBe(true);
      expect(toolResult.details).not.toBeUndefined();
      expect(JSON.stringify(toolResult)).not.toContain(VALUE_A);
      expect(await call("context", { type: "context", messages: [{ role: "user", content: VALUE_A }] })).toEqual({ messages: [] });
      expect(await call("before_provider_request", { type: "before_provider_request", payload: { text: VALUE_A } })).toEqual({});
      expect(bad.abort).toHaveBeenCalledTimes(1);
    }
  });

  it("session_shutdown 缺少 reason 时也清理本会话", async () => {
    const scope = newScope("shutdown-no-reason");
    const config = fakeConfig();
    piSecret(config.api);
    const ctx = fakeCtx(scope, "id");
    const emit = async (event: string, payload: unknown) => {
      for (const handler of config.handlers.get(event) ?? []) await handler(payload, ctx);
    };
    await emit("session_start", { reason: "startup" });
    vaultForSession(scope).add("temp", VALUE_A, "prompt");
    setEnabled(false, scope);
    await emit("session_shutdown", {});
    expect(vaultForSession(scope).size()).toBe(0);
    expect(isEnabled(scope)).toBe(true);
  });

  it("旧单参数 state API 仍然兼容", () => {
    setEnabled(false);
    expect(isEnabled()).toBe(false);
    setEnabled(true);
    expect(isEnabled()).toBe(true);
    declineValue(VALUE_A);
    expect(isDeclined(VALUE_A)).toBe(true);
    resetDeclined();
    expect(isDeclined(VALUE_A)).toBe(false);
    const v = new Vault("legacy-test");
    expect(v.scope()).toBe("legacy-test");
  });
});
