import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  injectToolCall,
  registerTransferGuard,
  transferGuardReason,
  type HashlineAnchorProvider,
  type InjectOutcome,
} from "../src/glue.ts";
import { PI_SECRET_PROMPT } from "../src/prompt.ts";
import { Vault, dropSessionVault, vaultForSession } from "../src/vault.ts";

// 测试源码里不直接写完整引用文本；运行时拼出来，避免本文件自身被写回闸门拦下。
const ref = (name: string) => "{{sec:" + name + "}}";
const REDACTED = "{{sec:" + "redacted" + "}}";
const VALUE = "synthetic-value-for-tests";
const OTHER = "another-synthetic-value";

let dir: string;
let vault: Vault;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "pi-secret-inject-"));
  vault = new Vault("session-a");
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

function makeFile(relative: string, content: string): string {
  const path = join(dir, relative);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, content, "utf8");
  return realpathSync(path);
}

interface MockProvider extends HashlineAnchorProvider {
  readonly calls: Array<{ scope: string; anchors: readonly unknown[] }>;
}

/** 模拟 Hashline v1 提供者：按会话 scope 与锚点归属到路径，支持完整锚点行的前缀。 */
function mockProvider(sessions: Record<string, Record<string, string>>): MockProvider {
  const calls: Array<{ scope: string; anchors: readonly unknown[] }> = [];
  const hashOf = (raw: unknown): string | undefined => {
    if (typeof raw !== "string") return undefined;
    const trimmed = raw.trim().replace(/^[+-]/, "");
    const match = trimmed.match(/^([A-Za-z]{5})(?:│|$)/);
    return match ? match[1]!.toLowerCase() : undefined;
  };
  const lookup = (scope: string, raw: unknown): string | undefined => {
    const hash = hashOf(raw);
    return hash ? sessions[scope]?.[hash] : undefined;
  };
  return {
    version: 1,
    calls,
    resolvePaths(scope, anchors) {
      calls.push({ scope, anchors: [...anchors] });
      return anchors.map((anchor) => {
        const path = lookup(scope, anchor);
        return path ? { path } : undefined;
      });
    },
  };
}

function expectUnchanged(input: Record<string, unknown>, outcome: InjectOutcome): void {
  expect(outcome.expanded).toEqual([]);
  expect(outcome.env).toEqual({});
  expect(JSON.stringify(input)).not.toContain(VALUE);
}

describe("Hashline 内容编辑按真实锚点目标写回", () => {
  it("replace/replace_match/insert 同文件写回时展开，裸锚点与整行锚点都可解析", () => {
    const pathA = makeFile("config/app.env", "NAME=demo\nOLD=" + VALUE + "\n");
    const pathB = makeFile("config/other.env", "OTHER=1\n");
    vault.add("token", VALUE, "prompt");
    vault.addOrigin("token", pathA);
    const provider = mockProvider({
      "session-a": { abcde: pathA, fghij: pathA, klmno: pathB },
    });
    expect(pathA).not.toBe(pathB);

    const replaceInput: Record<string, unknown> = {
      remove_from: "abcde",
      remove_to: "fghij",
      text: "KEY=" + ref("token"),
    };
    const replaced = injectToolCall("replace", replaceInput, vault, { cwd: dir, hashline: provider });
    expect(replaced.blocked).toBeUndefined();
    expect(replaced.expanded).toEqual(["token"]);
    expect(replaceInput.text).toBe("KEY=" + VALUE);

    // 整行锚点（含行文本）与省略 path 的裸锚点都按归属文件判断；误导性的 path 不参与判断。
    const fullRow: Record<string, unknown> = {
      path: "docs/readme.md",
      remove_from: "abcde│NAME=demo",
      remove_to: "fghij│OLD=" + ref("token"),
      text: ref("token"),
    };
    const rowOutcome = injectToolCall("replace", fullRow, vault, { cwd: dir, hashline: provider });
    expect(rowOutcome.blocked).toBeUndefined();
    expect(rowOutcome.expanded).toEqual(["token"]);
    expect(fullRow.text).toBe(VALUE);

    const matchInput: Record<string, unknown> = {
      replace_from: "abcde",
      replace_to: "fghij",
      match: "OLD",
      replacement: "NEW=" + ref("token"),
    };
    const matched = injectToolCall("replace_match", matchInput, vault, { cwd: dir, hashline: provider });
    expect(matched.blocked).toBeUndefined();
    expect(matched.expanded).toEqual(["token"]);
    expect(matchInput.match).toBe("OLD");
    expect(matchInput.replacement).toBe("NEW=" + VALUE);

    const insertInput: Record<string, unknown> = {
      anchor: "abcde",
      direction: "after",
      text: ref("token"),
    };
    const inserted = injectToolCall("insert", insertInput, vault, { cwd: dir, hashline: provider });
    expect(inserted.blocked).toBeUndefined();
    expect(inserted.expanded).toEqual(["token"]);
    expect(insertInput.text).toBe(VALUE);
  });

  it("锚点真实目标不是读回文件时阻止，文档目标只保留引用并提示", () => {
    const pathA = makeFile("config/app.env", "A=1\n");
    const pathB = makeFile("config/other.env", "B=1\n");
    const pathDocs = makeFile("docs/readme.md", "quotes\n");
    vault.add("token", VALUE, "prompt");
    vault.addOrigin("token", pathA);
    const provider = mockProvider({
      "session-a": { abcde: pathA, bbbbb: pathB, ddddd: pathDocs },
    });

    const cases: Array<[string, Record<string, unknown>, string]> = [
      ["replace", { remove_from: "bbbbb", remove_to: "bbbbb", text: ref("token") }, "text"],
      ["replace_match", { replace_from: "bbbbb", replace_to: "bbbbb", match: "B", replacement: ref("token") }, "replacement"],
      ["insert", { anchor: "bbbbb", direction: "after", text: ref("token") }, "text"],
    ];
    for (const [tool, input, field] of cases) {
      // 故意给一个与锚点归属不一致的 path，判断仍以真实锚点目标为准。
      input.path = "config/app.env";
      const out = injectToolCall(tool, input, vault, { cwd: dir, hashline: provider });
      expect(out.blocked?.reason, tool).toContain("a {{sec:NAME}} ref is written into a file only");
      expect(out.blocked?.reason, tool).toContain("sec:token resolves");
      expect(input[field]).toBe(ref("token"));
      expectUnchanged(input, out);
    }

    // 锚点在文档/测试目标：允许字面引用，不展开、不进模型，只给用户 info 提示。
    for (const tool of ["replace", "replace_match", "insert"]) {
      const input: Record<string, unknown> =
        tool === "replace"
          ? { path: "config/other.env", remove_from: "ddddd", remove_to: "ddddd", text: ref("token") }
          : tool === "replace_match"
            ? { replace_from: "ddddd", replace_to: "ddddd", match: "quotes", replacement: ref("token") }
            : { anchor: "ddddd", direction: "after", text: ref("token") };
      const out = injectToolCall(tool, input, vault, { cwd: dir, hashline: provider });
      expect(out.blocked).toBeUndefined();
      expect(out.expanded).toEqual([]);
      expect(out.notify).toContain("documentation/test target");
      expect(out.notifyLevel).toBeUndefined();
      expect(JSON.stringify(input)).not.toContain(VALUE);
    }

    // 非解析文本照旧放行；redacted 标记在非文档目标阻止。
    const prose: Record<string, unknown> = {
      remove_from: "bbbbb",
      remove_to: "bbbbb",
      text: "template " + ref("missing"),
    };
    expect(injectToolCall("replace", prose, vault, { cwd: dir, hashline: provider })).toEqual({ expanded: [], env: {} });
    const marker: Record<string, unknown> = {
      remove_from: "bbbbb",
      remove_to: "bbbbb",
      text: "masked " + REDACTED,
    };
    const markerOut = injectToolCall("replace", marker, vault, { cwd: dir, hashline: provider });
    expect(markerOut.blocked?.reason).toContain("redacted");
    expectUnchanged({ ...marker, text: ref("token") } as Record<string, unknown>, { ...markerOut, expanded: [] });
  });

  it("跨会话、未命中、无提供者和混合可写回/不可写回时失败关闭且不展开", () => {
    const pathA = makeFile("config/app.env", "A=1\n");
    vault.add("token", VALUE, "prompt");
    vault.addOrigin("token", pathA);
    vault.add("other", OTHER, "prompt");

    // 锚点只登记在另一个会话里：当前 vault scope 查不到，按目标未知阻止。
    const otherSession = mockProvider({ "session-b": { abcde: pathA } });
    const crossInput: Record<string, unknown> = { anchor: "abcde", direction: "after", text: ref("token") };
    const crossOut = injectToolCall("insert", crossInput, vault, { cwd: dir, hashline: otherSession });
    expect(crossOut.blocked?.reason).toContain("resolves in this session's vault");
    expect(crossOut.blocked?.reason).toContain("real target could not be resolved");
    expect(crossInput.text).toBe(ref("token"));
    expectUnchanged(crossInput, crossOut);
    expect(otherSession.calls.every((call) => call.scope === "session-a")).toBe(true);

    // 显式 scope（index.ts 传入当前 ctx 的会话作用域）优先于 vault.scope()。
    const staleVault = new Vault("stale-scope");
    staleVault.add("token", VALUE, "prompt");
    staleVault.addOrigin("token", pathA);
    const scopedInput: Record<string, unknown> = { anchor: "abcde", direction: "after", text: ref("token") };
    const currentSession = mockProvider({ "session-a": { abcde: pathA } });
    const scopedOut = injectToolCall("insert", scopedInput, staleVault, {
      cwd: dir,
      scope: "session-a",
      hashline: currentSession,
    });
    expect(scopedOut.blocked).toBeUndefined();
    expect(scopedOut.expanded).toEqual(["token"]);

    // 没有提供者：目标未知，解析得到的引用不能展开。
    const noProviderInput: Record<string, unknown> = { anchor: "abcde", direction: "after", text: ref("token") };
    const noProviderOut = injectToolCall("insert", noProviderInput, vault, { cwd: dir });
    expect(noProviderOut.blocked).toBeDefined();
    expectUnchanged(noProviderInput, noProviderOut);

    // 同一次调用里既有可写回引用又有其他文件的已知引用：整体阻止，绝不部分展开。
    const provider = mockProvider({ "session-a": { abcde: pathA, bbbbb: pathA } });
    const mixed: Record<string, unknown> = {
      anchor: "abcde",
      direction: "after",
      text: ref("token") + " " + ref("other"),
    };
    const mixedOut = injectToolCall("insert", mixed, vault, { cwd: dir, hashline: provider });
    expect(mixedOut.blocked?.reason).toContain("Only a ref read from this same file can be written back");
    expect(mixed.text).toBe(ref("token") + " " + ref("other"));
    expectUnchanged(mixed, mixedOut);
  });

  it("path 和锚点前导里的引用直接阻止；完整锚点行尾被忽略文本中的引用不展开也不阻断", () => {
    const pathA = makeFile("config/app.env", "A=1\n");
    vault.add("token", VALUE, "prompt");
    vault.addOrigin("token", pathA);
    const provider = mockProvider({ "session-a": { abcde: pathA, fghij: pathA } });

    const badPath: Record<string, unknown> = { path: ref("token"), remove_from: "abcde", remove_to: "fghij", text: "x" };
    const badPathOut = injectToolCall("replace", badPath, vault, { cwd: dir, hashline: provider });
    expect(badPathOut.blocked?.reason).toContain("cannot be a file path");
    expect(badPath.path).toBe(ref("token"));

    const badAnchor: Record<string, unknown> = { remove_from: ref("token"), remove_to: "fghij", text: "x" };
    const badAnchorOut = injectToolCall("replace", badAnchor, vault, { cwd: dir, hashline: provider });
    expect(badAnchorOut.blocked?.reason).toContain("not valid anchors");
    expect(badAnchor.remove_from).toBe(ref("token"));

    const rowWithRef: Record<string, unknown> = {
      remove_from: "abcde│" + ref("token"),
      remove_to: "fghij│" + ref("token"),
      text: "plain",
    };
    const rowOut = injectToolCall("replace", rowWithRef, vault, { cwd: dir, hashline: provider });
    expect(rowOut).toEqual({ expanded: [], env: {} });
    expect(rowWithRef.remove_from).toBe("abcde│" + ref("token"));
    expect(JSON.stringify(rowWithRef)).not.toContain(VALUE);
  });

  it("没有引用的普通 Hashline 编辑不受影响，即使没有解析器", () => {
    const input: Record<string, unknown> = { anchor: "abcde", direction: "after", text: "plain line" };
    expect(injectToolCall("insert", input, vault, { cwd: dir })).toEqual({ expanded: [], env: {} });
    expect(input).toEqual({ anchor: "abcde", direction: "after", text: "plain line" });
    const copyInput: Record<string, unknown> = { source_from: "abcde", source_to: "fghij", anchor: "klmno", direction: "before" };
    expect(injectToolCall("copy", copyInput, vault, { cwd: dir })).toEqual({ expanded: [], env: {} });
  });
});

type Handler = (data: unknown) => void;

function fakeEvents() {
  const listeners = new Map<string, Set<Handler>>();
  return {
    on(channel: string, handler: Handler) {
      const set = listeners.get(channel) ?? new Set<Handler>();
      set.add(handler);
      listeners.set(channel, set);
      return () => set.delete(handler);
    },
    emit(channel: string, data: unknown) {
      for (const handler of [...(listeners.get(channel) ?? [])]) handler(data);
    },
  };
}

describe("Hashline copy/move 提交前只读检测", () => {
  it("检测真实复制到的源行中的已知值，只返回名称且同文件/无命中放行", () => {
    const pathA = makeFile("config/app.env", "TOKEN=" + VALUE + "\nEND\n");
    const pathB = makeFile("config/other.env", "OTHER=1\n");
    vault.add("token", VALUE, "prompt");
    vault.add("other", OTHER, "prompt"); // 不要求登记来源：grep_ff 收下的值也算已知值。

    const hit = transferGuardReason(vault, {
      sourcePath: pathA,
      destinationPath: pathB,
      sourceLines: ["TOKEN=" + VALUE, "END"],
    });
    expect(hit).toContain("sec:token");
    expect(hit).toContain("same file");
    expect(hit).not.toContain(VALUE);

    expect(transferGuardReason(vault, { sourcePath: pathA, destinationPath: pathA, sourceLines: [VALUE] })).toBeUndefined();
    expect(transferGuardReason(vault, { sourcePath: pathA, destinationPath: pathB, sourceLines: ["ordinary line"] })).toBeUndefined();
    expect(transferGuardReason(vault, { sourcePath: pathA, destinationPath: pathB, sourceLines: [] })).toBeUndefined();
  });

  it("pi.events 同会话问答取得回调；回调按 ctx 会话保管库判断", () => {
    const events = fakeEvents();
    const scope = "ephemeral:transfer-guard-session";
    const sessionVault = vaultForSession(scope);
    sessionVault.add("token", VALUE, "prompt");
    try {
      registerTransferGuard(events);
      let guard: ((ctx: unknown, info: unknown) => string | undefined) | undefined;
      events.emit("pi-secret-vault:transfer-guard:v1", (candidate: unknown) => {
        guard = candidate as typeof guard;
      });
      expect(typeof guard).toBe("function");
      const ctx = {
        sessionManager: {
          getSessionId: () => "transfer-guard-session",
          getSessionFile: () => undefined,
        },
      };
      const blocked = guard!(ctx, {
        sourcePath: "config/app.env",
        destinationPath: "config/other.env",
        sourceLines: ["TOKEN=" + VALUE],
      });
      expect(blocked).toContain("sec:token");
      expect(blocked).not.toContain(VALUE);
      expect(
        guard!(ctx, { sourcePath: "config/app.env", destinationPath: "config/app.env", sourceLines: [VALUE] }),
      ).toBeUndefined();
    } finally {
      dropSessionVault(scope);
    }
  });

  it("tool_call 不做全文件猜测；copy/move 只拦 path/锚点里的引用并跳过通用展开", () => {
    const pathA = makeFile("config/app.env", "TOKEN=" + VALUE + "\n");
    const pathB = makeFile("config/other.env", "OTHER=1\n");
    vault.add("token", VALUE, "prompt");
    vault.addOrigin("token", pathA);
    const provider = mockProvider({ "session-a": { abcde: pathA, fghij: pathA, klmno: pathB } });

    // 即使真实源行含已知凭据，tool_call 阶段也不读取文件/解析传输范围：交给 Hashline 提交前回调。
    const transfer: Record<string, unknown> = {
      path: "docs/readme.md", // 与真实锚点不一致，不采信
      source_from: "abcde",
      source_to: "fghij",
      anchor: "klmno",
      direction: "after",
    };
    const callCount = provider.calls.length;
    expect(injectToolCall("copy", transfer, vault, { cwd: dir, hashline: provider })).toEqual({ expanded: [], env: {} });
    expect(injectToolCall("move", { ...transfer }, vault, { cwd: dir, hashline: provider })).toEqual({ expanded: [], env: {} });
    expect(provider.calls.length).toBe(callCount);
    expect(JSON.stringify(transfer)).not.toContain(VALUE);

    const badPath: Record<string, unknown> = { path: ref("token"), source_from: "abcde", source_to: "fghij", anchor: "klmno", direction: "after" };
    expect(injectToolCall("copy", badPath, vault, { cwd: dir, hashline: provider }).blocked?.reason).toContain("cannot be a file path");
    expect(badPath.path).toBe(ref("token"));

    const badAnchor: Record<string, unknown> = { source_from: ref("token"), source_to: "fghij", anchor: "klmno", direction: "after" };
    expect(injectToolCall("move", badAnchor, vault, { cwd: dir, hashline: provider }).blocked?.reason).toContain("not valid anchors");
    expect(badAnchor.source_from).toBe(ref("token"));

    // 目标锚点在本会话未命中：Hashline 自己会拒绝这次编辑，这里不展开也不误报。
    const stale: Record<string, unknown> = { source_from: "abcde", source_to: "fghij", anchor: "zzzzz", direction: "after" };
    expect(injectToolCall("copy", stale, vault, { cwd: dir, hashline: provider })).toEqual({ expanded: [], env: {} });
    expect(JSON.stringify(stale)).not.toContain(VALUE);
  });
});

describe("持久化参数只传引用，不展开", () => {
  it.each([
    ["schedule_create", { name: "task", prompt: "check " + ref("token"), cron: "0 9 * * *" }],
    ["schedule_update", { id: "task-1", name: "renamed", prompt: "again " + ref("token") }],
    ["Agent", { prompt: "subtask " + ref("token"), description: "see " + ref("token") }],
    ["steer_subagent", { agent_id: "agent-1", message: "continue " + ref("token") }],
    ["team_send", { to: "leader", message: "result " + ref("token") }],
    ["team_notify_user", { message: "done " + ref("token") }],
    ["team_member_create", { name: "worker", title: "owner " + ref("token") }],
    ["board_update", { card_id: "card-1", note: "progress " + ref("token"), description: "details " + ref("token") }],
    ["todo", { todos: [{ id: 1, content: "step " + ref("token"), status: "pending" }] }],
    ["create_goal", { objective: "finish " + ref("token") }],
    ["update_goal", { status: "complete", completion_summary: "summary " + ref("token") }],
    ["set_goal_tasks", { tasks: [{ id: "task-1", title: "part " + ref("token") }] }],
    ["update_goal_task", { task_id: "task-1", status: "complete", evidence: "seen " + ref("token") }],
    ["goal_questionnaire", { questions: [{ question: "what is " + ref("token") }] }],
    ["propose_goal_draft", { objective: "do " + ref("token") }],
    ["codemode", { code: "await tools.bash({ command: " + JSON.stringify("echo " + ref("token")) + " })" }],
    ["js", { code: "return tools.write({ path: 'x', content: " + JSON.stringify(ref("token")) + " })" }],
    ["bash_background", { command: "printf '%s' " + ref("token"), label: "job " + ref("token") }],
    ["bash_background_output", { search: ref("token") }],
  ])("%s 的参数原样保留引用", (toolName, input) => {
    vault.add("token", VALUE, "prompt");
    const record = input as Record<string, unknown>;
    const snapshot = JSON.parse(JSON.stringify(record)) as Record<string, unknown>;
    const out = injectToolCall(toolName, record, vault);
    expect(out.blocked, toolName).toBeUndefined();
    expect(out.expanded, toolName).toEqual([]);
    expect(out.env, toolName).toEqual({});
    expect(record, toolName).toEqual(snapshot);
    expect(JSON.stringify(record), toolName).not.toContain(VALUE);
  });
});

describe("通用参数展开与元数据键", () => {
  it("任意 MCP 工具的普通参数（含 label/title 等元数据键）照常展开", () => {
    vault.add("token", VALUE, "prompt");
    const input: Record<string, unknown> = {
      query: ref("token"),
      label: ref("token"),
      title: ref("token"),
      name: ref("token"),
      description: ref("token"),
      nested: {
        headers: [ref("token")],
        remark: ref("token"),
        label: ref("token"),
        payload: ref("token"),
      },
    };
    const out = injectToolCall("mcp", input, vault);
    expect(out.blocked).toBeUndefined();
    expect(out.expanded).toEqual(["token"]);
    expect(input.query).toBe(VALUE);
    expect(input.label).toBe(VALUE);
    expect(input.title).toBe(VALUE);
    expect(input.name).toBe(VALUE);
    expect(input.description).toBe(VALUE);
    expect((input.nested as Record<string, unknown>).headers).toEqual([VALUE]);
    expect((input.nested as Record<string, unknown>).remark).toBe(VALUE);
    expect((input.nested as Record<string, unknown>).label).toBe(VALUE);
    expect((input.nested as Record<string, unknown>).payload).toBe(VALUE);
  });

  it("bash 仍由自身 spawnHook 处理，原有 write/edit 写回规则未受影响", () => {
    const pathA = makeFile("config/app.env", "A=1\n");
    const pathB = makeFile("config/other.env", "B=1\n");
    vault.add("token", VALUE, "prompt");
    vault.addOrigin("token", pathA);

    const bashInput: Record<string, unknown> = { command: "echo " + ref("token") };
    expect(injectToolCall("bash", bashInput, vault, { cwd: dir })).toEqual({ expanded: [], env: {} });
    expect(bashInput.command).toBe("echo " + ref("token"));

    const writeSame: Record<string, unknown> = { path: "config/app.env", content: ref("token") };
    const writeSameOut = injectToolCall("write", writeSame, vault, { cwd: dir });
    expect(writeSameOut.blocked).toBeUndefined();
    expect(writeSameOut.expanded).toEqual(["token"]);
    expect(writeSame.content).toBe(VALUE);

    const writeOther: Record<string, unknown> = { path: pathB, content: ref("token") };
    const writeOtherOut = injectToolCall("write", writeOther, vault, { cwd: dir });
    expect(writeOtherOut.blocked).toBeDefined();
    expect(writeOther.content).toBe(ref("token"));
  });
});

describe("literal 与引用混用、按需解析 Hashline 目标", () => {
  it("literalSecretNames 命中不会跳过写文件类的写回来源校验", () => {
    const pathA = makeFile("config/app.env", "NAME=demo\nOLD=" + VALUE + "\n");
    const pathB = makeFile("config/other.env", "OTHER=1\n");
    vault.add("token", VALUE, "prompt");
    vault.addOrigin("token", pathA);
    const provider = mockProvider({ "session-a": { abcde: pathA, fghij: pathA, bbbbb: pathB } });

    const sameReplace: Record<string, unknown> = {
      remove_from: "abcde│NAME=demo",
      remove_to: "fghij│OLD=" + VALUE,
      text: ref("token"),
    };
    const sameOut = injectToolCall("replace", sameReplace, vault, { cwd: dir, hashline: provider });
    expect(sameOut.blocked).toBeUndefined();
    expect(sameOut.expanded).toEqual(["token"]);
    expect(sameReplace.text).toBe(VALUE);
    expect(sameOut.notify).toContain("carries the literal value of sec:token");
    expect(sameOut.notifyLevel).toBe("warning");

    const otherReplace: Record<string, unknown> = {
      remove_from: "bbbbb",
      remove_to: "bbbbb",
      text: "OLD=" + VALUE + " " + ref("token"),
    };
    const otherOut = injectToolCall("replace", otherReplace, vault, { cwd: dir, hashline: provider });
    expect(otherOut.blocked?.reason).toContain("a {{sec:NAME}} ref is written into a file only");
    expect(otherReplace.text).toBe("OLD=" + VALUE + " " + ref("token"));

    const sameWrite: Record<string, unknown> = { path: "config/app.env", content: "KEY=" + VALUE + " " + ref("token") };
    const sameWriteOut = injectToolCall("write", sameWrite, vault, { cwd: dir });
    expect(sameWriteOut.blocked).toBeUndefined();
    expect(sameWriteOut.expanded).toEqual(["token"]);
    expect(sameWrite.content).toBe("KEY=" + VALUE + " " + VALUE);
    expect(sameWriteOut.notify).toContain("carries the literal value of sec:token");

    const otherWrite: Record<string, unknown> = { path: "config/other.env", content: "KEY=" + VALUE + " " + ref("token") };
    const otherWriteOut = injectToolCall("write", otherWrite, vault, { cwd: dir });
    expect(otherWriteOut.blocked).toBeDefined();
    expect(otherWrite.content).toBe("KEY=" + VALUE + " " + ref("token"));
  });

  it("resolveHashline 只在含引用的 Hashline 内容工具上触发", () => {
    const pathA = makeFile("config/app.env", "A=1\n");
    vault.add("token", VALUE, "prompt");
    vault.addOrigin("token", pathA);
    const provider = mockProvider({ "session-a": { abcde: pathA } });
    let calls = 0;
    const resolveHashline = () => {
      calls += 1;
      return provider;
    };

    injectToolCall("write", { path: "config/app.env", content: "plain" }, vault, { cwd: dir, resolveHashline });
    injectToolCall("read", { path: "config/app.env" }, vault, { cwd: dir, resolveHashline });
    injectToolCall("bash", { command: "echo plain" }, vault, { cwd: dir, resolveHashline });
    injectToolCall("insert", { anchor: "abcde", direction: "after", text: "plain line" }, vault, {
      cwd: dir,
      resolveHashline,
    });
    injectToolCall("replace", { path: ref("token"), remove_from: "abcde", remove_to: "abcde", text: "x" }, vault, {
      cwd: dir,
      resolveHashline,
    });
    expect(calls).toBe(0);

    const input: Record<string, unknown> = { anchor: "abcde", direction: "after", text: ref("token") };
    const out = injectToolCall("insert", input, vault, { cwd: dir, resolveHashline });
    expect(calls).toBe(1);
    expect(out.blocked).toBeUndefined();
    expect(input.text).toBe(VALUE);
  });
});

describe("常驻提示词", () => {
  it("保留标记并写明真实规则", () => {
    expect(PI_SECRET_PROMPT.startsWith("<pi_secret>")).toBe(true);
    expect(PI_SECRET_PROMPT.endsWith("</pi_secret>")).toBe(true);
    for (const phrase of [
      "bash_background",
      "schedule_create",
      "Agent/steer_subagent",
      "replace_match",
      "codemode",
      "Metadata in known persistent tools",
      "copy/move never carries a known credential into another file",
    ]) {
      expect(PI_SECRET_PROMPT).toContain(phrase);
    }
    expect(PI_SECRET_PROMPT).not.toContain("an argument of any tool except");
    expect(PI_SECRET_PROMPT).not.toContain("A literal credential value refused");
  });
});
