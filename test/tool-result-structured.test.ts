import { existsSync, mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { scrubDeepFailClosed, scrubOutputSnapshot, scrubToolResult, vaultAdopter } from "../src/glue.ts";
import { envLineMode, scrubDeep, scrubText } from "../src/scrub.ts";
import { dropSessionVault, vaultForSession, Vault } from "../src/vault.ts";

// 全部使用运行时拼出的合成值，不读取或输出本机保管库与会话。
const ref = (name: string) => `{{sec:${name}}}`;
const fixture = (tag: string) => `${tag}-${"synthetic-part-".repeat(3)}`;
const shapeToken = () =>
  `ghp_${Array.from({ length: 36 }, (_, i) => "aB3cD4eF5gH6"[i % 12]).join("")}`;

function readResult(overrides: Record<string, unknown> = {}) {
  return {
    ok: true,
    kind: "read",
    path: "src/sample.ts",
    text: "hello",
    lines: [{ line: 1, text: "hello", anchor: "abcde", rendered: "abcde│hello" }],
    totalLines: 1,
    startLine: 1,
    nextOffset: null,
    truncated: false,
    blockedByLongLine: false,
    hadUtf8DecodeErrors: false,
    notices: [],
    ...overrides,
  };
}

describe("工具结果的结构化字段", () => {
  it("read(anchors:true) 干净时保留全部字段且不复制原对象", () => {
    const structuredContent = readResult();
    const input = {
      toolName: "read",
      content: [{ type: "text", text: "abcde│hello" }],
      structuredContent,
      input: { path: "src/sample.ts" },
    };
    const out = scrubToolResult(input, new Vault("structured-clean"), { fileReads: true });
    expect(out.structuredContent).toBe(structuredContent);
    expect(out.hits).toBe(0);
    expect(out.content).toBe(input.content);
  });

  it("只在结构化字段出现的敏感内容也会被遮蔽，并保留安全的行与锚点", () => {
    const vault = new Vault("structured-only");
    const value = fixture("private");
    vault.add("sample", value, "prompt");
    const input = {
      toolName: "read",
      content: [{ type: "text", text: "visible" }],
      structuredContent: readResult({
        text: "visible",
        lines: [{ line: 1, text: value, anchor: "abcde", rendered: `abcde│${value}` }],
        notices: [`note ${value}`],
      }),
      input: { path: "src/sample.ts" },
    };
    const out = scrubToolResult(input, vault, { fileReads: true });
    expect(out.hits).toBeGreaterThan(0);
    expect(JSON.stringify(out)).not.toContain(value);
    expect(out.structuredContent).toBeDefined();
    const structured = out.structuredContent as typeof input.structuredContent;
    expect(structured.lines[0]?.text).toBe(ref("sample"));
    expect(structured.lines[0]?.rendered).toBe(`abcde│${ref("sample")}`);
    expect(structured.lines[0]?.anchor).toBe("abcde");
    // 输入对象不被写回。
    expect(input.structuredContent.lines[0]?.text).toBe(value);
  });

  it("grep 分行结果按所属文件路径做按键名脱敏，不因缺少前缀而泄漏", () => {
    const value = "plain-fixture-value";
    const row = `DB_PASSWORD=${value}`;
    const text = `=== .env ===\n 3:│ abcde│${row}`;
    const input = {
      toolName: "grep",
      content: [{ type: "text", text }],
      structuredContent: {
        ok: true,
        kind: "grep",
        text,
        matches: 1,
        files: 1,
        truncated: false,
        results: [
          {
            path: ".env",
            matchLines: [3],
            lines: [{ line: 3, text: row, anchor: "abcde", rendered: `abcde│${row}` }],
            hadUtf8DecodeErrors: false,
          },
        ],
      },
      input: { pattern: "DB_PASSWORD" },
    };
    const out = scrubToolResult(input, new Vault("grep-context"), { fileReads: true });
    expect(out.hits).toBeGreaterThan(0);
    expect(JSON.stringify(out)).not.toContain(value);
    expect(out.structuredContent).toBeDefined();
    const structured = out.structuredContent as typeof input.structuredContent;
    expect(structured.results[0]?.lines[0]?.text).toBe(`DB_PASSWORD=${ref("redacted")}`);
    expect(structured.results[0]?.path).toBe(".env");
  });

  it("结构化行缺少文件路径依据时退回安全文本", () => {
    const value = "plain-fixture-value";
    const row = `DB_PASSWORD=${value}`;
    const input = {
      toolName: "grep",
      content: [{ type: "text", text: `=== .env ===\n 3:│ abcde│${row}` }],
      structuredContent: {
        ok: true,
        kind: "grep",
        text: "visible",
        matches: 1,
        files: 1,
        truncated: false,
        results: [
          {
            matchLines: [3],
            lines: [{ line: 3, text: row, anchor: "abcde" }],
            hadUtf8DecodeErrors: false,
          },
        ],
      },
      input: { pattern: "DB_PASSWORD" },
    };
    const out = scrubToolResult(input, new Vault("grep-no-path"), { fileReads: true });
    expect(out.structuredContent).toBeUndefined();
    expect(JSON.stringify(out)).not.toContain(value);
  });

  it("bash 截断输出的结构化字段被脱敏，快照成功清理时路径保持一致", () => {
    const vault = new Vault("bash-structured");
    const value = fixture("private");
    vault.add("sample", value, "prompt");
    const dir = mkdtempSync(join(tmpdir(), "pi-secret-structured-"));
    try {
      const snapshot = join(dir, "full.log");
      const raw = `before ${value} after`;
      writeFileSync(snapshot, raw);
      const input = {
        toolName: "bash",
        content: [{ type: "text", text: raw }],
        details: { truncation: {}, fullOutputPath: snapshot },
        structuredContent: {
          output: raw,
          truncated: true,
          full_output_path: snapshot,
          exit_code: 0,
          wall_time_seconds: 1.2,
        },
        input: { command: "cat synthetic.log" },
      };
      const out = scrubToolResult(input, vault, { fileReads: true });
      expect(out.hits).toBeGreaterThan(0);
      expect(JSON.stringify(out)).not.toContain(value);
      expect(out.structuredContent).toMatchObject({
        truncated: true,
        full_output_path: snapshot,
        exit_code: 0,
        wall_time_seconds: 1.2,
      });
      expect((out.structuredContent as { output: string }).output).toBe(`before ${ref("sample")} after`);
      expect((out.details as { fullOutputPath: string }).fullOutputPath).toBe(snapshot);

      scrubOutputSnapshot(out.details, vault, undefined, envLineMode("bash", input.input));
      expect(readFileSync(snapshot, "utf8")).not.toContain(value);
      expect((out.structuredContent as { full_output_path: string }).full_output_path).toBe(snapshot);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("快照清理失败删除指向时同步删除结构化结果里的路径", () => {
    const dir = mkdtempSync(join(tmpdir(), "pi-secret-structured-missing-"));
    try {
      const missing = join(dir, "missing.log");
      const input = {
        toolName: "bash",
        content: [{ type: "text", text: "truncated text" }],
        details: { fullOutputPath: missing },
        structuredContent: {
          output: "truncated text",
          truncated: true,
          full_output_path: missing,
          exit_code: 0,
          wall_time_seconds: 1,
        },
        input: { command: "echo synthetic" },
      };
      const out = scrubToolResult(input, new Vault("bash-link"), { fileReads: true });
      expect((out.structuredContent as { full_output_path: string }).full_output_path).toBe(missing);
      scrubOutputSnapshot(out.details, new Vault("bash-link"), undefined, envLineMode("bash", input.input));
      expect((out.details as { fullOutputPath?: string }).fullOutputPath).toBeUndefined();
      expect((out.structuredContent as { full_output_path?: string }).full_output_path).toBeUndefined();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("结构化结果里的路径指针被脱敏改写时整体退回安全文本", () => {
    const vault = new Vault("bash-path");
    const value = fixture("private");
    vault.add("sample", value, "prompt");
    const input = {
      toolName: "bash",
      content: [{ type: "text", text: "visible" }],
      structuredContent: {
        output: "visible",
        truncated: true,
        full_output_path: `/tmp/${value}/full.log`,
        exit_code: 0,
        wall_time_seconds: 1,
      },
      input: { command: "echo visible" },
    };
    const out = scrubToolResult(input, vault, { fileReads: true });
    expect(out.structuredContent).toBeUndefined();
    expect(JSON.stringify(out)).not.toContain(value);
  });

  it("异常降级用非 undefined 的安全 details 覆盖原值，并丢弃结构化结果", () => {
    const vault = new Vault("fail-closed");
    const value = fixture("private");
    vault.add("sample", value, "prompt");
    vi.spyOn(vault, "values").mockImplementation(() => {
      throw new Error("synthetic failure");
    });
    const input = {
      toolName: "read",
      content: [{ type: "text", text: `visible ${value}` }],
      details: { preview: value },
      structuredContent: readResult({ text: value }),
      input: { path: "src/sample.ts" },
    };
    const out = scrubToolResult(input, vault, { fileReads: true });
    expect(out.content).toEqual([{ type: "text", text: ref("redacted") }]);
    expect(out.details).toBeNull();
    expect(out.structuredContent).toBeUndefined();
    expect(JSON.stringify(out)).not.toContain(value);
  });

  it("二进制内容原样跳过并退回安全文本，不返回不可验证的结构化结果", () => {
    const value = fixture("private");
    const data = Buffer.from(value).toString("base64");
    const input = {
      toolName: "read",
      content: [
        { type: "image", data, mimeType: "image/png" },
        { type: "text", text: "note" },
      ],
      structuredContent: { type: "image", data, mimeType: "image/png", note: "note" },
      input: { path: "shot.png" },
    };
    const out = scrubToolResult(input, new Vault("binary"), { fileReads: true });
    expect(out.content[0]).toBe(input.content[0]);
    expect(out.structuredContent).toBeUndefined();
    expect(out.skippedBinary).toBeGreaterThan(0);
  });

  it("FFF 保持既有退化规则：结构化结果含二进制负载时只返回安全文本", () => {
    const big = "A".repeat(2048);
    const input = {
      toolName: "grep_ff",
      content: [{ type: "text", text: "visible" }],
      structuredContent: {
        ok: true,
        kind: "grep",
        text: "visible",
        matches: 1,
        files: 1,
        results: [
          {
            path: "app.ts",
            matchLines: [1],
            lines: [{ line: 1, text: big, anchor: "abcde" }],
          },
        ],
      },
    };
    const out = scrubToolResult(input, new Vault("fff-binary"), { fileReads: true });
    expect(out.structuredContent).toBeUndefined();
    expect(out.skippedBinary).toBeGreaterThan(0);
  });

  it("新发现的凭据不因字段先后顺序漏掉编码形式", () => {
    const token = shapeToken();
    const encoded = Buffer.from(token).toString("base64");
    const vault = new Vault("order-reverse");
    const out = scrubDeep({ encoded, raw: token }, vault, {
      shapes: true,
      adopt: (hit) => {
        vault.add("discovered", hit.value, "output");
        return "discovered";
      },
    });
    expect(out.value).toEqual({ encoded: ref("discovered"), raw: ref("discovered") });
    expect(out.hits).toBe(2);
  });

  it("工具结果跨字段发现凭据后重扫正文与结构化字段", () => {
    const token = shapeToken();
    const encoded = Buffer.from(token).toString("base64");
    const vault = new Vault("order-tool");
    const input = {
      toolName: "read",
      content: [{ type: "text", text: `encoded ${encoded} end` }],
      structuredContent: readResult({
        text: "visible",
        lines: [{ line: 1, text: token, anchor: "abcde", rendered: `abcde│${token}` }],
      }),
      input: { path: "src/sample.ts" },
    };
    const out = scrubToolResult(input, vault, {
      fileReads: true,
      adopt: (hit) => {
        vault.add("discovered", hit.value, "output");
        return "discovered";
      },
    });
    expect(JSON.stringify(out)).not.toContain(token);
    expect(JSON.stringify(out)).not.toContain(encoded);
    expect(out.hits).toBeGreaterThanOrEqual(3);
    expect((out.content[0] as { text: string }).text).toBe(`encoded ${ref("discovered")} end`);
    const structured = out.structuredContent as { lines: Array<{ text: string; rendered: string }> };
    expect(structured.lines[0]?.text).toBe(ref("discovered"));
    expect(structured.lines[0]?.rendered).toBe(`abcde│${ref("discovered")}`);
  });

  it("无命中时不复制对象，对象被改写或保管库变化后仍重新检查", () => {
    const value = fixture("private");
    const vault = new Vault("cow");
    const input = { role: "user", content: [{ type: "text", text: `ordinary ${value}` }] };
    const clean = scrubDeep(input, vault, { shapes: false });
    expect(clean.hits).toBe(0);
    expect(clean.value).toBe(input);
    expect(clean.value.content).toBe(input.content);

    vault.add("late", value, "prompt");
    const masked = scrubDeep(input, vault, { shapes: false });
    expect(masked.hits).toBeGreaterThan(0);
    expect(JSON.stringify(masked.value)).not.toContain(value);
    expect(JSON.stringify(input)).toContain(value);

    const second = fixture("second");
    const changing = new Vault("cow-mutable");
    changing.add("second", second, "prompt");
    const mutable = { text: "ordinary" };
    expect(scrubDeep(mutable, changing, { shapes: false }).hits).toBe(0);
    mutable.text = `contains ${second}`;
    const changed = scrubDeep(mutable, changing, { shapes: false });
    expect(changed.hits).toBeGreaterThan(0);
    expect(changed.value.text).not.toContain(second);
  });

  it(" scrubDeepFailClosed 仍保持失败关闭", () => {
    const vault = new Vault("fail-closed-deep");
    vi.spyOn(vault, "values").mockImplementation(() => {
      throw new Error("synthetic failure");
    });
    const errors: string[] = [];
    const out = scrubDeepFailClosed({ text: "visible" }, vault, { shapes: true }, (cls) => errors.push(cls));
    expect(out.value).toEqual({ text: ref("redacted") });
    expect(errors).toEqual(["Error"]);
  });

  it("干净缓存键区分 shapes/strict/envLines，孤立代理字符不产生摘要碰撞", () => {
    const token = shapeToken();
    const optioned = new Vault("cache-options");
    expect(scrubText(token, optioned, { shapes: false })).toEqual({ text: token, hits: 0 });
    expect(scrubText(token, optioned, { shapes: true }).hits).toBeGreaterThan(0);

    const envText = `DB_PASSWORD=${"plain-fixture-value"}`;
    expect(scrubText(envText, optioned, { shapes: true })).toEqual({ text: envText, hits: 0 });
    expect(scrubText(envText, optioned, { shapes: true, envLines: "whole" }).hits).toBeGreaterThan(0);

    const strictText = `password=${"plain-fixture-value"}`;
    expect(scrubText(strictText, optioned, { shapes: true, strict: false })).toEqual({ text: strictText, hits: 0 });
    expect(scrubText(strictText, optioned, { shapes: true, strict: true }).hits).toBeGreaterThan(0);

    const replacement = `prefix-long-${String.fromCharCode(0xfffd)}-suffix-long`;
    const lone = `prefix-long-${String.fromCharCode(0xd800)}-suffix-long`;
    const surrogate = new Vault("cache-surrogate");
    surrogate.add("sample", replacement, "prompt");
    expect(scrubText(lone, surrogate, { shapes: false })).toEqual({ text: lone, hits: 0 });
    expect(scrubText(replacement, surrogate, { shapes: false })).toEqual({ text: ref("sample"), hits: 1 });
  });

  it("write 的 Hashline 自动预览按 .env 来源遮蔽按键名赋值", () => {
    const value = "plain-fixture-value";
    const preview = `--- Auto-read (hashline anchors) ---\nabcde│DB_PASSWORD=${value}`;
    const input = {
      toolName: "write",
      content: [
        { type: "text", text: "Wrote .env" },
        { type: "text", text: preview },
      ],
      input: { path: "/repo/.env", content: `DB_PASSWORD=${value}\n` },
    };
    expect(envLineMode("write", { path: "/repo/.env" })).toBe("whole");
    expect(envLineMode("edit", { path: "config/app.yaml" })).toBe("config");
    const out = scrubToolResult(input, new Vault("write-preview"), { fileReads: true });
    expect(out.hits).toBeGreaterThan(0);
    expect(JSON.stringify(out)).not.toContain(value);
    expect((out.content[1] as { text: string }).text).toContain("--- Auto-read (hashline anchors) ---");
    expect((out.content[1] as { text: string }).text).toContain(`abcde│DB_PASSWORD=${ref("redacted")}`);
  });

  it("Hashline 编辑工具的结构化 diff 与锚点行按 .env 来源脱敏", () => {
    const value = "plain-fixture-value";
    const row = `DB_PASSWORD=${value}`;
    const input = {
      toolName: "replace",
      content: [{ type: "text", text: "Successfully replaced in .env." }],
      structuredContent: {
        ok: true,
        kind: "edit",
        verb: "replaced",
        classification: "applied",
        path: ".env",
        text: "Successfully replaced in .env.",
        diff: `+abcde│${row}`,
        warnings: [],
        hints: [],
        firstChangedLine: 1,
        anchors: [{ line: 1, text: row, anchor: "abcde", rendered: `abcde│${row}` }],
        anchorsOmitted: false,
      },
      input: { path: ".env", remove_from: "abcde", remove_to: "abcde", text: row },
    };
    const out = scrubToolResult(input, new Vault("hashline-edit"), { fileReads: true });
    expect(out.hits).toBeGreaterThan(0);
    expect(JSON.stringify(out)).not.toContain(value);
    expect(out.structuredContent).toBeDefined();
    const structured = out.structuredContent as { diff: string; anchors: Array<{ text: string; rendered: string }> };
    expect(structured.diff).not.toContain(value);
    expect(structured.anchors[0]?.text).toBe(`DB_PASSWORD=${ref("redacted")}`);
    expect(structured.anchors[0]?.rendered).toBe(`abcde│DB_PASSWORD=${ref("redacted")}`);
  });

  it("大快照交给 worker 线程脱敏首尾敏感行并正常采纳凭据，期间定时器可运行", async () => {
    const dir = mkdtempSync(join(tmpdir(), "pi-secret-large-async-"));
    try {
      const vault = new Vault("bash-large-async");
      const existing = fixture("private");
      vault.add("sample", existing, "prompt");
      const token = shapeToken();
      const snapshot = join(dir, "large.log");
      const fill = "ordinary log line without secrets 0123456789 abcdefghijklmnopqrstuvwxyz\n".repeat(20_000);
      writeFileSync(snapshot, `head ${existing} ${token}\n${fill}tail ${existing} ${token}\n`);
      const input = {
        toolName: "bash",
        content: [{ type: "text", text: `truncated ${existing}` }],
        details: { truncation: {}, fullOutputPath: snapshot },
        structuredContent: {
          output: "truncated output",
          truncated: true,
          full_output_path: snapshot,
          exit_code: 0,
          wall_time_seconds: 1,
        },
        input: { command: "cat synthetic-large.log" },
      };
      const out = scrubToolResult(input, vault, { fileReads: true });
      const adoptedNames: string[] = [];
      let ticks = 0;
      const timer = setInterval(() => {
        ticks++;
      }, 1);
      try {
        const pending = scrubOutputSnapshot(
          out.details,
          vault,
          vaultAdopter(vault),
          envLineMode("bash", input.input),
          (name) => adoptedNames.push(name),
        );
        expect(pending).toBeInstanceOf(Promise);
        await pending;
      } finally {
        clearInterval(timer);
      }
      expect(ticks).toBeGreaterThan(0);
      const scrubbed = readFileSync(snapshot, "utf8");
      expect(scrubbed).not.toContain(existing);
      expect(scrubbed).not.toContain(token);
      expect(scrubbed.startsWith(`head ${ref("sample")} ${ref("github")}\n`)).toBe(true);
      expect(scrubbed.endsWith(`tail ${ref("sample")} ${ref("github")}\n`)).toBe(true);
      expect(adoptedNames).toEqual(["github"]);
      expect(vault.findByValue(token)?.name).toBe("github");
      expect(vault.findByValue(token)?.source).toBe("output");
      expect((out.details as { fullOutputPath?: string }).fullOutputPath).toBe(snapshot);
      expect((out.structuredContent as { full_output_path?: string }).full_output_path).toBe(snapshot);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("大快照采用名称与并发修改冲突时失败关闭并清理路径与结构化指针", async () => {
    const dir = mkdtempSync(join(tmpdir(), "pi-secret-large-conflict-"));
    try {
      const vault = new Vault("bash-large-conflict");
      const token = shapeToken();
      const snapshot = join(dir, "large.log");
      const fill = "ordinary log line without secrets 0123456789 abcdefghijklmnopqrstuvwxyz\n".repeat(20_000);
      writeFileSync(snapshot, `head ${token}\n${fill}tail ${token}\n`);
      const input = {
        toolName: "bash",
        content: [{ type: "text", text: "truncated output" }],
        details: { truncation: {}, fullOutputPath: snapshot },
        structuredContent: {
          output: "truncated output",
          truncated: true,
          full_output_path: snapshot,
          exit_code: 0,
          wall_time_seconds: 1,
        },
        input: { command: "cat synthetic-large.log" },
      };
      const out = scrubToolResult(input, vault, { fileReads: true });
      const adoptedNames: string[] = [];
      const pending = scrubOutputSnapshot(
        out.details,
        vault,
        vaultAdopter(vault),
        envLineMode("bash", input.input),
        (name) => adoptedNames.push(name),
      );
      expect(pending).toBeInstanceOf(Promise);
      const concurrent = fixture("concurrent");
      vault.add("github", concurrent, "prompt");
      await pending;
      expect(vault.resolve("github")).toBe(concurrent);
      expect(vault.findByValue(token)).toBeUndefined();
      expect(adoptedNames).toEqual([]);
      expect((out.details as { fullOutputPath?: string }).fullOutputPath).toBeUndefined();
      expect((out.structuredContent as { full_output_path?: string }).full_output_path).toBeUndefined();
      expect(existsSync(snapshot)).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("大快照完成时会话已关闭则不向旧 vault 重新灌入凭据", async () => {
    const dir = mkdtempSync(join(tmpdir(), "pi-secret-large-closed-"));
    const scope = join(dir, "synthetic-session.jsonl");
    try {
      const vault = vaultForSession(scope);
      const token = shapeToken();
      const snapshot = join(dir, "large.log");
      const fill = "ordinary log line without secrets 0123456789 abcdefghijklmnopqrstuvwxyz\n".repeat(20_000);
      writeFileSync(snapshot, `head ${token}\n${fill}tail ${token}\n`);
      const details: Record<string, unknown> = { fullOutputPath: snapshot };
      const pending = scrubOutputSnapshot(
        details,
        vault,
        vaultAdopter(vault),
        envLineMode("bash", { command: "cat synthetic-large.log" }),
      );
      expect(pending).toBeInstanceOf(Promise);
      dropSessionVault(scope);
      await pending;
      expect(vault.size()).toBe(0);
      expect(vault.findByValue(token)).toBeUndefined();
      expect(details.fullOutputPath).toBeUndefined();
      expect(existsSync(snapshot)).toBe(false);
    } finally {
      dropSessionVault(scope);
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("没有原生 TS worker 能力时大快照回退原同步路径", () => {
    const descriptor = Object.getOwnPropertyDescriptor(process.features, "typescript");
    if (!descriptor || !descriptor.configurable) return;
    const dir = mkdtempSync(join(tmpdir(), "pi-secret-large-fallback-"));
    try {
      Object.defineProperty(process.features, "typescript", { value: undefined, configurable: true });
      const vault = new Vault("bash-large-fallback");
      const existing = fixture("private");
      vault.add("sample", existing, "prompt");
      const snapshot = join(dir, "large.log");
      const fill = "ordinary log line without secrets 0123456789 abcdefghijklmnopqrstuvwxyz\n".repeat(20_000);
      writeFileSync(snapshot, `head ${existing}\n${fill}tail ${existing}\n`);
      const details = { fullOutputPath: snapshot };
      const pending = scrubOutputSnapshot(details, vault, vaultAdopter(vault), envLineMode("bash", { command: "cat synthetic.log" }));
      expect(pending).toBeUndefined();
      const scrubbed = readFileSync(snapshot, "utf8");
      expect(scrubbed).not.toContain(existing);
      expect(scrubbed.startsWith(`head ${ref("sample")}\n`)).toBe(true);
      expect(scrubbed.endsWith(`tail ${ref("sample")}\n`)).toBe(true);
      expect(details.fullOutputPath).toBe(snapshot);
    } finally {
      Object.defineProperty(process.features, "typescript", descriptor);
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("主线程 lstat 后路径被替换时 worker 拒绝处理且失败清理不删除新文件", async () => {
    const dir = mkdtempSync(join(tmpdir(), "pi-secret-large-replaced-"));
    try {
      const vault = new Vault("bash-large-replaced");
      const token = shapeToken();
      const snapshot = join(dir, "large.log");
      const fill = "ordinary log line without secrets 0123456789 abcdefghijklmnopqrstuvwxyz\n".repeat(20_000);
      writeFileSync(snapshot, `head ${token}\n${fill}tail ${token}\n`);
      const input = {
        toolName: "bash",
        content: [{ type: "text", text: "truncated output" }],
        details: { truncation: {}, fullOutputPath: snapshot },
        structuredContent: {
          output: "truncated output",
          truncated: true,
          full_output_path: snapshot,
          exit_code: 0,
          wall_time_seconds: 1,
        },
        input: { command: "cat synthetic-large.log" },
      };
      const out = scrubToolResult(input, vault, { fileReads: true });
      const pending = scrubOutputSnapshot(
        out.details,
        vault,
        vaultAdopter(vault),
        envLineMode("bash", input.input),
      );
      expect(pending).toBeInstanceOf(Promise);
      // 主线程已经完成 lstat，worker 尚未打开文件前把同一路径替换成新文件。
      unlinkSync(snapshot);
      const replacement = `replacement ${fixture("new")}`;
      writeFileSync(snapshot, replacement);
      await pending;
      expect(readFileSync(snapshot, "utf8")).toBe(replacement);
      expect((out.details as { fullOutputPath?: string }).fullOutputPath).toBeUndefined();
      expect((out.structuredContent as { full_output_path?: string }).full_output_path).toBeUndefined();
      expect(vault.findByValue(token)).toBeUndefined();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
