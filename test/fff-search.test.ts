import { describe, expect, it } from "vitest";
import { injectToolCall, scrubToolResult } from "../src/glue.ts";
import { Vault } from "../src/vault.ts";

function search(toolName: string, text: string, row = text) {
  return {
    toolName,
    content: [{ type: "text", text }],
    structuredContent: {
      ok: true, kind: "grep", text,
      results: [{ path: "app.ts", matchLines: [3], lines: [{ line: 3, text: row, anchor: "abcde" }] }],
    },
  };
}

describe("FFF 搜索结果", () => {
  const opts = { fileReads: true };
  it.each(["grep_ff", "multi_grep_ff"])("%s 保留安全的结构化行和锚点", (toolName) => {
    const input = search(toolName, " 3:│ abcde│  hello", "  hello");
    const result = scrubToolResult(input, new Vault("search"), opts);
    expect(result.structuredContent).toEqual(input.structuredContent);
    expect(result.hits).toBe(0);
  });

  it("find_ff 保留可直接读取的路径，路径被遮蔽时不返回原值", () => {
    const vault = new Vault("search");
    const name = ["private", "sample", "folder"].join("-");
    const path = `${name}/file.ts`;
    const result = {
      toolName: "find_ff", content: [{ type: "text", text: path }],
      structuredContent: { ok: true, kind: "find", text: path, results: [{ path }] },
    };
    expect(scrubToolResult(result, vault, opts).structuredContent).toEqual(result.structuredContent);
    vault.add("sample", name, "prompt");
    const masked = scrubToolResult(result, vault, opts);
    expect(masked.structuredContent).toBeUndefined();
    expect(JSON.stringify(masked)).not.toContain(name);
  });
  it("单独遮蔽脚本可见的字段，展示结果被遮蔽时不带回原始分行", () => {
    const vault = new Vault("search");
    const value = ["private", "fixture", "value"].join("-");
    vault.add("sample", value, "prompt");
    const dataOnly = scrubToolResult(search("grep_ff", "visible", value), vault, opts);
    expect(dataOnly.hits).toBeGreaterThan(0);
    expect(JSON.stringify(dataOnly)).not.toContain(value);
    const masked = scrubToolResult(search("grep_ff", value), vault, opts);
    expect(masked.structuredContent).toBeUndefined();
    expect(JSON.stringify(masked)).not.toContain(value);
  });

  it("文件分组中的敏感赋值不经脚本分行泄漏", () => {
    const value = ["orchard", "plum", "cloud"].join("-");
    const row = "DB_PASSWORD=" + value;
    const input = search("grep_ff", "=== .env ===\n 3:│ abcde│" + row, row);
    const output = scrubToolResult(input, new Vault("search"), opts);
    expect(output.hits).toBeGreaterThan(0);
    expect(output.structuredContent).toBeUndefined();
    expect(JSON.stringify(output)).not.toContain(value);
  });
  it("grep 也保留经过检查的结构化结果，搜索参数不展开凭据引用", () => {
    const vault = new Vault("search");
    const grepInput = search("grep", "ordinary");
    expect(scrubToolResult(grepInput, vault, opts).structuredContent).toEqual(grepInput.structuredContent);
    for (const name of ["grep_ff", "find_ff", "multi_grep_ff"]) {
      const input = { pattern: ["{{", "sec:", "sample", "}}"].join("") };
      expect(injectToolCall(name, input, vault).blocked?.reason).toContain("path or pattern");
    }
  });
});
