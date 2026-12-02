import { describe, expect, it, vi } from "vitest";
import { scrubDeepFailClosed } from "../src/glue.ts";
import { scrubDeep, scrubText, type SecretProvider } from "../src/scrub.ts";
import { Vault } from "../src/vault.ts";

// 全部使用合成值，避免测试读取或输出本机凭据。
const first = `fixture-first-${"synthetic-part-".repeat(3)}`;
const second = `fixture-second-${"Jk7Lm8No9Pq0".repeat(3)}`;
const ref = (name: string) => `{{sec:${name}}}`;
const forms = (value: string) => {
  const buf = Buffer.from(value);
  const base64 = buf.toString("base64");
  return [value, base64, base64.replace(/=+$/, ""), buf.toString("base64url"), buf.toString("hex"), buf.toString("hex").toUpperCase()];
};
const scrub = (text: string, vault: SecretProvider) => scrubText(text, vault, { shapes: false });

function populatedVault() {
  const vault = new Vault("scrub-cache-test");
  vault.add("first", first, "prompt");
  return vault;
}

describe("脱敏规则复用", () => {
  it("长对话和随后一次请求复用同一套规则", () => {
    const vault = populatedVault();
    const values = vi.spyOn(vault, "values");
    const input = Array.from({ length: 100 }, () => ({ role: "user", content: [{ type: "text", text: first }] }));
    const before = JSON.stringify(input);
    const out = scrubDeep(input, vault, { shapes: false });
    expect(out.hits).toBe(100);
    expect(out.value.every(item => item.content[0].text === ref("first"))).toBe(true);
    expect(JSON.stringify(input)).toBe(before);
    expect(scrub(first, vault)).toEqual({ text: ref("first"), hits: 1 });
    expect(values).toHaveBeenCalledTimes(1);
  });

  it("没有命中时保留文本和零命中数", () => {
    const vault = populatedVault();
    const text = "普通日志内容。".repeat(10_000);
    expect(scrub(text, vault)).toEqual({ text, hits: 0 });
    expect(scrub("", vault)).toEqual({ text: "", hits: 0 });
  });

  it("新增和替换凭据后立即更新所有编码的匹配规则", () => {
    const vault = populatedVault();
    scrub(first, vault);
    vault.add("second", second, "prompt");
    for (const form of forms(second)) expect(scrub(form, vault).text).toBe(ref("second"));
    vault.add("first", second, "prompt");
    for (const form of forms(first)) expect(scrub(form, vault)).toEqual({ text: form, hits: 0 });
    // 重复值继续使用保管库中最先出现的名字。
    for (const form of forms(second)) expect(scrub(form, vault).text).toBe(ref("first"));
  });

  it("重命名、删除重复值的首个名字后使用正确的引用", () => {
    const vault = populatedVault();
    vault.add("alias", first, "prompt");
    expect(scrub(first, vault).text).toBe(ref("first"));
    expect(vault.rename("first", "renamed")).toBe(true);
    expect(scrub(first, vault).text).toBe(ref("alias"));
    expect(vault.remove("alias")).toBe(true);
    for (const form of forms(first)) expect(scrub(form, vault).text).toBe(ref("renamed"));
    expect(vault.remove("renamed")).toBe(true);
    for (const form of forms(first)) expect(scrub(form, vault)).toEqual({ text: form, hits: 0 });
  });

  it("单独重命名后不再产生旧名字", () => {
    const vault = populatedVault();
    scrub(first, vault);
    vault.rename("first", "renamed");
    expect(scrub(first, vault).text).toBe(ref("renamed"));
  });

  it("清空后不复用旧规则，再次新增后能正常遮蔽", () => {
    const vault = populatedVault();
    scrub(first, vault);
    expect(vault.clear()).toBe(1);
    expect(scrub(first, vault)).toEqual({ text: first, hits: 0 });
    vault.add("new_name", first, "prompt");
    expect(scrub(first, vault).text).toBe(ref("new_name"));
  });

  it("备注、来源路径和失败的操作不触发重复构建", () => {
    const vault = populatedVault();
    const values = vi.spyOn(vault, "values");
    scrub(first, vault);
    vault.setRemark("first", "本地测试服务");
    vault.addOrigin("first", "/tmp/synthetic-fixture.env");
    expect(vault.remove("missing")).toBe(false);
    expect(vault.rename("missing", "other")).toBe(false);
    expect(() => vault.add("invalid name", second, "prompt")).toThrow();
    expect(scrub(first, vault).text).toBe(ref("first"));
    expect(values).toHaveBeenCalledTimes(1);
  });

  it("不同会话的同一值使用各自的名字", () => {
    const a = populatedVault();
    const b = new Vault("other-session");
    b.add("other", first, "prompt");
    expect(scrub(first, a).text).toBe(ref("first"));
    expect(scrub(first, b).text).toBe(ref("other"));
    expect(scrub(first, a).text).toBe(ref("first"));
  });

  it("没有缓存接口的提供者仍逐次读取最新值与名字", () => {
    let value = first;
    let name = "initial";
    const provider: SecretProvider = {
      values: () => [value],
      findByValue: candidate => candidate === value ? { name } : undefined,
    };
    expect(scrub(first, provider).text).toBe(ref("initial"));
    name = "renamed";
    expect(scrub(first, provider).text).toBe(ref("renamed"));
    value = second;
    expect(scrub(first, provider).text).toBe(first);
    expect(scrub(second, provider).text).toBe(ref("renamed"));
  });

  it("本次检查中捕获的新凭据同时覆盖当前文本的编码和后续字段", () => {
    const vault = populatedVault();
    scrub(first, vault);
    const discovered = `ghp_${Array.from({ length: 36 }, (_, i) => "aB3cD4eF5gH6"[i % 12]).join("")}`;
    const encoded = Buffer.from(discovered).toString("base64");
    const out = scrubDeep({ capture: `${discovered}\n${encoded}`, later: encoded }, vault, {
      shapes: true,
      adopt: hit => {
        vault.add("discovered", hit.value, "output");
        return "discovered";
      },
    });
    expect(out.value).toEqual({ capture: `${ref("discovered")}\n${ref("discovered")}`, later: ref("discovered") });
    expect(out.hits).toBe(3);
  });

  it("缓存仍支持含空白的编码、截断编码和短值边界", () => {
    const vault = populatedVault();
    scrub(first, vault);
    const encoded = Buffer.from(first).toString("base64");
    const wrapped = encoded.match(/.{1,16}/g)!.join("\n");
    expect(scrub(wrapped, vault).text).toBe(ref("first"));
    expect(scrub(`${encoded.slice(0, -4)} 后面的说明`, vault).text).toBe(`${ref("first")} 后面的说明`);
    vault.add("short", "toy12345", "prompt");
    expect(scrub("toy12345 xtoy12345y", vault).text).toBe(`${ref("short")} xtoy12345y`);
  });

  it("更新缓存时失败仍整体遮蔽，不放行原文", () => {
    const vault = populatedVault();
    scrub(first, vault);
    vault.add("second", second, "prompt");
    vi.spyOn(vault, "values").mockImplementationOnce(() => { throw new Error("synthetic failure"); });
    const onError = vi.fn();
    const out = scrubDeepFailClosed({ text: first, next: second }, vault, { shapes: true }, onError);
    expect(out.value).toEqual({ text: ref("redacted"), next: ref("redacted") });
    expect(onError).toHaveBeenCalledWith("Error");
    // 构建失败没有留下可复用的半成品，下一次仍能正常构建。
    expect(scrub(second, vault).text).toBe(ref("second"));
  });

  it("原有二进制跳过规则和已生成的引用保持不变", () => {
    const vault = populatedVault();
    scrub(first, vault);
    const image = Buffer.from(first).toString("base64");
    const input = { content: [{ type: "image", data: image, mimeType: "image/png" }, { type: "text", text: ref("first") }] };
    const out = scrubDeep(input, vault, { shapes: true });
    expect(out.value).toEqual(input);
    expect(out.hits).toBe(0);
    expect(out.skippedBinary).toBe(1);
  });
});
