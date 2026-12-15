import { describe, expect, it } from "vitest";
import { maskValues } from "../src/scrub.ts";

// 全部使用合成值，不读取或输出真实凭据。
const synthetic = "abcd1234=".repeat(4);
const encoded = Buffer.from(synthetic).toString("hex");
const tailWindow = encoded.slice(-24);

describe("window 扩展去重", () => {
  it("重复长编码不因每个命中重新扫到端点而退化为平方级", () => {
    const input = encoded.repeat(1600);
    const started = performance.now();
    const result = maskValues(input, [synthetic]);
    expect(result).toEqual({ text: "{{sec:redacted}}", hits: 1 });
    expect(performance.now() - started).toBeLessThan(1000);
  });

  it("结尾有换行时连续段仍可快速跳过，不只在全文无空白时生效", () => {
    const input = encoded.repeat(1200) + "\n";
    const started = performance.now();
    const result = maskValues(input, [synthetic]);
    expect(result).toEqual({ text: "{{sec:redacted}}\n", hits: 1 });
    expect(performance.now() - started).toBeLessThan(1000);
  });
});

describe("window 空白边界", () => {
  it("窗口命中跨空白时映射覆盖整段并保留两侧文本", () => {
    const text = `before ${tailWindow.slice(0, 10)}\n${tailWindow.slice(10)} after`;
    expect(maskValues(text, [synthetic])).toEqual({ text: "before {{sec:redacted}} after", hits: 1 });
  });

  it("扩展在空白边界停下，不吞掉相邻的编码字母", () => {
    const split = `${tailWindow.slice(0, 10)}\n${tailWindow.slice(10)}`;
    const text = `deadbeef \n ${split} \n deadbeef`;
    expect(maskValues(text, [synthetic])).toEqual({
      text: "deadbeef \n {{sec:redacted}} \n deadbeef",
      hits: 1,
    });
  });

  it("连续段整体掩一次，空白分隔的段各自保留独立 span", () => {
    expect(maskValues(tailWindow.repeat(3), [synthetic])).toEqual({
      text: "{{sec:redacted}}",
      hits: 1,
    });
    expect(maskValues([tailWindow, tailWindow, tailWindow].join(" \n "), [synthetic])).toEqual({
      text: "{{sec:redacted}} \n {{sec:redacted}} \n {{sec:redacted}}",
      hits: 3,
    });
    expect(maskValues(`${tailWindow}${tailWindow} \n ${tailWindow}${tailWindow}`, [synthetic])).toEqual({
      text: "{{sec:redacted}} \n {{sec:redacted}}",
      hits: 2,
    });
  });

  it("跨空白命中之后同一连续段内仍产生正确的独立掩码", () => {
    const split = `${tailWindow.slice(0, 12)} \n ${tailWindow.slice(12)}`;
    const text = `${split}${tailWindow} \n ${tailWindow}${tailWindow}`;
    expect(maskValues(text, [synthetic])).toEqual({
      text: "{{sec:redacted}} \n {{sec:redacted}}",
      hits: 2,
    });
  });
});
