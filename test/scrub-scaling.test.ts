import { describe, expect, it } from "vitest";
import { maskEnvLines, maskShapes, scrubText, type SecretProvider } from "../src/scrub.ts";

// 全部使用合成输入；测试不读取保管库、配置或会话文件。
const REDACTED = "{{sec:redacted}}";
const emptyVault: SecretProvider = { values: () => [], findByValue: () => undefined };
const ref = (name: string) => `{{sec:${name}}}`;

// 运行时拼接的合成凭据形状，避免把真实格式字面量写进测试源码。
const providerToken = "ghp_" + "q1w2e3r4t5y6u7i8o9p0a1s2d3f4g5h6j7k8";
const bearerToken = "Kx7Lm2Np9Rs4Wt6Vz8Ab3Cd5E";
const urlPassword = "Tq7Rm2Np9Rs4";
const strictValue = "Zx7Qm2Np9Rs4";
// 合法的 ref 名字（纯小写/数字），但本身也是一个可被 shape pass 识别的 token。
const credentialLikeRefName = `ghp_${"a1b2c3d4e5f6".repeat(3)}`;

/** 统计目标文本上 indexOf/lastIndexOf 的扫描距离；只处理这里用到的非负偏移与默认值。 */
function measureTextScan<T>(text: string, run: () => T): { result: T; scanned: number } {
  const originalIndexOf = String.prototype.indexOf;
  const originalLastIndexOf = String.prototype.lastIndexOf;
  let scanned = 0;

  String.prototype.indexOf = function (this: string, search: string, position?: number): number {
    const result = originalIndexOf.call(this, search, position);
    if (String(this) === text) {
      const from = position ?? 0;
      scanned += (result >= 0 ? result - from : text.length - from) + search.length;
    }
    return result;
  } as typeof String.prototype.indexOf;

  String.prototype.lastIndexOf = function (this: string, search: string, position?: number): number {
    const result = originalLastIndexOf.call(this, search, position);
    if (String(this) === text) {
      const from = position ?? text.length - 1;
      scanned += (result >= 0 ? from - result : from + 1) + search.length;
    }
    return result;
  } as typeof String.prototype.lastIndexOf;

  try {
    return { result: run(), scanned };
  } finally {
    String.prototype.indexOf = originalIndexOf;
    String.prototype.lastIndexOf = originalLastIndexOf;
  }
}

/** 统计 Array#some 的回调次数，抓住对全部已有 ref spans 逐行/逐匹配的重复扫描。 */
function measureSomeChecks<T>(run: () => T): { result: T; checks: number } {
  const original = Array.prototype.some;
  let checks = 0;
  Array.prototype.some = function (
    this: unknown[],
    predicate: (value: unknown, index: number, array: unknown[]) => unknown,
    thisArg?: unknown,
  ): boolean {
    return original.call(
      this,
      (value: unknown, index: number, array: unknown[]) => {
        checks++;
        return predicate.call(thisArg, value, index, array);
      },
      thisArg,
    );
  } as typeof Array.prototype.some;
  try {
    return { result: run(), checks };
  } finally {
    Array.prototype.some = original;
  }
}

describe("maskEnvLines section and path semantics", () => {
  it("handles first/subsequent headers, inline override/restore, config promotion, and CRLF", () => {
    const input = [
      "=== a/.env ===",
      "DB_PASSWORD=hunter",
      "src/App.java:7:DB_PASSWORD=hunter",
      "DB_PASSWORD=hunter",
      "=== conf/app.yml ===",
      "password: plainword",
      "prod/.env:3:DB_PASSWORD=plainword",
      "password: plainword",
    ].join("\r\n");
    const expectedText = [
      "=== a/.env ===",
      "DB_PASSWORD={{sec:redacted}}",
      "src/App.java:7:DB_PASSWORD=hunter",
      "DB_PASSWORD={{sec:redacted}}",
      "=== conf/app.yml ===",
      "password: plainword",
      "prod/.env:3:DB_PASSWORD={{sec:redacted}}",
      "password: plainword",
    ].join("\r\n");

    expect(maskEnvLines(input, "prefixed")).toEqual({ text: expectedText, hits: 3, adopted: [] });
  });

  it("promotes config mode to whole on an inline .env line without changing neighbours", () => {
    const input = [
      "=== conf/app.yml ===",
      "password: plainword",
      "prod/.env:3:DB_PASSWORD=plainword",
      "password: plainword",
    ].join("\r\n");
    const expectedText = [
      "=== conf/app.yml ===",
      "password: plainword",
      "prod/.env:3:DB_PASSWORD={{sec:redacted}}",
      "password: plainword",
    ].join("\r\n");

    expect(maskEnvLines(input, "config")).toEqual({ text: expectedText, hits: 1, adopted: [] });
  });

  it("whole mode masks headless key-value text and preserves CRLF and benign settings", () => {
    const input = "DB_PASSWORD=hunter\r\nMAX_TOKENS=4096\r\nAPI_TOKEN=plainword\r\n";
    expect(maskEnvLines(input, "whole")).toEqual({
      text: `DB_PASSWORD=${REDACTED}\r\nMAX_TOKENS=4096\r\nAPI_TOKEN=${REDACTED}\r\n`,
      hits: 2,
      adopted: [],
    });
  });
});

describe("maskShapes ref-span stability across passes", () => {
  it("recomputes spans after earlier passes shrink the text", () => {
    const existing = ref(credentialLikeRefName);
    const input = [
      providerToken,
      existing,
      `Authorization: Bearer ${bearerToken}`,
      existing,
      `postgres://admin:${urlPassword}@db.internal/app`,
      `api_key = ${strictValue}`,
    ].join("\n");
    const out = maskShapes(input, undefined, { strict: true });

    expect(out.hits).toBe(4);
    expect(out.text.split(existing)).toHaveLength(3);
    for (const secret of [providerToken, bearerToken, urlPassword, strictValue]) {
      expect(out.text).not.toContain(secret);
    }
    expect(out.text).toContain(`postgres://admin:${REDACTED}@db.internal/app`);
    expect(maskShapes(out.text, undefined, { strict: true })).toEqual({ text: out.text, hits: 0, adopted: [] });
  });
});

describe("scaling regressions", () => {
  it("maskEnvLines whole mode does not reverse-scan the whole text per key-value line", () => {
    const lineCount = 1200;
    const benignCount = Math.ceil(lineCount / 4);
    const lines = Array.from({ length: lineCount }, (_, i) =>
      i % 4 === 0 ? `MAX_TOKENS=${1024 + i}` : `DB_PASSWORD=value${i}abc`,
    );
    const input = lines.join("\n");
    const { result, scanned } = measureTextScan(input, () => maskEnvLines(input, "whole"));

    expect(result.hits).toBe(lineCount - benignCount);
    expect(result.text).toContain("MAX_TOKENS=1024");
    expect(result.text).not.toContain("value1199abc");
    expect(scanned).toBeLessThan(input.length * 12 + 2000);
  });

  it("maskEnvLines prefixed mode stays linear on headless sensitive-name lines", () => {
    const lineCount = 1200;
    const input = Array.from({ length: lineCount }, (_, i) => `DB_PASSWORD=value${i}abc`).join("\n");
    const { result, scanned } = measureTextScan(input, () => maskEnvLines(input, "prefixed"));

    expect(result).toEqual({ text: input, hits: 0, adopted: [] });
    expect(scanned).toBeLessThan(input.length * 12 + 2000);
  });

  it("maskEnvLines prefixed mode stays linear with a single first-line header", () => {
    const lineCount = 1200;
    const input = [
      "=== a/.env ===",
      ...Array.from({ length: lineCount }, (_, i) => `DB_PASSWORD=value${i}abc`),
    ].join("\n");
    const { result, scanned } = measureTextScan(input, () => maskEnvLines(input, "prefixed"));

    expect(result.hits).toBe(lineCount);
    expect(result.text.startsWith(`=== a/.env ===\nDB_PASSWORD=${REDACTED}\n`)).toBe(true);
    expect(result.text).not.toContain("value1199abc");
    expect(scanned).toBeLessThan(input.length * 12 + 2000);
  });

  it("maskEnvLines keeps many existing refs intact without rescanning all spans per line", () => {
    const count = 750;
    const rows = Array.from({ length: count }, (_, i) => [ref(`r${i}`), `DB_PASSWORD=value${i}abc`]).flat();
    const input = ["=== a/.env ===", ...rows].join("\n");
    const expected = ["=== a/.env ===", ...rows.map((row, i) => (i % 2 === 0 ? row : `DB_PASSWORD=${REDACTED}`))].join("\n");
    const { result, checks } = measureSomeChecks(() => maskEnvLines(input, "prefixed"));

    expect(result).toEqual({ text: expected, hits: count, adopted: [] });
    expect(checks).toBeLessThan(20 * count * 3);
  });

  it("maskShapes avoids full-span scans per shape hit with many refs present", () => {
    const count = 600;
    const refs = Array.from({ length: count }, (_, i) => ref(`r${i}`)).join(" ");
    const input = `${refs}\n${Array.from({ length: count }, () => providerToken).join("\n")}`;
    const { result, checks } = measureSomeChecks(() => maskShapes(input));

    expect(result.hits).toBe(count);
    expect(result.text).not.toContain(providerToken);
    expect(checks).toBeLessThan(20 * count * 2);
  });

  it("full scrubText stays linear in prefixed mode with refs and env lines", () => {
    const count = 500;
    const refs = Array.from({ length: count }, (_, i) => ref(`r${i}`)).join(" ");
    const envLines = Array.from({ length: count }, (_, i) => `DB_PASSWORD=value${i}abc`).join("\n");
    const input = ["=== a/.env ===", refs, envLines].join("\n");
    const { result, scanned } = measureTextScan(input, () => {
      const measured = measureSomeChecks(() => scrubText(input, emptyVault, { shapes: true, envLines: "prefixed" }));
      return measured;
    });

    expect(result.result.hits).toBe(count);
    expect(result.result.text).toContain(ref("r0"));
    expect(result.result.text).not.toContain("value0abc");
    expect(scanned).toBeLessThan(input.length * 12 + 2000);
    expect(result.checks).toBeLessThan(20 * count * 2);
  });
});
