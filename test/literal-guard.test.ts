import { beforeEach, describe, expect, it } from "vitest";
import { injectToolCall } from "../src/glue.ts";
import { Vault } from "../src/vault.ts";

// 全部在运行时拼出来：这个文件本身不能带连续数字串或形似凭据的字面量，否则写入它时会被
// 自己的守卫提示（2026-12-06 那两条 bash 就是这么被误拒的）。
const DIGITS = Array.from({ length: 10 }, (_, i) => String(i)).join("");
const ALPHABET = `abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ${DIGITS}`;
/** 6 位纯数字，刚好等于 MIN_SCRUBABLE_LENGTH，是这次误报的形状。 */
const NUMBER_PASSWORD = DIGITS.slice(1, 7);
/** 混合值：字母 + 数字，邻接判定按字母数字一类算。 */
const MIXED_TOKEN = `tok${DIGITS.slice(1, 4)}xyz`;

let vault: Vault;
beforeEach(() => {
  vault = new Vault("guard");
});

const outcome = (toolName: string, input: Record<string, unknown>) => injectToolCall(toolName, input, vault);

describe("literal value guard", () => {
  it("不再因 ASCII 字符逐一枚举成白名单正则的命令报警", () => {
    vault.add("ldw", NUMBER_PASSWORD, "prompt");
    // 复刻 2026-12-06 06:27 / 06:51 那两条 bash 里的字符集写法。
    const command = `case "$TAG" in ''|[!${ALPHABET}_]*|*[!${ALPHABET}_.-]*) exit 1;; esac`;
    expect(command).toContain(NUMBER_PASSWORD);
    expect(outcome("bash", { command, timeout: 25 })).toEqual({ expanded: [], env: {} });
  });

  it("长数字串里的连续 6 位数字不算命中", () => {
    vault.add("ldw", NUMBER_PASSWORD, "prompt");
    expect(outcome("bash", { command: `echo ${DIGITS}${DIGITS}` }).notify).toBeUndefined();
  });

  it.each([
    ["命令行参数", `mysql -uroot -p'${NUMBER_PASSWORD}' -e 'select 1'`],
    ["等号右侧", `printf '%s\\n' "PASSWORD=${NUMBER_PASSWORD}"`],
    ["URL 里的用户口令", `curl -fsS "https://deploy:${NUMBER_PASSWORD}@ci.example.com/ping"`],
    ["下划线拼接的文件名", `cp app.tar backup_${NUMBER_PASSWORD}.tar`],
    ["JSON 字符串", `jq -n '{"password":"${NUMBER_PASSWORD}"}'`],
  ])("被写进%s时只警告，不拦调用", (_label, command) => {
    vault.add("ldw", NUMBER_PASSWORD, "prompt");
    const out = outcome("bash", { command });
    expect(out.blocked).toBeUndefined();
    expect(out.notifyLevel).toBe("warning");
    expect(out.notify).toContain("sec:ldw");
    // 名字可以进提示，值不行。
    expect(out.notify).not.toContain(NUMBER_PASSWORD);
  });

  it("数字值贴在字母上照样警告：字母不是数字的同类，无从判断是拼出来的", () => {
    vault.add("ldw", NUMBER_PASSWORD, "prompt");
    expect(outcome("bash", { command: `echo abc${NUMBER_PASSWORD}def` }).notify).toContain("sec:ldw");
  });

  it("混合值只把字母数字当同类", () => {
    vault.add("api", MIXED_TOKEN, "prompt");
    expect(outcome("bash", { command: `echo x${MIXED_TOKEN}y` }).notify).toBeUndefined();
    expect(outcome("bash", { command: `echo --api-key=${MIXED_TOKEN}` }).notify).toContain("sec:api");
  });

  it("从工具输出里收下来的值仍然不提示", () => {
    vault.add("adopted", NUMBER_PASSWORD, "output");
    expect(outcome("bash", { command: `curl -u deploy:${NUMBER_PASSWORD} https://ci.example.com` }).notify).toBeUndefined();
  });

  it("写文件时同一判定同样生效，且不拦文件写入", () => {
    vault.add("api", MIXED_TOKEN, "prompt");
    const leaking = { path: "config/app.env", content: `API_KEY=${MIXED_TOKEN}\n` };
    const out = outcome("write", leaking);
    expect(out.blocked).toBeUndefined();
    expect(out.notify).toContain("sec:api");
    expect(outcome("write", { path: "src/charset.ts", content: `const charset = "${ALPHABET}";\n` }).notify).toBeUndefined();
  });

  it("引用语法误用照旧拦：只有字面值这一条改成了警告", () => {
    vault.add("api", MIXED_TOKEN, "prompt");
    // 值不是从这个文件读出来的，就不能把 {{sec:api}} 写回去（会存成占位符文本）。
    const out = outcome("write", { path: "config/app.env", content: "API_KEY={{sec:api}}\n" });
    expect(out.blocked?.reason).toContain("pi-secret: a {{sec:NAME}} ref is written into a file only");
    // read/grep/find/ls 的路径里也不能塞引用。
    expect(outcome("read", { path: "{{sec:api}}" }).blocked?.reason).toContain("not a valid path or pattern");
  });
});
