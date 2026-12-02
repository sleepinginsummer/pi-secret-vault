// 只使用合成测试数据，输出耗时；不读取本机保管库或会话。
import { performance } from "node:perf_hooks";
import { scrubDeep } from "../src/scrub.ts";
import { Vault } from "../src/vault.ts";

const vault = new Vault("scrub-benchmark");
for (let i = 0; i < 64; i++) {
  vault.add(`fixture_${i}`, `fixture-${i.toString().padStart(4, "0")}-${"Ab3Cd4Ef5Gh6".repeat(3)}`, "prompt");
}
const payload = Array.from({ length: 300 }, (_, i) => ({
  role: i % 2 ? "assistant" : "user",
  content: [{ type: "text", text: `第 ${i} 条测试消息：${"用于性能测试的普通文本，不包含凭据。".repeat(12)}` }],
}));
const samples = [];
for (let i = 0; i < 7; i++) {
  const started = performance.now();
  const out = scrubDeep(payload, vault, { shapes: false });
  samples.push(performance.now() - started);
  if (out.hits !== 0) throw new Error("合成普通文本被意外遮蔽");
}
const sorted = samples.slice(1).sort((a, b) => a - b);
console.log(JSON.stringify({
  secrets: vault.size(),
  messages: payload.length,
  medianMs: Number(((sorted[2] + sorted[3]) / 2).toFixed(2)),
  samplesMs: samples.map(ms => Number(ms.toFixed(2))),
}));
