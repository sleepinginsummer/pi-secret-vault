// 合成数据基准：按规模测 maskEnvLines 与完整 scrubText；不读取本机保管库或任何真实数据。
import { performance } from "node:perf_hooks";
import { maskEnvLines, scrubText } from "../src/scrub.ts";

const syntheticSecret = "fixture-synthetic-value-0001";
const vault = {
  values: () => [syntheticSecret],
  findByValue: (value) => (value === syntheticSecret ? { name: "fixture" } : undefined),
};
const providerToken = "ghp_" + "q1w2e3r4t5y6u7i8o9p0a1s2d3f4g5h6j7k8";
const smallSizes = [200, 400, 800];
// 默认含可复测的 prefixed 事故规模；需要快速冒烟时可用 BENCH_PREFIXED_SIZES=50,100 覆盖。
const prefixedSizes = (process.env.BENCH_PREFIXED_SIZES ?? "4000,8000,16000")
  .split(",")
  .map(Number)
  .filter((n) => Number.isFinite(n) && n > 0);

const envLines = (n) =>
  Array.from({ length: n }, (_, i) =>
    i % 4 === 0 ? `MAX_TOKENS=${1024 + i}` : `DB_PASSWORD=value${i}abc`,
  );

function wholeInput(n) {
  return envLines(n).join("\n");
}

function prefixedHeadlessInput(n) {
  return envLines(n).join("\n");
}

function prefixedFirstHeaderInput(n) {
  return ["=== a/.env ===", ...envLines(n)].join("\n");
}

function scrubInput(n) {
  const refs = Array.from({ length: n }, (_, i) => `{{sec:r${i}}}`).join(" ");
  const shapes = Array.from({ length: Math.max(1, Math.floor(n / 4)) }, () => providerToken).join("\n");
  const env = Array.from({ length: n }, (_, i) => `DB_PASSWORD=value${i}abc`).join("\n");
  return ["=== a/.env ===", refs, shapes, env, `copy=${syntheticSecret}`].join("\n");
}

function measure(n, run, rounds = 3) {
  const out = run();
  run();
  const samples = [];
  for (let i = 0; i < rounds; i++) {
    const started = performance.now();
    run();
    samples.push(performance.now() - started);
  }
  samples.sort((a, b) => a - b);
  return { n, hits: out.hits, medianMs: Number(samples[Math.floor(samples.length / 2)].toFixed(2)) };
}

const result = {
  maskEnvLines: {
    whole: smallSizes.map((n) => measure(n, () => maskEnvLines(wholeInput(n), "whole"))),
    prefixedHeadless: prefixedSizes.map((n) =>
      measure(n, () => maskEnvLines(prefixedHeadlessInput(n), "prefixed")),
    ),
    prefixedFirstHeader: prefixedSizes.map((n) =>
      measure(n, () => maskEnvLines(prefixedFirstHeaderInput(n), "prefixed")),
    ),
  },
  scrubText: smallSizes.map((n) =>
    measure(n, () => scrubText(scrubInput(n), vault, { shapes: true, envLines: "prefixed" })),
  ),
};

console.log(JSON.stringify(result, null, 2));
