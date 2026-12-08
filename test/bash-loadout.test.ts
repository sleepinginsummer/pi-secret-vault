import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

// 可对安装中的 SDK 复核同一用例，覆盖宿主升级后工具注册行为的变化。
const { createAgentSession, createBashToolDefinition, DefaultResourceLoader, ModelRuntime, SessionManager, SettingsManager } =
  await import(process.env.PI_SECRET_TEST_SDK_PATH ?? "@earendil-works/pi-coding-agent") as
    typeof import("@earendil-works/pi-coding-agent");
import { describe, expect, it } from "vitest";
import { registerSecureBash } from "../src/tools/bash.ts";
import { Vault } from "../src/vault.ts";

describe("密钥 bash 的启用状态", () => {
  it.each([false, true])("初始化与重载保留 bash 开关：%s", async (bashEnabled) => {
    const cwd = mkdtempSync(join(tmpdir(), "pi-secret-bash-loadout-"));
    let session: Awaited<ReturnType<typeof createAgentSession>>["session"] | undefined;
    try {
      const vault = new Vault("bash-loadout-test");
      const settingsManager = SettingsManager.inMemory({});
      const modelRuntime = await ModelRuntime.create({
        authPath: join(cwd, "auth.json"),
        modelsPath: null,
        refreshOnCreate: false,
      });
      const resourceLoader = new DefaultResourceLoader({
        cwd,
        agentDir: cwd,
        settingsManager,
        noExtensions: true,
        noSkills: true,
        noPromptTemplates: true,
        noThemes: true,
        noContextFiles: true,
        extensionFactories: [(pi: ExtensionAPI) => {
          // 复现真实插件在 session_start 才替换 bash 的顺序，不加载真实保管库。
          pi.on("session_start", (_event, ctx) => {
            registerSecureBash(pi, ctx.cwd, { vault: () => vault });
          });
        }, (pi: ExtensionAPI) => {
          // Pi Web 的宿主 bash 默认不激活；密钥插件稍后注册时会优先接管同名工具。
          pi.registerTool({
            ...createBashToolDefinition(cwd),
            defaultActive: false,
          });
        }],
      });
      await resourceLoader.reload();
      ({ session } = await createAgentSession({
        cwd,
        agentDir: cwd,
        modelRuntime,
        settingsManager,
        sessionManager: SessionManager.inMemory(cwd),
        resourceLoader,
      }));
      const selected = ["read", "grep", "find", "ls", ...(bashEnabled ? ["bash"] : [])];
      session.setActiveToolsByName(selected);
      await session.bindExtensions({ mode: "rpc" });
      expect(session.getActiveToolNames().includes("bash")).toBe(bashEnabled);

      await session.reload();
      expect(session.getActiveToolNames().includes("bash")).toBe(bashEnabled);

      // 替换后的工具仍可由用户显式开启，并能正常执行命令。
      session.setActiveToolsByName([...selected, "bash"]);
      const tool = session.agent.state.tools.find((entry) => entry.name === "bash");
      expect(tool).toBeDefined();
      const result = await tool!.execute("bash-loadout-test", { command: "printf loadout-ok" });
      expect(result.content).toContainEqual({ type: "text", text: "loadout-ok" });
    } finally {
      session?.dispose();
      rmSync(cwd, { recursive: true, force: true });
    }
  });
});
