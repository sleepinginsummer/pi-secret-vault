# pi-secret-vault

> 基于 [kslamph/pi-secret](https://github.com/kslamph/pi-secret) 0.5.0 修改。
>
> 安装本项目：`pi install git:github.com/sleepinginsummer/pi-secret-vault`（下文的安装命令指向上游）。
>
> 与上游的差异：
>
> - **少猜测**：默认只自动遮蔽保管库里的值，以及能自证格式的内容（服务商令牌、PEM 私钥、JWT、
>   `Authorization` 头、连接串密码）。普通源码不按字段名遮蔽，熵值猜测默认关闭。
> - **凭据文件才看字段名**：`.env`、`credentials` 等按字段名遮蔽；`application.yml` 这类配置文件
>   还要判断值本身；`env` / `printenv` 输出同样处理。
> - **加密保管库**：`/sec add`、`sec_request` 和文件导入的值用 AES-256-GCM 保存到
>   `<agentDir>/pi-secret-vault/vault.json`，主密钥在 macOS 钥匙串（其他系统是 0600 密钥文件，
>   只能防止单独读到 vault 文件），所有会话可用。粘贴或输出中捕获的值只留在当前会话，
>   需要时用 `/sec save <name>` 保存。
> - **`--sec-strict`**：恢复到处按字段名遮蔽和熵值猜测，误判会变多。
> - 少于 6 位的值可以使用，但不会在输出中遮蔽；少于 12 位的值只按完整单词匹配。
> - **遵循工具开关**：密钥保护版 `bash` 只替换执行逻辑，不主动启用工具；只读预设和手动关闭的状态在初始化、重载后仍然保留。
>
> **已知缺口：** 没存进保管库、格式不明显、又写在普通源码里的密码（如 `password = "abc12345"`）
> 不会被遮蔽，会发给模型服务商。把它存进保管库，或打开 `--sec-strict`。
>
> `npm run corpus -- <目录>` 用真实代码扫描规则，输出只含位置和长度。
>
> 脱敏匹配规则在保管库的值、名字和顺序不变时复用；新增、替换、重命名、删除或清空会使缓存失效。
> 两个发送前检查阶段均保留，检查中刚捕获的凭据也会用于后续字段。缓存只在内存中，旧版本可随标识一起回收。
> `npm run bench:scrub` 使用 64 个合成凭据和 300 条普通消息，对比匹配规则处理的耗时，不读取本机凭据或会话。
> 该基准关闭格式识别以单独衡量值匹配开销；首轮预热后，输出后六轮的中位数。
> 下文是上游说明；其中“只保留在当前会话”和“粘贴时猜测”的描述以上面为准。
>
> - **大输出快照**：超过 256 KiB 且运行在支持内置 TypeScript 的本地 Node（不在 `node_modules` 下）时，
>   `tool_result` 快照由 `node:worker_threads` 子线程读取、脱敏并原地改写；它只收到当前会话的
>   `名/值/source` 快照，在独立 Vault 中运行 `scrubText`/`vaultAdopter`，主线程只按原名称安全合入
>   新采用的凭据。主线程与 worker 用 `lstat` 文件身份（dev/ino/size/mtime/ctime）验证同一路径，
>   失败时只在身份匹配时删除文件，并同步清掉 `fullOutputPath` 与 `full_output_path`。小文件、没有路径、
>   旧 Node 或无原生 TS 解析能力的发布包 `node_modules` 保留原同步路径；原生 TS 可用时 worker 初始化
>   错误也只会失败关闭，不会回退主线程重算。

> **多会话与消费方（本 fork）：**
>
> - 同一工作目录复用扩展工厂时，开关、拒绝记忆、告警、活动 vault 与未保存的临时值按会话文件
>   （无文件时按 session id）隔离；缺少会话身份会明确报错，不会回退到共享作用域。`/sec off`
>   只清当前会话；同一文件重新打开按新会话重置，SDK `/reload` 保留该会话状态。
> - review 脱敏与后台命令的引用展开使用各自会话的 vault，输出/错误/唤醒文本经失败关闭脱敏。
>   旧宿主若没有 `pi.events` 背景能力协议，含 `{{sec:…}}` 的 `bash_background` 会被明确阻止，
>   不会执行字面模板；review 也拿不到脱敏闭包，调用方应按失败关闭处理。前台 bash、工具参数、
>   文件写回以及 Hashline/Codemode 的引用规则不变。

**Give the agent your API keys without ever showing it your API keys.**

pi-secret is an extension for the [pi](https://pi.dev/) coding agent. You paste a
credential once; from then on the model uses it by *name* — `{{sec:github_token}}` — and the real value is
substituted only at the moment the command runs.

Nothing else changes. Your token is not in the prompt, not in the request body, not in the session
file, not in `/export`, not in a resumed transcript. But the command that needs it still works.

> **Scope, since 0.4:** the protection is one-directional — it covers what goes **to** the provider,
> and nothing else. Text the model itself produced is stored and displayed exactly as the model wrote
> it. There is no `message_end` rewrite and no compaction-summary amendment, so if a value ever
> reaches the model (you turned `sec-file-reads` off, or a tool the scrubber does not cover printed
> one) and the model repeats it, that repeat stays in the transcript — while still never being sent
> anywhere. See [Security model](#security-model--read-this).

```
you:    /sec add github_token          →  paste it once, masked
model:  curl -H "Authorization: Bearer {{sec:github_token}}" https://api.github.com/user
        └─ the shell gets the real token; the model only ever sees that line
```

If a command echoes the token back in its output, the model reads `{{sec:github_token}}` again — not `***`, not a
redaction marker. It can hand that straight to its next command, which is the whole point: masking
that destroys the name breaks the round trip, so this one doesn't.

## Install

```sh
pi install npm:pi-secret
```

Other ways in:

```sh
pi install /path/to/pi-secret                    # working checkout
pi install git:github.com/kslamph/pi-secret      # straight from git
pi -e npm:pi-secret                              # try it ephemerally, no install
```

## Quick start

```
/sec add github_token      masked prompt; paste, press enter
/sec                       the menu: what's stored, and what you can do with it
```

Then just tell the agent to use it. It reads `{{sec:NAME}}` and runs
`curl -H "Authorization: Bearer {{sec:github_token}}" https://api.github.com/user`. To see the value yourself, use
`/sec` → the entry → **Copy value to clipboard** (`/sec restore github_token` headless). It goes to
the clipboard and nowhere else — not to the input line, because an editor line is text you submit,
and that would put it back in the transcript.

## What it does

- **Masked entry.** `/sec add` shows a pi dialog where every character renders as a bullet. The
  value never reaches a rendered node, so there is no frame to screenshot.
- **Refs, not replacements.** `{{sec:NAME}}` works in bash commands and tool arguments. The value is
  injected into the child process's environment for that one call — `process.env` itself stays clean,
  so one command's secret cannot reach another concurrent command.
- **Round-trip masking.** Values are masked by *equality* — including base64, hex, URL-encoded and
  uppercase-hex forms — and by *shape*: provider prefixes (`ghp_`, `sk-`, `AKIA…`, `xox…`, `glpat-`,
  `npm_`, `hf_`, Stripe, SendGrid), PEM blocks (including a paste that stopped before the END line),
  JWTs, and `password=` / `api_key:` / `token:` pairs.
- **Capture on paste.** Paste a credential into the conversation by accident and it is captured into
  the vault and rewritten to a ref *before* anything is persisted. A receipt line names it — the
  name, length and a masked preview, never the value.
- **It asks before it guesses.** A capture backed by a provider prefix, a keyword (`password=`,
  `--token x`, `密码：…`), or a flag is applied silently. One backed only by *shape* — a long
  random-looking run with no keyword near it — shows a dialog first, listing what it found, how long
  it is, and its fingerprint, and your text is not touched until you answer. Declining leaves the
  text exactly as you typed it and is remembered for the session, so the same token does not ask
  twice. `--sec-confirm-guess=false` restores the older always-capture behaviour. Where there is no
  dialog to answer with (`pi --print`), a shape-only match is left alone rather than applied
  unattended.
- **Chinese prompts work.** 密码 / 口令 / 密钥 / 令牌 / 私钥 are recognised with the forms they actually
  take in a sentence (是, 为, 设为, 改为, and the full-width colon).
- **Import from a file.** `/sec add-from-file` reads a `.env` you name, lists what it found, and adds
  the ones you tick. It shows variable *names* only, hides what does not look like a secret (`TAB`
  reveals everything), and reads nothing until you type a path. Your file is never written to.
- **File reads are masked too.** `read`, `grep`, `find` and `ls` output has credential shapes masked
  by default (`--sec-file-reads=false` to opt out).
- `grep_ff`、`multi_grep_ff` 和 `find_ff` 的结构化结果也经过凭据检查。展示文本命中遮蔽规则时，脚本只收到遮蔽后的文本，避免从分行或路径取回原值。搜索工具的路径和模式不展开凭据引用。
- **Session-scoped.** Values live in memory, keyed to one session file. They survive `/reload` and
  are gone on `/new`, `/fork`, `/resume` and exit. `/sec off` clears them immediately, and asks first.
- **Autocomplete.** Typing the ref prefix in the editor completes from the vault — names only, never
  values.
- **Model-facing list.** `sec_list` tells the model which names exist, with the length. No part of a
  value is included — the masked preview you see in `/sec list` is for humans only, because the
  tool's output is sent to the provider and a head-and-tail slice is still part of the secret. There
  is no reveal tool, and there never will be one.

## `/sec`

With no arguments it opens a menu, so you never have to remember a subcommand:

```
─ pi-secret — this session only ──────────────────────────────

  ON · refs expand · output scrubbed · 2 secrets this session

  ❯ gh_pat                    ghp_A1b2…Q7R8 · len 40 · paste · 2m ago
    db_url                    sha256:a1b2c3d4 · len 41 · prompt · 1h ago

    Add a secret…                                              a
    Add from a file…                                           f
    Turn pi-secret off (clears these secrets)                  t

 ↑/↓ move · enter select · a/f/t shortcuts · esc close
```

Enter on a secret opens what you can do with it:

| Row | Key | What it does |
|---|---|---|
| Copy value to clipboard | `c` | The only way to see the value. Clipboard only — never the editor line. |
| Rename… | `r` | Validated before anything moves. |
| Remove from this session | `d` | Asks for confirmation first. |
| Back | `esc` | |

The argument form works everywhere, including headless sessions:

| Form | Effect |
|---|---|
| `/sec add <name>` | Masked prompt, then store. This session only. |
| `/sec add-from-file [path]` | Pick a `.env` (or pass a path), tick the variables to add. |
| `/sec list` | Name, masked preview, length, source and age, one per line. |
| `/sec rename <old> <new>` | Rename, or `/sec remove <name>` to forget it. |
| `/sec restore <name>` | Copy the value to the clipboard. |
| `/sec off` / `/sec on` | Stop or resume. `off` clears this session's values, after a confirmation. |

## How it works

Three ideas, and the interesting one is the third:

1. **A vault, in memory only.** Never written to the session JSONL, custom entries, tool `details`,
   logs or temp files. Keyed by session file, so `/reload` keeps it and `/new` does not.
2. **A reference the model can read but not resolve.** The model writes the ref; that text is what
   gets persisted, so every transcript, export and resume carries the ref.
3. **Expansion at the last moment.** For a bash call, the ref is rewritten to a per-call environment
   variable that exists only in that child process.

Every **outbound** surface is then scrubbed as a backstop: `tool_result`, `context` and
`before_provider_request`, plus pi's truncated-output snapshots (a bash result pi spills to a file and
hands the model a path to — it reaches the endpoint one turn later, through the model's own `read`).

Inbound is deliberately untouched. `message_end` and `session_compact` are not hooked: a message or a
compaction summary the model wrote is persisted verbatim, because the guarantee is about the bytes
that leave the machine, not about the bytes on disk. The canary suite pins both halves.

*Why it is built this way* — and what each layer is actually load-bearing for — is in
[`docs/superpowers/specs/2026-09-12-pi-secret-design.md`](docs/superpowers/specs/2026-09-12-pi-secret-design.md).

## Security model — read this

**Defending against:** an endpoint that *records* what you send it. A reseller, a random
OpenAI-compatible proxy, a gateway with retention, a human reading logs. The token must not be in the
bytes that leave the machine, nor in the transcript that would reveal it on a later turn.

**The boundary is the request, not the disk.** pi-secret masks what it hands the provider and does
not touch what came back. Nothing the model authors — assistant text, tool-call arguments, a
compaction summary — is rewritten before it is stored, so your transcript is exactly the conversation
you had. The price is explicit: if a value ever reaches the model, its echo is your problem again, not
pi-secret's. The outbound net still applies to that echo on the next turn, so it cannot travel.

**Not defending against:** an endpoint that *actively attacks* you by steering the model to
exfiltrate. That is not solvable at this layer, and pretending otherwise would be worse than saying
so:

- `bash` gives the model your user's full read access — `~/.aws/credentials`, `~/.ssh`,
  `~/.pi/agent/auth.json`, any `.env` in the repo.
- A ref is a capability handle. Whoever can direct the model can spend it, and can reconstruct a
  value with shell slicing (`printf '%s' "$VAR" | cut -c1-8`), because masking matches whole known
  values.
- Values are delivered through the child's environment, which is readable at `/proc/<pid>/environ`
  by anything running as you, for as long as the command runs.
- pi ships no sandbox by design.

For a hostile endpoint the answer is a sandbox boundary with egress substitution — see pi's
`docs/containerization.md` (the `sbx` pattern). pi-secret complements that; it does not replace it.

### Known gaps

1. **Image and other binary content is never filtered.** pi hands the model a screenshot as base64;
   rewriting that string is not masking, it is corruption, and a corrupted image is rejected by the
   provider (`400 invalid_request` — measured 2026-10-10, where an AWS-key shape matched inside the
   base64 and took the next request down with it). So binary payloads pass through byte-identical and
   pi-secret says so when it happens. **A secret visible inside a screenshot still reaches the
   provider**, because redacting pixels needs OCR and this layer has none. Masking the prose around
   an image still works.
2. **Transformed secrets can escape masking.** `base64 | cut` in combination, hashing, or a slice
   taken mid-encoding degrades to masked-up-to-the-wrap. Shape matching is hygiene, not a boundary.
3. **`!` user-bash output is not captured** into the vault.
4. **A child process's environment is readable by the same user** (above) — a file-descriptor
   handoff would avoid it and needs spawn support from pi.
5. **File imports are dotenv only** — no JSON/YAML/INI, and no `$VAR` interpolation: values are
   stored exactly as written and flagged when they contain an unexpanded reference.

## Development

```sh
npm test             # unit, component and integration tests
npm run typecheck    # tsc --noEmit
npm run test:canary  # end-to-end: assert the outbound net, then sweep the filesystem
```

The canary suite is the gate that matters: it drives real sessions and asserts on what actually
leaves the machine, including the provider payload — pi-ai's real providers invoke `options.onPayload`
and the faux provider does not, so the harness injects that callback itself. A separate sweep then
greps every session, snapshot and temp file for the canary and fails the build on a hit.

## License

MIT
