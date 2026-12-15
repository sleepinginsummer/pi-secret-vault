import type { ExtensionAPI, ExtensionCommandContext } from "@earendil-works/pi-coding-agent";
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename } from "node:path";
import { dropSessionVault, sessionScope, vaultForSession, type Vault } from "./vault.ts";
import { isValidName } from "./refs.ts";
import { promptMaskedSecret } from "./masked-input.ts";
import { applyRemark, forgetStored, renameStored, saveSecret, syncVault } from "./persist.ts";
import { isEnabled, setEnabled } from "./state.ts";
import { secretLabel } from "./preview.ts";
import { canShowMenu, entryRows, secretRows, selectList, statusLine } from "./menu.ts";
import type { PublicEntry } from "./vault.ts";
import { chooseName, inspectPath, parseDotenv, resolvePathInput } from "./env-file.ts";
import { chooseAssignments, pickFile, type ChoiceRow } from "./file-import.ts";
import { isLikelySecret } from "./entropy.ts";

/** The public entry carries its own preview; short values fall back to the digest. */
const labelOf = (e: PublicEntry): string => e.preview ?? `sha256:${e.fingerprint}`;

const SEC_USAGE =
  "usage: /sec [add <name> | add-from-file [path] | list | save <name> | remove <name> | rename <old> <new> | remark <name> [text] | restore <name> | off | on]";

// Argument form. The MENU is the primary surface — `/sec` with no arguments opens it — and
// this list exists as the escape hatch for scripting, for headless sessions where there is no
// menu to draw, and for the completion provider. `test` used to be here; it printed one entry
// with a timestamp, which is now a column in the list, so it was redundant and confusingly
// named (it never contacted any provider, so "test" invited an expectation it never met).
const VERBS = ["add ", "add-from-file ", "list", "save ", "remove ", "rename ", "remark ", "restore ", "off", "on"];

/**
 * One dispatcher rather than eight commands: pi's `registerCommand` takes a bare
 * name, and a single `/sec` means one autocomplete surface and one place where a
 * new verb can be added without touching the registry.
 */
export function registerCommands(pi: ExtensionAPI): void {
  pi.registerCommand("sec", {
    description: "This session's secrets — opens a menu; or add | list | remove | rename | remark | restore | off | on",
    getArgumentCompletions: (prefix: string) => {
      const trimmed = prefix.trim();
      const items = VERBS.map((v) => ({ value: v, label: `/sec ${v.trim()}` })).filter(
        (i) => trimmed.length === 0 || i.value.startsWith(trimmed),
      );
      return items.length ? items : null;
    },
    handler: async (args, ctx) => {
      const v = vaultForSession(sessionScope(ctx));
      syncVault(v);
      await runSecCommand((args ?? "").trim(), v, ctx);
      if (ctx.hasUI) ctx.ui.setStatus("pi-secret", `sec: ${v.size()} active`);
    },
  });
}

/**
 * The question `/sec off` used to skip.
 *
 * `/sec remove` asked before deleting ONE value while `/sec off` deleted EVERY value in the
 * session and asked nothing — the more destructive verb was the unguarded one, and the menu's
 * toggle reached the same action with no guard at all. Both doors go through here.
 *
 * Declining means the whole operation is cancelled, not just the clearing: the question is
 * "clean all keys AND disable sec?", so "no" leaves the extension on with its values spendable.
 *
 * Two cases skip the question. An empty vault has nothing to lose, and asking there is pure
 * ceremony. A context with no UI cannot ask, and silently refusing to disable would be a worse
 * failure than the one this guard prevents — headless `/sec off` keeps working.
 */
async function confirmClearAll(ctx: ExtensionCommandContext, vault: Vault): Promise<boolean> {
  if (!ctx.hasUI || vault.size() === 0) return true;
  return ctx.ui.confirm("Disable pi-secret", "CLEAN ALL KEYS, and disable SEC?");
}

export async function runSecCommand(
  input: string,
  vault: Vault,
  ctx: ExtensionCommandContext,
): Promise<void> {
  const [verb = "", ...rest] = input.split(/\s+/);
  const arg = rest.join(" ").replace(/^sec:/, "");
  switch (verb) {
    case "":
      // No arguments: the menu, when there is a terminal to draw one in. Otherwise the same
      // content as plain text, so headless and scripted use still work.
      if (canShowMenu(ctx)) {
        await runSecMenu(ctx, vault);
        return;
      }
      const off = !isEnabled(vault.scope());
      const header = off
        ? "pi-secret is OFF for this session — refs do not expand and no values are stored."
        : `pi-secret is ON — ${vault.size()} secret(s) this session.`;
      ctx.ui.notify(`${header}\n${formatSecretList(vault.entries())}\n${SEC_USAGE}`, "info");
      return;

    case "help":
      ctx.ui.notify(SEC_USAGE, "info");
      return;

    case "list": {
      ctx.ui.notify(formatSecretList(vault.entries()), "info");
      return;
    }

    case "add": {
      // Validate BEFORE prompting: a bad name must cost the user nothing, and must
      // never reach the masked prompt (which would ask them to paste a value we
      // could not then store).
      if (!isValidName(arg)) {
        ctx.ui.notify(`invalid name (want /^[a-z][a-z0-9_-]{0,63}$/) — ${SEC_USAGE}`, "warning");
        return;
      }
      const value = await promptMaskedSecret(ctx, `Value for sec:${arg} — paste is fine, it is never echoed`);
      if (value === undefined) {
        ctx.ui.notify("cancelled — nothing was stored", "info");
        return;
      }
      try {
        const saved = saveSecret(vault, arg, value, "prompt");
        const entry = vault.get(arg)!;
        ctx.ui.notify(
          `added sec:${entry.name} · ${labelOf(entry)} · len ${entry.length} · ${saved.note}`,
          saved.persisted ? "info" : "warning",
        );
      } catch (error) {
        ctx.ui.notify(`not stored: ${error instanceof Error ? error.message : String(error)}`, "error");
      }
      return;
    }

    case "save": {
      // Promote something captured this session (a paste, a value from output) to the vault.
      const current = vault.get(arg);
      if (!current) {
        ctx.ui.notify(`sec:${arg} is not in this session`, "warning");
        return;
      }
      vault.remove(arg);
      const saved = saveSecret(vault, arg, current.value, current.source, undefined, current.remark);
      ctx.ui.notify(`sec:${arg} — ${saved.note}`, saved.persisted ? "info" : "warning");
      return;
    }

    case "remove": {
      const stored = vault.get(arg)?.tier === "ambient";
      const removed = vault.remove(arg);
      if (stored) {
        try {
          forgetStored(arg);
        } catch (error) {
          ctx.ui.notify(`sec:${arg} is still stored: ${error instanceof Error ? error.message : String(error)}`, "error");
          return;
        }
      }
      ctx.ui.notify(
        removed ? `forgot sec:${arg}` : `sec:${arg} was not in the vault`,
        removed ? "info" : "warning",
      );
      return;
    }

    case "rename": {
      const [from = "", to = ""] = arg.split(/\s+/).map((s) => s.replace(/^sec:/, ""));
      try {
        // rename() returns false for unknown/invalid/taken but THROWS on a
        // shell-variable collision, so both channels have to be handled.
        const stored = vault.get(from)?.tier === "ambient";
        const ok = vault.rename(from, to);
        if (ok && stored) renameStored(from, to);
        ctx.ui.notify(
          ok
            ? `sec:${from} is now sec:${to}`
            : `could not rename sec:${from} (unknown, invalid, or sec:${to} already exists)`,
          ok ? "info" : "warning",
        );
      } catch (error) {
        ctx.ui.notify(error instanceof Error ? error.message : String(error), "warning");
      }
      return;
    }

    case "remark": {
      const name = (rest[0] ?? "").replace(/^sec:/, "");
      const result = applyRemark(vault, name, rest.slice(1).join(" "));
      if (!result.ok) {
        ctx.ui.notify(result.reason, "warning");
        return;
      }
      ctx.ui.notify(result.remark ? `sec:${name} remark: ${result.remark}` : `sec:${name} remark cleared`, "info");
      return;
    }

    case "restore": {
      const [{ restoreSecret }, { copyToClipboard }] = await Promise.all([
        import("./restore.ts"),
        import("@earendil-works/pi-coding-agent"),
      ]);
      // The RESULT is the user's only feedback. restoreSecret returns { ok:false,
      // reason } without notifying when the name is unknown, and discarding it made
      // `/sec restore <typo>` completely silent — the user would then paste whatever
      // was already on the clipboard and believe it was the secret they asked for.
      const outcome = await restoreSecret(arg, vault, {
        copy: copyToClipboard,
        notify: (message, level) => ctx.ui.notify(message, level),
      });
      if (!outcome.ok && outcome.reason) ctx.ui.notify(outcome.reason, "warning");
      return;
    }

    case "add-from-file":
      await addFromFile(ctx, vault, arg);
      return;

    case "off":
      // Ask BEFORE anything changes: a declined answer must leave the extension enabled with
      // its values intact, which is only possible if the prompt comes first.
      if (!(await confirmClearAll(ctx, vault))) return;
      setEnabled(false, vault.scope());
      // The values go too. Leaving them in memory would mean "off" stopped handing out
      // new capabilities while every existing ref stayed spendable, which is not what
      // someone who just typed `/sec off` is asking for. Output scrubbing deliberately
      // stays ON: masking is a filter, not a capability — extra masking can only cost the
      // model context it was going to lose anyway, while un-masking would leak.
      dropSessionVault(vault.scope());
      ctx.ui.notify(
        "pi-secret disabled — refs will not expand, and values were cleared from memory; the encrypted vault is kept. " +
          "Add them again with /sec add if you need them back.",
        "warning",
      );
      return;

    case "on":
      setEnabled(true, vault.scope());
      ctx.ui.notify("pi-secret enabled", "info");
      return;

    default:
      ctx.ui.notify(`unknown subcommand "${verb}" — ${SEC_USAGE}`, "warning");
  }
}

/** The plain-text form of the list, shared by `/sec list` and by a headless `/sec`. */
export function formatSecretList(entries: readonly PublicEntry[]): string {
  if (!entries.length) return "no secrets in this session";
  return entries
    .map(
      (e) =>
        `sec:${e.name} · ${labelOf(e)} · len ${e.length} · ${e.source} · added ${new Date(e.addedAt).toISOString()}${e.remark ? ` · remark: ${e.remark}` : ""}`,
    )
    .join("\n");
}

/**
 * The `/sec` menu loop.
 *
 * Two levels and a loop rather than one long verb string: the top level is what the user sees
 * when they type `/sec`, and every action lives one keypress away from there. Rename and
 * removal use the BUILT-IN input and confirm dialogs instead of hand-rolled ones — they need
 * no shortcuts, and reusing them means one less input implementation to keep correct.
 */
export async function runSecMenu(ctx: ExtensionCommandContext, vault: Vault): Promise<void> {
  for (;;) {
    const choice = await selectList(
      ctx,
      "pi-secret",
      secretRows(vault.entries(), { enabled: isEnabled(vault.scope()) }),
      { a: { kind: "add" }, f: { kind: "add-file" }, t: { kind: "toggle" } },
      statusLine(isEnabled(vault.scope()), vault.size()),
    );
    if (!choice) return;
    if (choice.kind === "add") {
      await addViaMenu(ctx, vault);
      continue;
    }
    if (choice.kind === "add-file") {
      await addFromFile(ctx, vault, "");
      continue;
    }
    if (choice.kind === "toggle") {
      if (isEnabled(vault.scope())) {
        // Same guard as the verb form: this shortcut clears the session's values, so it asks
        // the same question. Declining changes nothing.
        if (!(await confirmClearAll(ctx, vault))) continue;
        setEnabled(false, vault.scope());
        dropSessionVault(vault.scope());
        ctx.ui.notify("pi-secret disabled and this session's values were cleared", "warning");
      } else {
        setEnabled(true, vault.scope());
        // Re-enabling never restores values: /sec off cleared them, and silently bringing
        // secrets back would make the switch meaningless.
        ctx.ui.notify("pi-secret enabled — add secrets again with /sec", "info");
      }
      continue;
    }
    if (choice.kind === "entry") {
      await entryMenuLoop(ctx, vault, choice.name);
      continue;
    }
  }
}

async function entryMenuLoop(
  ctx: ExtensionCommandContext,
  vault: Vault,
  name: string,
): Promise<void> {
  for (;;) {
    const current = vault.get(name)?.remark;
    const choice = await selectList(ctx, `sec:${name}`, entryRows(name), {
      c: { kind: "copy", name },
      m: { kind: "remark", name },
      r: { kind: "rename", name },
      d: { kind: "remove", name },
    }, current ? `remark: ${current}` : "no remark");
    if (!choice || choice.kind === "back") return;
    if (!vault.has(name)) {
      // The entry can disappear while this menu is open — `/sec off` clears the vault from the
      // same UI. Offering rename/remove for something that is gone is worse than returning.
      return;
    }
    if (choice.kind === "copy") {
      await runSecCommand(`restore ${name}`, vault, ctx);
      continue;
    }
    if (choice.kind === "remark") {
      const next = await ctx.ui.input(`Remark for sec:${name} — empty clears it`, current ?? "scenario · URL · username");
      if (next === undefined) continue;
      await runSecCommand(`remark ${name} ${next}`, vault, ctx);
      continue;
    }
    if (choice.kind === "rename") {
      const next = await ctx.ui.input(`Rename sec:${name}`, "new name");
      if (next === undefined) continue;
      const target = next.trim().replace(/^sec:/, "");
      if (!isValidName(target)) {
        ctx.ui.notify(`invalid name (want /^[a-z][a-z0-9_-]{0,63}$/)`, "warning");
        continue;
      }
      try {
        await runSecCommand(`rename ${name} ${target}`, vault, ctx);
      } catch {
        /* runSecCommand already reported it */
      }
      // Also back to the list: the title of this menu is the OLD name, which no longer resolves.
      return;
    }
    if (choice.kind === "remove") {
      const ok = await ctx.ui.confirm("Remove secret", `Remove sec:${name}? A saved secret is deleted from the vault as well.`);
      if (ok) await runSecCommand(`remove ${name}`, vault, ctx);
      // Back to the LIST, not to this entry's menu: the entry is gone now, so staying here
      // would leave the user staring at actions for a secret that no longer exists.
      return;
    }
  }
}

/** Add from the menu: name first (validated before any prompt), then the masked value. */
/**
 * spec §12g — ingest assignments from a dotenv file **the user names**.
 *
 * The value path here is `readFileSync` → vault and nothing else. No tool result, message or
 * provider payload ever holds one of these values, which is why §8's scrubbers need no change for
 * this feature: they are not on the path. The model cannot reach this function at all — it is a
 * user command, and the tool registry gains nothing (§12g "no tool", the same reasoning as
 * "no `sec_reveal`").
 */
async function addFromFile(ctx: ExtensionCommandContext, vault: Vault, pathArg: string): Promise<void> {
  const typed = pathArg.trim();
  let path: string | undefined;
  if (typed) {
    path = resolvePathInput(typed, { home: homedir(), cwd: ctx.cwd });
  } else if (canShowMenu(ctx)) {
    path = await pickFile(ctx, "pi-secret — add from a file", { cwd: ctx.cwd, home: homedir() });
    // Cancelled at the picker: nothing was read, so there is nothing to undo.
    if (!path) return;
  } else {
    ctx.ui.notify("usage: /sec add-from-file <path> — the picker needs a terminal", "warning");
    return;
  }

  const found = inspectPath(path);
  if (found.kind !== "file" || found.error) {
    // `missing` carries no error of its own, so it needs its own wording: telling the user a
    // path that does not exist is "not a file" sends them looking for a permissions problem.
    const why =
      found.error ??
      (found.kind === "dir" ? "that is a directory" : found.kind === "missing" ? "no such file" : "not a file");
    ctx.ui.notify(`pi-secret: ${why}: ${path}`, "warning");
    return;
  }

  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch {
    ctx.ui.notify(`pi-secret: cannot read ${path}`, "warning");
    return;
  }

  const parsed = parseDotenv(text);
  if (!parsed.assignments.length) {
    ctx.ui.notify(`pi-secret: no assignments found in ${basename(path)}`, "warning");
    return;
  }
  if (!canShowMenu(ctx)) {
    // Which keys to adopt is the whole point of the feature; deciding it for the user would
    // violate "unticked means absent" in the only way that matters.
    ctx.ui.notify("pi-secret: choosing which keys to add needs a terminal — nothing was added", "warning");
    return;
  }

  // §12g F5: names are decided HERE — against the vault plus the rows already named in this run —
  // so the name on the row is exactly the name that will be created.
  const taken = new Set(vault.names());
  const candidates = parsed.assignments.map((assignment, id) => {
    const choice = chooseName(assignment.key, taken);
    if (choice.name) taken.add(choice.name);
    const notes: string[] = [];
    if (assignment.flags.includes("unexpanded")) notes.push("unexpanded ref — stored as written");
    if (assignment.flags.includes("escapes")) notes.push("escapes stored as written");
    if (choice.name && choice.name !== assignment.key.toLowerCase()) {
      notes.push(`already in vault → ${choice.name}`);
    }
    const row: ChoiceRow = {
      id,
      label: choice.name ?? assignment.key,
      note: choice.reason ?? (notes.length ? notes.join(" · ") : undefined),
      // spec §12g: the classifier decides the DEFAULT view, and `TAB` reveals the rest.
      likely: isLikelySecret(assignment.key, assignment.value),
      disabled: choice.name === undefined,
    };
    return { assignment, id, name: choice.name, row };
  });

  const likely = candidates.filter((c) => c.row.likely).length;
  const counts = [
    `${parsed.assignments.length} assignment${parsed.assignments.length === 1 ? "" : "s"}`,
    likely ? `${likely} look like secret${likely === 1 ? "" : "s"}` : "none look like secrets",
  ];
  if (parsed.duplicates) counts.push(`${parsed.duplicates} duplicate collapsed`);
  if (parsed.skipped) counts.push(`${parsed.skipped} line skipped`);

  // Likely secrets first. A stable sort, so the file's own order survives inside each group —
  // which is what makes the list still readable when the user flips to every row.
  const ordered = [...candidates].sort((a, b) => Number(b.row.likely) - Number(a.row.likely));

  const picked = await chooseAssignments(
    ctx,
    `pi-secret — ${basename(path)}`,
    ordered.map((c) => c.row),
    counts.join(" · "),
  );
  if (!picked.length) return;

  const byId = new Map(candidates.map((c) => [c.id, c]));
  const added: string[] = [];
  const failures: string[] = [];
  for (const id of picked) {
    const chosen = byId.get(id);
    if (!chosen?.name) continue;
    try {
      saveSecret(vault, chosen.name, chosen.assignment.value, "file");
      added.push(`${chosen.name} (len ${chosen.assignment.value.length})`);
    } catch (err) {
      // One key failing must not cost the others (§12g F7).
      failures.push(`${chosen.name}: ${err instanceof Error ? err.message : "could not be added"}`);
    }
  }

  if (added.length) {
    const one = added.length === 1;
    ctx.ui.notify(
      `pi-secret: added ${added.length} secret${one ? "" : "s"} from ${basename(path)} — ${added.join(", ")}`,
      "info",
    );
  }
  for (const failure of failures) ctx.ui.notify(`pi-secret: skipped ${failure}`, "warning");
}

async function addViaMenu(ctx: ExtensionCommandContext, vault: Vault): Promise<void> {
  const entered = await ctx.ui.input("New secret name", "github_token");
  if (entered === undefined) return;
  const name = entered.trim().replace(/^sec:/, "");
  if (!isValidName(name)) {
    ctx.ui.notify(`invalid name (want /^[a-z][a-z0-9_-]{0,63}$/)`, "warning");
    return;
  }
  if (vault.has(name)) {
    ctx.ui.notify(`sec:${name} already exists — rename or remove it first`, "warning");
    return;
  }
  const value = await promptMaskedSecret(ctx, `Value for sec:${name} — paste is fine, it is never echoed`);
  if (value === undefined) {
    ctx.ui.notify("cancelled — nothing was stored", "info");
    return;
  }
  try {
    const saved = saveSecret(vault, name, value, "prompt");
    const entry = vault.get(name)!;
    // Storing a secret while injection is off produces one that cannot be used, and the user
    // would only find out at the point of use. Say so at the point of storage instead.
    ctx.ui.notify(
      isEnabled(vault.scope())
        ? `added sec:${entry.name} · ${labelOf(entry)} · len ${entry.length} · ${saved.note}`
        : `stored sec:${entry.name} · ${labelOf(entry)} · but pi-secret is OFF, so {{sec:${entry.name}}} will NOT expand until you turn it on`,
      isEnabled(vault.scope()) ? "info" : "warning",
    );
  } catch (error) {
    ctx.ui.notify(`not stored: ${error instanceof Error ? error.message : String(error)}`, "error");
  }
}
