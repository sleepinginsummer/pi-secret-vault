import { lstat, open } from "node:fs/promises";
import { parentPort, workerData } from "node:worker_threads";
import { sameSnapshotIdentity, snapshotIdentity, vaultAdopter } from "./glue.ts";
import { scrubText, type EnvLineMode } from "./scrub.ts";
import { Vault, type SecretSource } from "./vault.ts";

export interface SnapshotFileIdentity {
  dev: bigint;
  ino: bigint;
  size: bigint;
  mtimeNs: bigint;
  ctimeNs: bigint;
}

export interface SnapshotVaultEntry {
  name: string;
  value: string;
  source: SecretSource;
}

export interface SnapshotWorkerRequest {
  path: string;
  entries: SnapshotVaultEntry[];
  envLines?: EnvLineMode;
  adopt: boolean;
  identity: SnapshotFileIdentity;
}

export type SnapshotWorkerResponse =
  | { ok: true; adopted: SnapshotVaultEntry[]; file: SnapshotFileIdentity }
  | { ok: false; errorClass: string };


async function processSnapshot(request: SnapshotWorkerRequest): Promise<SnapshotWorkerResponse> {
  const vault = new Vault("snapshot-worker");
  for (const entry of request.entries) {
    vault.add(entry.name, entry.value, entry.source, "session");
  }
  const adoptedNames: string[] = [];
  const adopt = request.adopt ? vaultAdopter(vault, (name) => adoptedNames.push(name)) : undefined;

  const handle = await open(request.path, "r+");
  try {
    const initial = await handle.stat({ bigint: true });
    const initialPath = await lstat(request.path, { bigint: true });
    if (
      !initialPath.isFile() ||
      !sameSnapshotIdentity(snapshotIdentity(initial), request.identity) ||
      !sameSnapshotIdentity(snapshotIdentity(initialPath), request.identity)
    ) {
      throw new Error("snapshot identity changed before open");
    }

    const raw = await handle.readFile({ encoding: "utf8" });
    const scrubbed = scrubText(raw, vault, { shapes: true, adopt, envLines: request.envLines }).text;
    const afterScrub = await handle.stat({ bigint: true });
    const afterScrubPath = await lstat(request.path, { bigint: true });
    if (
      !afterScrubPath.isFile() ||
      !sameSnapshotIdentity(snapshotIdentity(afterScrub), request.identity) ||
      !sameSnapshotIdentity(snapshotIdentity(afterScrubPath), request.identity)
    ) {
      throw new Error("snapshot identity changed during scrub");
    }

    const data = Buffer.from(scrubbed, "utf8");
    await handle.truncate(0);
    let offset = 0;
    while (offset < data.length) {
      const { bytesWritten } = await handle.write(data, offset, data.length - offset, offset);
      if (bytesWritten <= 0) throw new Error("short write");
      offset += bytesWritten;
    }
    const finalPath = await lstat(request.path, { bigint: true });
    if (
      !finalPath.isFile() ||
      finalPath.dev !== request.identity.dev ||
      finalPath.ino !== request.identity.ino ||
      finalPath.size !== BigInt(data.length)
    ) {
      throw new Error("snapshot replaced during write");
    }

    const adopted: SnapshotVaultEntry[] = [];
    for (const name of adoptedNames) {
      const entry = vault.get(name);
      if (entry) adopted.push({ name, value: entry.value, source: entry.source });
    }
    return { ok: true, adopted, file: snapshotIdentity(finalPath) };
  } finally {
    await handle.close();
  }
}

if (parentPort) {
  const port = parentPort;
  void (async () => {
    let response: SnapshotWorkerResponse;
    try {
      response = await processSnapshot(workerData as SnapshotWorkerRequest);
    } catch (error) {
      response = { ok: false, errorClass: error instanceof Error ? error.constructor.name : typeof error };
    }
    port.postMessage(response);
    port.close();
  })();
}
