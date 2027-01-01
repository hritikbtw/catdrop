import { Effect } from "effect";
import { OpfsError, type FileHandleLike, type IncomingTransfer, type TransferItem, type WritableLike } from "./types";

const opfsLockReleases = new Map<string, () => void>();

export function opfsHoldLock(name: string): void {
  if (!name || !navigator.locks?.request || opfsLockReleases.has(name)) return;
  let release: (() => void) | null = null;
  const held = new Promise<void>((res) => {
    release = res;
  });
  opfsLockReleases.set(name, release!);
  void navigator.locks.request(`catdrop-opfs-${name}`, { mode: "exclusive" }, () => held).catch(() => {});
}

export function opfsReleaseLock(name: string): void {
  if (!name) return;
  const release = opfsLockReleases.get(name);
  if (release) {
    opfsLockReleases.delete(name);
    release();
  }
}

export async function opfsGetRoot(): Promise<FileSystemDirectoryHandle | null> {
  if (!navigator.storage?.getDirectory) return null;
  try {
    return await navigator.storage.getDirectory();
  } catch {
    return null;
  }
}

export interface OpfsPart {
  name: string;
  handle: FileHandleLike;
  writable: WritableLike;
}

export const opfsCreatePartEffect = (tid: string): Effect.Effect<OpfsPart | null, OpfsError> =>
  Effect.tryPromise({
    try: async () => {
      const root = await opfsGetRoot();
      if (!root) return null;
      const name = `catdrop-part-${tid}`;
      opfsHoldLock(name);
      try {
        const handle = await root.getFileHandle(name, { create: true });
        const writable = await handle.createWritable();
        return {
          name,
          handle: handle as unknown as FileHandleLike,
          writable: writable as unknown as WritableLike,
        };
      } catch {
        opfsReleaseLock(name);
        return null;
      }
    },
    catch: (cause) =>
      new OpfsError({
        message: cause instanceof Error ? cause.message : String(cause),
        cause,
      }),
  });

export async function opfsCreatePart(tid: string): Promise<OpfsPart | null> {
  return Effect.runPromise(opfsCreatePartEffect(tid).pipe(Effect.catch(() => Effect.succeed(null))));
}

export async function opfsRemovePart(name: string): Promise<void> {
  if (!name) return;
  try {
    const root = await opfsGetRoot();
    if (root) await root.removeEntry(name);
  } catch {
    // ignore missing
  } finally {
    opfsReleaseLock(name);
  }
}

export const opfsSweepOrphansEffect: Effect.Effect<void> = Effect.promise(async () => {
  const root = await opfsGetRoot();
  const dir = root as (FileSystemDirectoryHandle & { entries?: () => AsyncIterable<[string, FileSystemHandle]> }) | null;
  if (!dir || typeof dir.entries !== "function") return;
  try {
    for await (const [name] of dir.entries()) {
      if (!name.startsWith("catdrop-part-")) continue;
      if (navigator.locks?.request) {
        await navigator.locks
          .request(`catdrop-opfs-${name}`, { ifAvailable: true }, async (lock) => {
            if (!lock) return;
            try {
              await root!.removeEntry(name);
            } catch {}
          })
          .catch(() => {});
      } else {
        try {
          await root!.removeEntry(name);
        } catch {}
      }
    }
  } catch {}
});

export function cleanupItemStorage(item: TransferItem | null | undefined): void {
  if (!item || item.dir !== "in") return;
  if (item.target._tag === "opfs" || item.target._tag === "picker") {
    const w = item.target.writable;
    item.target.writable = null;
    if (item.target._tag === "opfs") {
      const n = item.target.name;
      item.target = { _tag: "none" };
      if (w) {
        void w
          .abort()
          .catch(() => {})
          .finally(() => {
            void opfsRemovePart(n);
          });
      } else {
        void opfsRemovePart(n);
      }
    } else {
      item.target = { _tag: "none" };
      if (w) void w.abort().catch(() => {});
    }
  } else if (item.target._tag === "memory") {
    item.target.chunks = [];
    item.target = { _tag: "none" };
  }
  item.writeBatch = [];
  item.writeBatchLen = 0;
  item.tail = undefined;
}

export function truncateMemoryChunks(item: IncomingTransfer, offset: number): void {
  if (item.target._tag !== "memory") {
    item.writtenBytes = 0;
    return;
  }
  if (!item.target.chunks.length) {
    item.writtenBytes = 0;
    return;
  }
  let acc = 0;
  const kept: Uint8Array[] = [];
  for (const c of item.target.chunks) {
    if (acc >= offset) break;
    if (acc + c.length <= offset) {
      kept.push(c);
      acc += c.length;
    } else {
      kept.push(c.subarray(0, offset - acc));
      acc = offset;
      break;
    }
  }
  item.target.chunks = kept;
  item.writtenBytes = acc;
}
