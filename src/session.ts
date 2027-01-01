import { Effect, Fiber } from "effect";
import { cleanupItemStorage, opfsRemovePart, truncateMemoryChunks } from "./opfs";
import {
  CHUNK_SIZE_DERP,
  CHUNK_SIZE_FAST,
  cleanFilename,
  decoder,
  encoder,
  F_ACCEPT,
  F_BYE,
  F_CANCEL,
  F_DATA,
  F_DONE,
  F_HELLO,
  F_MSG_ACK,
  F_OFFER,
  F_PAUSE,
  F_PING,
  F_PONG,
  F_PROG,
  F_REJECT,
  F_RESUME,
  F_TEXT,
  hashFileTail,
  hashTailBytes,
  HEARTBEAT_MS,
  HEARTBEAT_TIMEOUT_MS,
  isImageType,
  makeTransferId,
  MAX_FRAME_LEN,
  MAX_INCOMING_PENDING_WRITE,
  MAX_SEEN_INCOMING_IDS,
  MAX_TEXT_LEN,
  MSG_MAX_RETRIES,
  MSG_RETRY_MS,
  packFrame,
  PROG_REPORT_MS,
  RateMeter,
  READ_SLAB_BYTES,
  SMALL_FILE_PRIORITY_BYTES,
  StreamReader,
  TAIL_CHECK_BYTES,
  TAIL_HASH_RE,
  TID_RE,
  validateThumbDataUrl,
  WRITE_BATCH_BYTES,
} from "./protocol";
import { isJsAddress } from "./crypto";
import { generateThumbnail, triggerDownload } from "./ui";
import type {
  IncomingTransfer,
  ListenerInfo,
  OutgoingTransfer,
  TextItem,
  TimelineItem,
  TransferItem,
  TransportConn,
  TransportState,
  WritableLike,
} from "./types";

function getTargetWritable(item: IncomingTransfer): WritableLike | null {
  return item.target._tag === "opfs" || item.target._tag === "picker" ? item.target.writable : null;
}

function hasTargetBacking(item: IncomingTransfer): boolean {
  if (item.size === 0) return true;
  if (item.target._tag === "opfs" || item.target._tag === "picker") return true;
  if (item.target._tag === "memory") return item.target.chunks.length > 0;
  return false;
}

function appendTail(prev: Uint8Array | undefined, chunk: Uint8Array): Uint8Array {
  if (chunk.length >= TAIL_CHECK_BYTES) {
    return chunk.slice(chunk.length - TAIL_CHECK_BYTES);
  }
  const prevLen = prev?.length || 0;
  const keep = Math.min(prevLen, TAIL_CHECK_BYTES - chunk.length);
  const out = new Uint8Array(keep + chunk.length);
  if (prev && keep > 0) out.set(prev.subarray(prevLen - keep), 0);
  out.set(chunk, keep);
  return out;
}

async function computeIncomingTailHash(item: IncomingTransfer, offset: number): Promise<string | null> {
  if (offset <= 0 || !globalThis.crypto?.subtle?.digest) return null;
  const want = Math.min(offset, TAIL_CHECK_BYTES);
  try {
    if (item.target._tag === "memory") {
      const start = offset - want;
      const slice = new Uint8Array(want);
      let pos = 0;
      let chunkStart = 0;
      for (const c of item.target.chunks) {
        const chunkEnd = chunkStart + c.byteLength;
        if (chunkEnd > start && chunkStart < offset) {
          const from = Math.max(0, start - chunkStart);
          const to = Math.min(c.byteLength, offset - chunkStart);
          slice.set(c.subarray(from, to), pos);
          pos += to - from;
        }
        chunkStart = chunkEnd;
        if (chunkStart >= offset) break;
      }
      return pos === want ? await hashTailBytes(slice) : null;
    }
    if (item.tail && item.tail.length === want) {
      return await hashTailBytes(item.tail as Uint8Array<ArrayBuffer>);
    }
    if (
      (item.target._tag === "opfs" || item.target._tag === "picker") &&
      !item.target.writable &&
      typeof item.target.handle.getFile === "function"
    ) {
      const f = await item.target.handle.getFile();
      return await hashFileTail(f, offset);
    }
  } catch {}
  return null;
}

interface PriorityEntry {
  packet: Uint8Array;
  priority: boolean;
  resolve: () => void;
  reject: (err: unknown) => void;
}

interface UnackedTextEntry {
  item: TextItem;
  sentAt: number;
  retries: number;
}

export interface SessionHost {
  timeline: TimelineItem[];
  seenIncomingIds: Set<string>;
  getListener(): ListenerInfo | null;
  getLastPeerNodeKey(): string;
  consumeOutgoingResumeToken(): string;
  setLastPeerAddress(addr: string): void;
  setLastPeerNodeKey(key: string): void;
  currentTransportState(): TransportState | null;
  nextFileId(): number;
  nextMsgId(): number;
  isCurrentSession(sess: PairedSession): boolean;
  onSessionDestroyed(sess: PairedSession, endedText: string | null, cleanBye: boolean): void;
  showAlert(msg: string): void;
  syncView(): void;
  addTextMessage(item: TextItem): void;
  updateTextMessage(item: TextItem): void;
  addTransferRow(item: TransferItem): void;
  updateTransferItem(item: TransferItem): void;
  refreshThumb(item: TransferItem): void;
  onHelloCheckReconnect(sess: PairedSession, incomingNodeKey: string, incomingResume: string): void;
}

export class PairedSession {
  public readonly conn: TransportConn;
  public readonly reader: StreamReader;
  public readonly peerNodeKey: string;
  public canonicalPeerKey = "";
  public closed = false;
  public localBye = false;

  public readonly outgoing = new Map<number, OutgoingTransfer>();
  public readonly incoming = new Map<number, IncomingTransfer>();
  public readonly unackedTexts = new Map<number, UnackedTextEntry>();

  private readonly host: SessionHost;
  private readonly priorityQueue: PriorityEntry[] = [];
  private readonly activeOutgoing: OutgoingTransfer[] = [];
  private rrCursor = 0;
  private pumpRunning = false;
  private pumpQueued = false;
  private sendBuf = new Uint8Array(9 + CHUNK_SIZE_FAST);
  private sendView = new DataView(this.sendBuf.buffer);
  private lastRecvAt = performance.now();
  private lastTickAt = performance.now();
  private timersFiber: Fiber.Fiber<void, never> | null = null;
  private readonly resumingTids = new Set<string>();

  constructor(conn: TransportConn, reader: StreamReader, host: SessionHost) {
    this.conn = conn;
    this.reader = reader;
    this.host = host;
    this.peerNodeKey = conn.peerNodeKey;
    this.conn.onDerpReconnect = () => {
      if (this.closed) return;
      void this.sendFrame(F_PING, 0).catch(() => {});
      const now = performance.now();
      for (const entry of this.unackedTexts.values()) {
        entry.sentAt = now;
        entry.retries = 0;
        this.writeTextFrame(entry.item);
      }
    };
  }

  /** Called when this tab regains focus/visibility or network comes back: probe before judging dead. */
  probeNow(): void {
    if (this.closed) return;
    const now = performance.now();
    // Give the peer a fresh window after our own tab was frozen/backgrounded.
    const minGraceRemaining = 10_000;
    if (now - this.lastRecvAt > HEARTBEAT_TIMEOUT_MS - minGraceRemaining) {
      this.lastRecvAt = now - (HEARTBEAT_TIMEOUT_MS - minGraceRemaining);
    }
    this.lastTickAt = now;
    if (this.host.currentTransportState() !== "connecting") {
      void this.sendFrame(F_PING, 0).catch(() => {});
    }
  }

  private startTimers(): void {
    this.lastRecvAt = performance.now();
    this.lastTickAt = this.lastRecvAt;
    this.sendHello();
    this.flushPendingTexts();
    void this.flushPendingTransfers();

    const heartbeatLoop = Effect.forever(
      Effect.sleep(HEARTBEAT_MS).pipe(
        Effect.andThen(
          Effect.sync(() => {
            if (this.closed) return;
            // Don't kick a recovering WebRTC DataChannel onto DERP just to send a ping.
            if (this.host.currentTransportState() === "connecting") return;
            void this.sendFrame(F_PING, 0).catch(() => {});
          }),
        ),
      ),
    );

    const livenessLoop = Effect.forever(
      Effect.sleep(1000).pipe(
        Effect.andThen(
          Effect.sync(() => {
            if (this.closed) return;
            const now = performance.now();
            const tickGap = now - this.lastTickAt;
            this.lastTickAt = now;
            // Browser throttled or froze our own tab timers — probe first instead of killing a live session.
            if (tickGap > 4000) {
              this.probeNow();
              return;
            }
            if (now - this.lastRecvAt >= HEARTBEAT_TIMEOUT_MS) {
              this.destroy(null, "Connection lost.");
            }
          }),
        ),
      ),
    );

    const retryLoop = Effect.forever(
      Effect.sleep(600).pipe(
        Effect.andThen(
          Effect.sync(() => {
            if (this.closed) return;
            const now = performance.now();
            for (const [msgId, entry] of this.unackedTexts) {
              if (now - entry.sentAt < MSG_RETRY_MS) continue;
              if (entry.retries >= MSG_MAX_RETRIES) {
                this.unackedTexts.delete(msgId);
                if (this.host.currentTransportState() === "connecting") {
                  entry.item.state = "queued";
                  entry.item.error = null;
                } else {
                  entry.item.state = "error";
                  entry.item.error = "No reply";
                }
                this.host.updateTextMessage(entry.item);
                continue;
              }
              entry.retries += 1;
              entry.sentAt = now;
              this.writeTextFrame(entry.item);
            }
          }),
        ),
      ),
    );

    this.timersFiber = Effect.runFork(
      Effect.all([heartbeatLoop, livenessLoop, retryLoop], { concurrency: "unbounded" }).pipe(
        Effect.asVoid,
      ),
    );
  }

  private sendHello(): void {
    const listener = this.host.getListener();
    if (this.closed || !listener?.address) return;
    const resume = this.host.consumeOutgoingResumeToken();
    const body: Record<string, string> = {
      addr: listener.address,
      nodeKey: listener.nodeKey || "",
    };
    if (resume) body.resume = resume;
    const payload = encoder.encode(JSON.stringify(body));
    void this.sendFrame(F_HELLO, 0, payload).catch(() => {});
  }

  private writeTextFrame(item: TextItem): void {
    const payload = encoder.encode(
      JSON.stringify({
        id: item.msgId,
        text: item.text,
        ts: item.ts,
      }),
    );
    void this.sendFrame(F_TEXT, item.msgId, payload).catch((err) => {
      if (this.closed) {
        item.state = "queued";
        item.error = null;
        this.host.updateTextMessage(item);
      } else if (!this.unackedTexts.has(item.msgId)) {
        item.state = "error";
        item.error = err instanceof Error ? err.message : "Send failed";
        this.host.updateTextMessage(item);
      }
    });
  }

  retryText(item: TextItem): void {
    if (this.closed || !item || item.kind !== "text" || item.dir !== "out") return;
    item.state = "sending";
    item.error = null;
    this.host.updateTextMessage(item);
    this.unackedTexts.set(item.msgId, { item, sentAt: performance.now(), retries: 0 });
    this.writeTextFrame(item);
  }

  flushPendingTexts(): void {
    const now = performance.now();
    for (const item of this.host.timeline) {
      if (item.kind === "text" && item.dir === "out" && item.state !== "sent") {
        item.state = "sending";
        item.error = null;
        this.host.updateTextMessage(item);
        this.unackedTexts.set(item.msgId, { item, sentAt: now, retries: 0 });
        this.writeTextFrame(item);
      }
    }
  }

  private findOutgoingByTid(tid: string | null | undefined, fileId: number | null = null): OutgoingTransfer | null {
    if (tid) {
      for (const it of this.outgoing.values()) {
        if (it.tid === tid) return it;
      }
      for (const it of this.host.timeline) {
        if (it.kind === "file" && it.dir === "out" && it.tid === tid) return it;
      }
    }
    if (fileId !== null) return this.outgoing.get(fileId) || null;
    return null;
  }

  private findIncomingByTid(tid: string | null | undefined, fileId: number | null = null): IncomingTransfer | null {
    if (tid) {
      for (const it of this.incoming.values()) {
        if (it.tid === tid) return it;
      }
      for (const it of this.host.timeline) {
        if (it.kind === "file" && it.dir === "in" && it.tid === tid) return it;
      }
    }
    if (fileId !== null) return this.incoming.get(fileId) || null;
    return null;
  }

  async flushPendingTransfers(): Promise<void> {
    for (const item of this.host.timeline) {
      if (this.closed || item.kind !== "file") continue;
      if (item.dir === "out") {
        if (item.state === "waiting" && item.file) {
          this.outgoing.set(item.fileId, item);
          const meta: Record<string, unknown> = {
            name: item.name,
            size: item.size,
            type: item.type,
            ts: item.ts,
            tid: item.tid,
          };
          if (item.thumb) meta.thumb = item.thumb;
          void this.sendFrame(F_OFFER, item.fileId, encoder.encode(JSON.stringify(meta))).catch(() => {});
        } else if (item.state === "paused" && item.file) {
          this.outgoing.set(item.fileId, item);
          this.host.updateTransferItem(item);
        }
      } else if (item.dir === "in") {
        if (item.state === "waiting") {
          this.incoming.set(item.fileId, item);
          this.host.updateTransferItem(item);
        } else if (item.state === "paused") {
          this.incoming.set(item.fileId, item);
          if (item.flushPromise) {
            await item.flushPromise.catch(() => {});
            if (this.closed) return;
            if ((item.state as string) !== "paused") continue;
          }
          if (item.finishPromise) {
            await item.finishPromise.catch(() => {});
            if (this.closed) return;
            if ((item.state as string) !== "paused") continue;
          }
          if (item.writeError) {
            await this.failIncomingFile(item, item.writeError);
            continue;
          }
          if ((item.writtenBytes || 0) >= item.size && hasTargetBacking(item)) {
            item.transferred = item.writtenBytes || 0;
            item.state = "finishing";
            void this.finishIncomingFile(item);
            continue;
          }
          if (item.autoResume) {
            await this.resumeTransfer(item);
          } else {
            this.host.updateTransferItem(item);
          }
        }
      }
    }
  }

  private flushWriteBatch(item: IncomingTransfer): void {
    const writable = getTargetWritable(item);
    if (!item || !writable || !item.writeBatch || !item.writeBatch.length) return;
    const batch = item.writeBatch;
    const batchLen = item.writeBatchLen || 0;
    item.writeBatch = [];
    item.writeBatchLen = 0;
    let chunk: Uint8Array;
    if (batch.length === 1) {
      chunk = batch[0];
    } else {
      chunk = new Uint8Array(batchLen);
      let off = 0;
      for (const b of batch) {
        chunk.set(b, off);
        off += b.length;
      }
    }
    item.pendingWriteBytes = (item.pendingWriteBytes || 0) + batchLen;
    item.writeChain = (item.writeChain || Promise.resolve())
      .then(async () => {
        const w = getTargetWritable(item);
        if (!w || item.writeAborted) return;
        await w.write(chunk as Uint8Array<ArrayBuffer>);
        item.writtenBytes = (item.writtenBytes || 0) + batchLen;
        item.tail = appendTail(item.tail, chunk);
      })
      .catch((err) => {
        if (!item.writeError) item.writeError = err instanceof Error ? err.message : String(err);
      })
      .finally(() => {
        item.pendingWriteBytes = Math.max(0, (item.pendingWriteBytes || 0) - batchLen);
      });
  }

  private reportProgress(item: IncomingTransfer, force = false): void {
    if (this.closed || item.dir !== "in" || item.state !== "receiving") return;
    const now = performance.now();
    if (!force && now - (item.lastProgAt || 0) < PROG_REPORT_MS) return;
    item.lastProgAt = now;
    const payload = encoder.encode(JSON.stringify({ tid: item.tid, bytes: item.writtenBytes || 0 }));
    void this.sendFrame(F_PROG, item.fileId, payload).catch(() => {});
  }

  async pauseTransfer(item: TransferItem, { fromRemote = false }: { fromRemote?: boolean } = {}): Promise<void> {
    if (!item || item.kind !== "file") return;
    if (item.dir === "out") {
      if (item.state !== "sending") return;
      item.gen = (item.gen || 0) + 1;
      item.state = "paused";
      item.manualPause = true;
      item.autoResume = false;
      item.pauseReason = fromRemote ? "Paused by peer" : "";
      item.slab = null;
      item.prefetch = null;
      const idx = this.activeOutgoing.indexOf(item);
      if (idx >= 0) this.activeOutgoing.splice(idx, 1);
      this.host.updateTransferItem(item);
      if (!fromRemote && !this.closed) {
        void this.sendFrame(F_PAUSE, item.fileId, encoder.encode(JSON.stringify({ tid: item.tid }))).catch(() => {});
      }
      return;
    }
    if (item.state !== "receiving") return;
    item.gen = (item.gen || 0) + 1;
    item.state = "paused";
    item.manualPause = true;
    item.autoResume = false;
    item.pauseReason = fromRemote ? "Paused by peer" : "";
    if (!fromRemote && !this.closed) {
      void this.sendFrame(F_PAUSE, item.fileId, encoder.encode(JSON.stringify({ tid: item.tid }))).catch(() => {});
    }
    if (getTargetWritable(item)) {
      this.flushWriteBatch(item);
      item.flushPromise = (item.writeChain || Promise.resolve()).finally(() => {
        item.transferred = item.writtenBytes || 0;
        item.stagedBytes = item.writtenBytes || 0;
        this.host.updateTransferItem(item);
      });
      await item.flushPromise.catch(() => {});
    } else {
      item.transferred = item.writtenBytes || 0;
      item.stagedBytes = item.writtenBytes || 0;
    }
    this.host.updateTransferItem(item);
  }

  async resumeTransfer(item: TransferItem): Promise<void> {
    if (this.closed || !item || item.kind !== "file" || item.state !== "paused") return;
    if (item.dir === "out") {
      if (!item.file) return;
      item.manualPause = false;
      item.autoResume = true;
      item.pauseReason = "";
      this.outgoing.set(item.fileId, item);
      void this.sendFrame(F_RESUME, item.fileId, encoder.encode(JSON.stringify({ tid: item.tid, offset: -1 }))).catch(
        () => {},
      );
      this.host.updateTransferItem(item);
      return;
    }
    if (this.resumingTids.has(item.tid)) return;
    this.resumingTids.add(item.tid);
    try {
      if (item.flushPromise) {
        await item.flushPromise.catch(() => {});
        if (this.closed || item.state !== "paused") return;
      }
      if (item.finishPromise) {
        await item.finishPromise.catch(() => {});
        if (this.closed || item.state !== "paused") return;
      }
      if (item.writeError) {
        await this.failIncomingFile(item, item.writeError);
        return;
      }
      if ((item.writtenBytes || 0) >= item.size && hasTargetBacking(item)) {
        item.transferred = item.writtenBytes || 0;
        item.state = "finishing";
        void this.finishIncomingFile(item);
        return;
      }
      const offset = item.writtenBytes || 0;
      const tailHash = offset > 0 ? await computeIncomingTailHash(item, offset) : null;
      if (this.closed || item.state !== "paused") return;
      try {
        if (item.target._tag === "opfs" || item.target._tag === "picker") {
          if (item.target.writable && !item.writeAborted) {
            if (typeof item.target.writable.seek === "function") await item.target.writable.seek(offset);
          } else {
            const w = await item.target.handle.createWritable({ keepExistingData: true });
            if (
              this.closed ||
              item.state !== "paused" ||
              (item.target._tag !== "opfs" && item.target._tag !== "picker")
            ) {
              void w.abort().catch(() => {});
              return;
            }
            item.target.writable = w;
            if (typeof w.seek === "function") await w.seek(offset);
          }
        } else {
          truncateMemoryChunks(item, offset);
        }
      } catch (err) {
        if (this.closed || item.state !== "paused") return;
        await this.failIncomingFile(item, err instanceof Error ? err.message : String(err));
        return;
      }
      if (this.closed || item.state !== "paused") return;
      // Rotate fileId on resume so any stale in-flight F_DATA from before pause is dropped cleanly.
      const oldFileId = item.fileId;
      this.incoming.delete(oldFileId);
      let freshFileId = this.host.nextFileId();
      while (freshFileId === oldFileId || this.incoming.has(freshFileId)) {
        freshFileId = this.host.nextFileId();
      }
      item.fileId = freshFileId;
      item.gen = (item.gen || 0) + 1;
      item.writeAborted = false;
      item.writeError = null;
      item.writeBatch = [];
      item.writeBatchLen = 0;
      item.stagedBytes = offset;
      item.transferred = offset;
      item.manualPause = false;
      item.autoResume = true;
      item.pauseReason = "";
      item.startedAt = performance.now();
      item.meter = new RateMeter();
      item.meter.sample(offset);
      item.state = "receiving";
      this.incoming.set(item.fileId, item);
      this.host.updateTransferItem(item);
      try {
        const resumeMeta: Record<string, unknown> = { tid: item.tid, offset };
        if (tailHash) resumeMeta.tailHash = tailHash;
        await this.sendFrame(F_RESUME, item.fileId, encoder.encode(JSON.stringify(resumeMeta)));
      } catch {
        if (this.closed || item.state !== "receiving") return;
        item.state = "paused";
        item.pauseReason = "Connection lost";
        this.host.updateTransferItem(item);
      }
    } finally {
      this.resumingTids.delete(item.tid);
    }
  }

  async cancelTransfer(item: TransferItem): Promise<void> {
    if (!item || item.kind !== "file") return;
    item.gen = (item.gen || 0) + 1;
    if (item.dir === "out") {
      item.sendDone = true;
      item.slab = null;
      item.prefetch = null;
      item.state = "error";
      item.error = "Cancelled";
      const idx = this.activeOutgoing.indexOf(item);
      if (idx >= 0) this.activeOutgoing.splice(idx, 1);
      this.outgoing.delete(item.fileId);
      this.host.updateTransferItem(item);
      if (!this.closed) {
        void this.sendFrame(
          F_CANCEL,
          item.fileId,
          encoder.encode(JSON.stringify({ tid: item.tid, error: "Cancelled by sender" })),
        ).catch(() => {});
      }
      return;
    }
    const cancelFileId = item.fileId;
    item.writeAborted = true;
    item.state = "error";
    item.error = "Cancelled";
    this.incoming.delete(cancelFileId);
    this.host.updateTransferItem(item);
    if (!this.closed) {
      void this.sendFrame(
        F_CANCEL,
        cancelFileId,
        encoder.encode(JSON.stringify({ tid: item.tid, error: "Cancelled by peer" })),
      ).catch(() => {});
    }
    if (item.writeChain) await item.writeChain.catch(() => {});
    cleanupItemStorage(item);
  }

  private schedulePump(): void {
    if (this.closed || this.pumpRunning || this.pumpQueued) return;
    this.pumpQueued = true;
    queueMicrotask(() => {
      this.pumpQueued = false;
      if (!this.closed && !this.pumpRunning) {
        void this.pump();
      }
    });
  }

  private startPrefetch(item: OutgoingTransfer): void {
    if (!item || !item.file || item.prefetch || item.sendDone || item.state !== "sending") return;
    const off = item.slab ? (item.slabOff || 0) + item.slab.length : item.sendOff || 0;
    if (off >= item.size) return;
    const end = Math.min(off + READ_SLAB_BYTES, item.size);
    item.prefetchOff = off;
    item.prefetch = item.file.slice(off, end).arrayBuffer();
  }

  private pickNextOutgoing(): OutgoingTransfer | null {
    for (let i = this.activeOutgoing.length - 1; i >= 0; i -= 1) {
      const it = this.activeOutgoing[i];
      if (it.state !== "sending" || it.sendDone) {
        it.slab = null;
        it.prefetch = null;
        this.activeOutgoing.splice(i, 1);
      }
    }
    if (!this.activeOutgoing.length) return null;

    // Small-file fast lane: shortest remaining <= 256 KB jumps ahead of large transfers.
    let bestSmall: OutgoingTransfer | null = null;
    let bestRem = Infinity;
    for (const it of this.activeOutgoing) {
      const rem = it.size - (it.sendOff || 0);
      if (rem <= SMALL_FILE_PRIORITY_BYTES && rem < bestRem) {
        bestRem = rem;
        bestSmall = it;
      }
    }
    if (bestSmall) return bestSmall;

    const idx = this.rrCursor % this.activeOutgoing.length;
    this.rrCursor = (idx + 1) % this.activeOutgoing.length;
    return this.activeOutgoing[idx];
  }

  private async drainPriority(): Promise<void> {
    while (this.priorityQueue.length && !this.closed) {
      const entry = this.priorityQueue.shift()!;
      try {
        await this.conn.write(entry.packet, { priority: entry.priority !== false });
        entry.resolve();
      } catch (err) {
        entry.reject(err);
      }
    }
  }

  private async readSlabChunk(item: OutgoingTransfer, chunkSize: number): Promise<Uint8Array> {
    const sendOff = item.sendOff || 0;
    if (item.slab && sendOff >= (item.slabOff || 0) && sendOff < (item.slabOff || 0) + item.slab.length) {
      const rel = sendOff - (item.slabOff || 0);
      const take = Math.min(chunkSize, item.slab.length - rel);
      return item.slab.subarray(rel, rel + take);
    }
    let buf: ArrayBuffer;
    if (item.prefetch && item.prefetchOff === sendOff) {
      const p = item.prefetch;
      item.prefetch = null;
      buf = await p;
    } else {
      const end = Math.min(sendOff + READ_SLAB_BYTES, item.size);
      item.prefetch = null;
      buf = await item.file!.slice(sendOff, end).arrayBuffer();
    }
    item.slabOff = sendOff;
    item.slab = new Uint8Array(buf);
    this.startPrefetch(item);
    const take = Math.min(chunkSize, item.slab.length);
    return item.slab.subarray(0, take);
  }

  private async pump(): Promise<void> {
    if (this.pumpRunning) return;
    this.pumpRunning = true;
    try {
      while (!this.closed) {
        if (this.priorityQueue.length) {
          await this.drainPriority();
          continue;
        }
        const item = this.pickNextOutgoing();
        if (!item) break;
        const gen = item.gen || 0;
        const ts = this.host.currentTransportState();
        const chunkSize = ts === "direct" || ts === "webrtc-relay" ? CHUNK_SIZE_FAST : CHUNK_SIZE_DERP;
        try {
          if (item.size === 0) {
            item.sendDone = true;
            await this.conn.write(packFrame(F_DATA, item.fileId, new Uint8Array(8)));
            continue;
          }
          const bytes = await this.readSlabChunk(item, chunkSize);
          if (this.closed || item.state !== "sending" || (item.gen || 0) !== gen) continue;

          if (this.priorityQueue.length) {
            await this.drainPriority();
            if (this.closed || item.state !== "sending" || (item.gen || 0) !== gen) continue;
          }

          const sendFileId = item.fileId;
          const savedOff = item.sendOff || 0;
          const nextOff = savedOff + bytes.length;
          item.sendOff = nextOff;
          if (item.slab && nextOff >= (item.slabOff || 0) + item.slab.length) {
            item.slab = null;
          }

          const frameLen = 17 + bytes.length;
          if (this.sendBuf.length < frameLen) {
            this.sendBuf = new Uint8Array(frameLen);
            this.sendView = new DataView(this.sendBuf.buffer);
          }
          const hi = Math.floor(savedOff / 0x1_0000_0000);
          const lo = savedOff >>> 0;
          this.sendBuf[0] = F_DATA;
          this.sendView.setUint32(1, sendFileId >>> 0, false);
          this.sendView.setUint32(5, 8 + bytes.length, false);
          this.sendView.setUint32(9, hi, false);
          this.sendView.setUint32(13, lo, false);
          this.sendBuf.set(bytes, 17);
          const frame = this.sendBuf.subarray(0, frameLen);

          try {
            await this.conn.write(frame);
          } catch (writeErr) {
            if ((item.gen || 0) === gen) item.sendOff = savedOff;
            throw writeErr;
          }

          if ((item.gen || 0) !== gen || item.state !== "sending") continue;
          item.transferred = nextOff;
          item.rate = item.meter ? item.meter.sample(nextOff) : 0;
          const now = performance.now();
          if (now - item.lastUi > 80 || nextOff >= item.size) {
            item.lastUi = now;
            this.host.updateTransferItem(item);
          }
          if (nextOff >= item.size) {
            item.sendDone = true;
          }
        } catch (err) {
          if ((item.gen || 0) !== gen || item.state !== "sending") continue;
          const msg = err instanceof Error ? err.message : String(err);
          const isDisconnect =
            this.closed ||
            /Connection lost|Connection closed|Disconnected|Stream is closed/i.test(msg);
          item.slab = null;
          item.prefetch = null;
          item.gen = (item.gen || 0) + 1;
          if (isDisconnect) {
            // Preserve the transfer so auto-reconnect resumes cleanly from the flushed byte offset.
            item.state = "paused";
            item.autoResume = !item.manualPause;
            if (!item.manualPause) item.pauseReason = "Waiting for reconnect";
            item.transferred = Math.min(item.transferred, item.ackBytes ?? item.transferred);
            this.host.updateTransferItem(item);
            break;
          }
          item.sendDone = true;
          item.state = "error";
          item.error = msg;
          this.host.updateTransferItem(item);
          this.outgoing.delete(item.fileId);
          if (!this.closed) {
            this.priorityQueue.push({
              packet: packFrame(F_CANCEL, item.fileId, encoder.encode(JSON.stringify({ tid: item.tid, error: item.error }))),
              priority: true,
              resolve: () => {},
              reject: () => {},
            });
          }
        }
      }
    } finally {
      this.pumpRunning = false;
      if (!this.closed && (this.priorityQueue.length || this.activeOutgoing.length)) {
        this.schedulePump();
      }
    }
  }

  sendFrame(
    type: number,
    fileId: number,
    payload: Uint8Array = new Uint8Array(0),
    { priority = type !== F_DATA }: { priority?: boolean } = {},
  ): Promise<void> {
    if (this.closed) return Promise.reject(new Error("Disconnected"));
    const packet = packFrame(type, fileId, payload);
    return new Promise<void>((resolve, reject) => {
      this.priorityQueue.push({ packet, priority, resolve, reject });
      this.schedulePump();
    });
  }

  async startReadLoop(): Promise<void> {
    let intentionalBye = false;
    let disconnectMsg = "Connection lost.";
    this.startTimers();
    try {
      while (!this.closed) {
        const hdr = await this.reader.readExact(9);
        if (hdr === null) break;
        this.lastRecvAt = performance.now();
        const type = hdr[0];
        const view = new DataView(hdr.buffer, hdr.byteOffset, 9);
        const fileId = view.getUint32(1, false);
        const len = view.getUint32(5, false);
        if (len > MAX_FRAME_LEN) throw new Error("Received oversized frame");
        const payload = len > 0 ? await this.reader.readExact(len) : new Uint8Array(0);
        if (payload === null) throw new Error("Stream ended mid-frame");

        if (type === F_BYE) {
          intentionalBye = true;
          disconnectMsg = "Peer disconnected.";
          break;
        }
        await this.dispatch(type, fileId, payload);
      }
    } catch (err) {
      const msg = String(err instanceof Error ? err.message : err || "");
      const isNormalDrop =
        /Peer disconnected|Connection lost|Connection closed|Receiver is offline|stopped responding|WebRTC connection/i.test(
          msg,
        );
      if (isNormalDrop) {
        disconnectMsg = "Connection lost.";
      } else if (!this.closed && !intentionalBye) {
        this.host.showAlert(`Connection lost: ${msg}`);
      }
    } finally {
      if (this.host.isCurrentSession(this)) {
        if (this.localBye) {
          this.destroy(null, "Session ended.", "bye", true);
        } else {
          const cleanBye = intentionalBye || Boolean(this.conn.peerClosedBye);
          this.destroy(null, cleanBye ? "Peer disconnected." : disconnectMsg, null, cleanBye);
        }
      }
    }
  }

  private async dispatch(type: number, fileId: number, payload: Uint8Array): Promise<void> {
    if (type === F_PING) {
      void this.sendFrame(F_PONG, fileId).catch(() => {});
      return;
    }

    if (type === F_PONG) return;

    if (type === F_HELLO) {
      let info: Record<string, unknown>;
      try {
        info = JSON.parse(decoder.decode(payload)) as Record<string, unknown>;
      } catch {
        return;
      }
      const incomingNodeKey =
        typeof info?.nodeKey === "string" && info.nodeKey && info.nodeKey.length < 128 ? info.nodeKey : "";
      const incomingResume =
        typeof info?.resume === "string" && /^[0-9a-f]{32}$/i.test(info.resume) ? info.resume.toLowerCase() : "";
      this.host.onHelloCheckReconnect(this, incomingNodeKey, incomingResume);
      if (
        info &&
        typeof info.addr === "string" &&
        info.addr.length < 512 &&
        !/\s/.test(info.addr) &&
        (isJsAddress(info.addr) || (info.addr as string).startsWith("tc"))
      ) {
        this.host.setLastPeerAddress(info.addr);
      }
      if (incomingNodeKey) {
        this.canonicalPeerKey = incomingNodeKey;
        this.host.setLastPeerNodeKey(incomingNodeKey);
      }
      this.host.syncView();
      return;
    }

    if (type === F_MSG_ACK) {
      let info: Record<string, unknown>;
      try {
        info = JSON.parse(decoder.decode(payload)) as Record<string, unknown>;
      } catch {
        return;
      }
      const id = Number(info?.id ?? fileId);
      const entry = this.unackedTexts.get(id);
      if (entry) {
        this.unackedTexts.delete(id);
        entry.item.state = "sent";
        entry.item.error = null;
        this.host.updateTextMessage(entry.item);
      }
      return;
    }

    if (type === F_TEXT) {
      let msg: Record<string, unknown>;
      try {
        msg = JSON.parse(decoder.decode(payload)) as Record<string, unknown>;
      } catch {
        return;
      }
      if (!msg || typeof msg.text !== "string") return;
      const text = msg.text.replace(/\r\n?/g, "\n").trim();
      if (!text || text.length > MAX_TEXT_LEN) return;
      const msgId = Number(msg.id ?? fileId);
      const dedupKey = `${this.canonicalPeerKey || this.host.getLastPeerNodeKey() || this.peerNodeKey || ""}:${msgId}`;
      if (!this.host.seenIncomingIds.has(dedupKey)) {
        this.host.seenIncomingIds.add(dedupKey);
        while (this.host.seenIncomingIds.size > MAX_SEEN_INCOMING_IDS) {
          const oldest = this.host.seenIncomingIds.values().next().value;
          if (oldest === undefined) break;
          this.host.seenIncomingIds.delete(oldest);
        }
        const ts = typeof msg.ts === "number" && Number.isFinite(msg.ts) ? msg.ts : Date.now();
        this.host.addTextMessage({
          kind: "text",
          dir: "in",
          msgId,
          text,
          ts,
          state: "sent",
          error: null,
          refs: null,
        });
      }
      void this.sendFrame(F_MSG_ACK, msgId, encoder.encode(JSON.stringify({ id: msgId }))).catch(() => {});
      return;
    }

    if (type === F_OFFER) {
      let meta: Record<string, unknown>;
      try {
        meta = JSON.parse(decoder.decode(payload)) as Record<string, unknown>;
      } catch {
        return;
      }
      if (!meta || typeof meta.name !== "string" || !Number.isSafeInteger(meta.size) || (meta.size as number) < 0) {
        return;
      }
      const tid = typeof meta.tid === "string" && TID_RE.test(meta.tid) ? meta.tid.toLowerCase() : makeTransferId();
      const existing = this.findIncomingByTid(tid);
      if (existing) {
        if (existing.state === "waiting" || existing.state === "paused") {
          const clash = this.incoming.get(fileId);
          if (clash && clash !== existing) return;
          if (existing.fileId !== fileId) this.incoming.delete(existing.fileId);
          existing.fileId = fileId;
          this.incoming.set(fileId, existing);
          this.host.updateTransferItem(existing);
        }
        return;
      }
      if (this.incoming.get(fileId)) return;
      const ts = typeof meta.ts === "number" && Number.isFinite(meta.ts) ? meta.ts : Date.now();
      const item: IncomingTransfer = {
        kind: "file",
        dir: "in",
        fileId,
        tid,
        gen: 0,
        name: cleanFilename(meta.name),
        size: meta.size as number,
        type: typeof meta.type === "string" ? meta.type : "application/octet-stream",
        thumb: validateThumbDataUrl(meta.thumb),
        previewUrl: null,
        previewFailed: false,
        ts,
        state: "waiting",
        transferred: 0,
        writtenBytes: 0,
        stagedBytes: 0,
        rate: 0,
        elapsedMs: 0,
        error: null,
        pauseReason: "",
        manualPause: false,
        autoResume: true,
        target: { _tag: "none" },
        writeAborted: false,
        writeChain: Promise.resolve(),
        flushPromise: null,
        writeBatch: [],
        writeBatchLen: 0,
        pendingWriteBytes: 0,
        writeError: null,
        lastProgAt: 0,
        meter: null,
        startedAt: 0,
        lastUi: 0,
        refs: null,
      };
      this.incoming.set(fileId, item);
      this.host.addTransferRow(item);
      return;
    }

    if (type === F_ACCEPT) {
      let info: Record<string, unknown> | null = null;
      if (payload.length) {
        try {
          info = JSON.parse(decoder.decode(payload)) as Record<string, unknown>;
        } catch {}
      }
      const item = this.findOutgoingByTid(typeof info?.tid === "string" ? info.tid : null, fileId);
      if (!item || (item.state !== "waiting" && item.state !== "paused")) return;
      const offset =
        typeof info?.offset === "number" && Number.isSafeInteger(info.offset) && info.offset >= 0 && info.offset <= item.size
          ? info.offset
          : 0;
      if (item.fileId !== fileId) this.outgoing.delete(item.fileId);
      item.fileId = fileId;
      item.gen = (item.gen || 0) + 1;
      this.outgoing.set(fileId, item);
      item.state = "sending";
      item.manualPause = false;
      item.autoResume = true;
      item.pauseReason = "";
      item.startedAt = performance.now();
      item.meter = new RateMeter();
      item.meter.sample(offset);
      item.sendOff = offset;
      item.transferred = offset;
      item.ackBytes = offset;
      item.sendDone = false;
      item.prefetch = null;
      item.prefetchOff = -1;
      item.slab = null;
      item.slabOff = -1;
      this.host.updateTransferItem(item);
      if (!this.activeOutgoing.includes(item)) this.activeOutgoing.push(item);
      this.startPrefetch(item);
      this.schedulePump();
      return;
    }

    if (type === F_RESUME) {
      let info: Record<string, unknown>;
      try {
        info = JSON.parse(decoder.decode(payload)) as Record<string, unknown>;
      } catch {
        return;
      }
      const tid = typeof info?.tid === "string" ? info.tid : null;
      const offset = info?.offset;
      if (offset === -1) {
        const inc = this.findIncomingByTid(tid, fileId);
        if (inc && inc.state === "done") {
          void this.sendFrame(
            F_DONE,
            inc.fileId,
            encoder.encode(JSON.stringify({ tid: inc.tid, ok: true, bytes: inc.size })),
          ).catch(() => {});
          return;
        }
        if (!inc || inc.state === "error" || inc.state === "rejected") {
          void this.sendFrame(
            F_CANCEL,
            fileId,
            encoder.encode(JSON.stringify({ tid, error: "Transfer no longer available" })),
          ).catch(() => {});
          return;
        }
        if (inc.state === "paused") {
          inc.autoResume = true;
          inc.manualPause = false;
          void this.resumeTransfer(inc);
        } else if (inc.state === "receiving") {
          void (async () => {
            await this.pauseTransfer(inc, { fromRemote: true });
            if (this.closed || inc.state !== "paused") return;
            inc.autoResume = true;
            inc.manualPause = false;
            await this.resumeTransfer(inc);
          })();
        }
        return;
      }
      const item = this.findOutgoingByTid(tid, fileId);
      if (
        !item ||
        !item.file ||
        typeof offset !== "number" ||
        !Number.isSafeInteger(offset) ||
        offset < 0 ||
        offset > item.size
      ) {
        return;
      }
      if (item.state !== "paused" && item.state !== "waiting" && item.state !== "sending") return;
      if (item.fileId !== fileId) this.outgoing.delete(item.fileId);
      item.fileId = fileId;
      const resumeGen = (item.gen || 0) + 1;
      item.gen = resumeGen;
      this.outgoing.set(fileId, item);
      const tailHash = typeof info?.tailHash === "string" && TAIL_HASH_RE.test(info.tailHash) ? info.tailHash : null;
      if (offset > 0 && tailHash) {
        const expectedTail = await hashFileTail(item.file, offset).catch(() => null);
        if (this.closed || (item.gen || 0) !== resumeGen) return;
        if (expectedTail && expectedTail !== tailHash) {
          item.gen = (item.gen || 0) + 1;
          item.sendDone = true;
          item.slab = null;
          item.prefetch = null;
          const idx = this.activeOutgoing.indexOf(item);
          if (idx >= 0) this.activeOutgoing.splice(idx, 1);
          item.state = "error";
          item.error = "Resume mismatch — please resend";
          this.host.updateTransferItem(item);
          this.outgoing.delete(item.fileId);
          void this.sendFrame(
            F_CANCEL,
            item.fileId,
            encoder.encode(JSON.stringify({ tid: item.tid, error: item.error })),
          ).catch(() => {});
          return;
        }
      }
      item.state = "sending";
      item.manualPause = false;
      item.autoResume = true;
      item.pauseReason = "";
      item.startedAt = performance.now();
      item.meter = new RateMeter();
      item.meter.sample(offset);
      item.sendOff = offset;
      item.transferred = offset;
      item.ackBytes = offset;
      item.sendDone = false;
      item.prefetch = null;
      item.prefetchOff = -1;
      item.slab = null;
      item.slabOff = -1;
      this.host.updateTransferItem(item);
      if (!this.activeOutgoing.includes(item)) this.activeOutgoing.push(item);
      this.startPrefetch(item);
      this.schedulePump();
      return;
    }

    if (type === F_PAUSE) {
      let info: Record<string, unknown> | null = null;
      try {
        info = JSON.parse(decoder.decode(payload)) as Record<string, unknown>;
      } catch {}
      const tid = typeof info?.tid === "string" ? info.tid : null;
      const outItem = this.findOutgoingByTid(tid, fileId);
      if (outItem && outItem.state === "sending") {
        await this.pauseTransfer(outItem, { fromRemote: true });
        return;
      }
      const inItem = this.findIncomingByTid(tid, fileId);
      if (inItem && inItem.state === "receiving") {
        await this.pauseTransfer(inItem, { fromRemote: true });
      }
      return;
    }

    if (type === F_PROG) {
      let info: Record<string, unknown>;
      try {
        info = JSON.parse(decoder.decode(payload)) as Record<string, unknown>;
      } catch {
        return;
      }
      const item = this.findOutgoingByTid(typeof info?.tid === "string" ? info.tid : null, fileId);
      if (!item || item.state !== "sending") return;
      if (typeof info?.bytes === "number" && Number.isSafeInteger(info.bytes) && info.bytes >= 0 && info.bytes <= item.size) {
        item.ackBytes = Math.max(item.ackBytes || 0, info.bytes);
      }
      return;
    }

    if (type === F_REJECT) {
      let info: Record<string, unknown> | null = null;
      if (payload.length) {
        try {
          info = JSON.parse(decoder.decode(payload)) as Record<string, unknown>;
        } catch {}
      }
      const item = this.findOutgoingByTid(typeof info?.tid === "string" ? info.tid : null, fileId);
      if (!item || item.state === "done" || item.state === "error") return;
      item.gen = (item.gen || 0) + 1;
      item.sendDone = true;
      item.slab = null;
      item.prefetch = null;
      const idx = this.activeOutgoing.indexOf(item);
      if (idx >= 0) this.activeOutgoing.splice(idx, 1);
      item.state = "rejected";
      this.host.updateTransferItem(item);
      this.outgoing.delete(item.fileId);
      return;
    }

    if (type === F_DATA) {
      const item = this.incoming.get(fileId);
      if (!item || item.state !== "receiving") return;
      if (item.writeError) {
        await this.failIncomingFile(item, item.writeError);
        return;
      }
      try {
        if (payload.length < 8) {
          await this.failIncomingFile(item, "Malformed data frame");
          return;
        }
        const offView = new DataView(payload.buffer, payload.byteOffset, 8);
        const chunkOff = offView.getUint32(0, false) * 0x1_0000_0000 + offView.getUint32(4, false);
        const expectedOff = item.stagedBytes || 0;
        if (chunkOff !== expectedOff) {
          await this.failIncomingFile(item, `Offset mismatch (got ${chunkOff}, expected ${expectedOff})`);
          return;
        }
        const chunk = payload.subarray(8);
        const n = chunk.length;
        if (chunkOff + n > item.size) {
          await this.failIncomingFile(item, `Oversized data frame (${chunkOff + n} > ${item.size})`);
          return;
        }
        if (item.target._tag === "opfs" || item.target._tag === "picker") {
          if ((item.pendingWriteBytes || 0) >= MAX_INCOMING_PENDING_WRITE) {
            const gen = item.gen || 0;
            await item.writeChain;
            if (item.writeError) {
              await this.failIncomingFile(item, item.writeError);
              return;
            }
            if (
              this.closed ||
              item.state !== "receiving" ||
              (item.gen || 0) !== gen ||
              this.incoming.get(fileId) !== item ||
              !getTargetWritable(item)
            ) {
              return;
            }
          }
          const view = chunk.buffer.byteLength > chunk.byteLength * 2 ? chunk.slice() : chunk;
          item.writeBatch = item.writeBatch || [];
          item.writeBatch.push(view);
          item.writeBatchLen = (item.writeBatchLen || 0) + n;
          item.stagedBytes = (item.stagedBytes || 0) + n;
          if (item.writeBatchLen >= WRITE_BATCH_BYTES || item.stagedBytes >= item.size) {
            this.flushWriteBatch(item);
          }
        } else if (item.target._tag === "memory") {
          item.target.chunks.push(chunk.buffer.byteLength > chunk.byteLength * 2 ? chunk.slice() : chunk);
          item.writtenBytes = (item.writtenBytes || 0) + n;
          item.stagedBytes = (item.stagedBytes || 0) + n;
        }
        item.transferred = item.stagedBytes || 0;
        item.rate = item.meter ? item.meter.sample(item.transferred) : 0;
        const now = performance.now();
        if (now - item.lastUi > 80 || item.transferred >= item.size) {
          item.lastUi = now;
          this.host.updateTransferItem(item);
        }
        this.reportProgress(item, (item.stagedBytes || 0) >= item.size);
        if ((item.stagedBytes || 0) >= item.size) {
          item.state = "finishing";
          void this.finishIncomingFile(item);
        }
      } catch (err) {
        await this.failIncomingFile(item, err instanceof Error ? err.message : String(err));
      }
      return;
    }

    if (type === F_DONE) {
      let info: Record<string, unknown> | null = null;
      try {
        info = JSON.parse(decoder.decode(payload)) as Record<string, unknown>;
      } catch {}
      const item = this.findOutgoingByTid(typeof info?.tid === "string" ? info.tid : null, fileId);
      if (!item || item.state === "done" || item.state === "rejected" || item.state === "finishing" || item.state === "error") return;
      item.gen = (item.gen || 0) + 1;
      item.sendDone = true;
      item.slab = null;
      item.prefetch = null;
      if (info?.ok && info.bytes === item.size) {
        item.state = "done";
        item.transferred = item.size;
        item.ackBytes = item.size;
        item.elapsedMs = item.startedAt ? performance.now() - item.startedAt : 0;
      } else {
        item.state = "error";
        item.error = typeof info?.error === "string" ? info.error : "Peer failed to save file";
      }
      this.host.updateTransferItem(item);
      this.outgoing.delete(item.fileId);
      return;
    }

    if (type === F_CANCEL) {
      let info: Record<string, unknown> | null = null;
      try {
        info = JSON.parse(decoder.decode(payload)) as Record<string, unknown>;
      } catch {}
      const tid = typeof info?.tid === "string" ? info.tid : null;
      const inItem = this.findIncomingByTid(tid, fileId);
      if (inItem) {
        if (inItem.state === "done" || inItem.state === "error" || inItem.state === "rejected") return;
        inItem.writeAborted = true;
        inItem.state = "error";
        if (inItem.writeChain) await inItem.writeChain.catch(() => {});
        cleanupItemStorage(inItem);
        inItem.error = typeof info?.error === "string" ? info.error : "Cancelled by sender";
        this.host.updateTransferItem(inItem);
        this.incoming.delete(inItem.fileId);
        return;
      }
      const outItem = this.findOutgoingByTid(tid, fileId);
      if (outItem) {
        if (outItem.state === "done" || outItem.state === "error" || outItem.state === "rejected") return;
        outItem.gen = (outItem.gen || 0) + 1;
        outItem.sendDone = true;
        outItem.slab = null;
        outItem.prefetch = null;
        const idx = this.activeOutgoing.indexOf(outItem);
        if (idx >= 0) this.activeOutgoing.splice(idx, 1);
        outItem.state = "error";
        outItem.error = typeof info?.error === "string" ? info.error : "Cancelled by peer";
        this.host.updateTransferItem(outItem);
        this.outgoing.delete(outItem.fileId);
      }
    }
  }

  async sendText(rawText: string): Promise<void> {
    if (this.closed) return;
    const text = String(rawText ?? "").replace(/\r\n?/g, "\n").trim();
    if (!text) return;
    if (text.length > MAX_TEXT_LEN) {
      this.host.showAlert(`Message is too long (max ${Math.round(MAX_TEXT_LEN / 1024)} KB).`);
      return;
    }
    const msgId = this.host.nextMsgId();
    const ts = Date.now();
    const item: TextItem = {
      kind: "text",
      dir: "out",
      msgId,
      text,
      ts,
      state: "sending",
      error: null,
      refs: null,
    };
    this.host.addTextMessage(item);
    this.unackedTexts.set(msgId, { item, sentAt: performance.now(), retries: 0 });
    this.writeTextFrame(item);
  }

  async offerFile(file: File): Promise<void> {
    if (this.closed) return;
    const fileId = this.host.nextFileId();
    const tid = makeTransferId();
    const ts = Date.now();
    const previewUrl = isImageType(file.type, file.name) ? URL.createObjectURL(file) : null;
    const item: TransferItem = {
      kind: "file",
      dir: "out",
      fileId,
      tid,
      gen: 0,
      file,
      name: file.name || "file",
      size: file.size,
      type: file.type || "application/octet-stream",
      thumb: null,
      previewUrl,
      previewFailed: false,
      ts,
      state: "waiting",
      transferred: 0,
      ackBytes: 0,
      rate: 0,
      elapsedMs: 0,
      error: null,
      pauseReason: "",
      manualPause: false,
      autoResume: true,
      startedAt: 0,
      lastUi: 0,
      refs: null,
    };
    this.outgoing.set(fileId, item);
    this.host.addTransferRow(item);
    try {
      const thumb = await generateThumbnail(file);
      if (this.closed || item.state !== "waiting") return;
      item.thumb = thumb || null;
      const meta: Record<string, unknown> = { name: item.name, size: item.size, type: item.type, ts, tid };
      if (thumb) meta.thumb = thumb;
      await this.sendFrame(F_OFFER, fileId, encoder.encode(JSON.stringify(meta)));
    } catch (err) {
      if (this.closed || item.state !== "waiting") return;
      item.state = "error";
      item.error = err instanceof Error ? err.message : String(err);
      this.host.updateTransferItem(item);
      this.outgoing.delete(fileId);
    }
  }

  async finishIncomingFile(item: IncomingTransfer): Promise<void> {
    if (item.finishPromise) return item.finishPromise;
    const p = this.runFinishIncomingFile(item).finally(() => {
      if (item.finishPromise === p) item.finishPromise = null;
    });
    item.finishPromise = p;
    return p;
  }

  private async runFinishIncomingFile(item: IncomingTransfer): Promise<void> {
    if ((item.stagedBytes || 0) !== item.size) {
      await this.failIncomingFile(item, `Received ${item.stagedBytes || 0} of ${item.size} bytes`);
      return;
    }
    if (item.writeError) {
      await this.failIncomingFile(item, item.writeError);
      return;
    }
    let closingWritable = false;
    try {
      const target = item.target;
      if (target._tag === "opfs" || target._tag === "picker") {
        this.flushWriteBatch(item);
        if (item.writeChain) await item.writeChain;
        if (item.writeError) {
          await this.failIncomingFile(item, item.writeError);
          return;
        }
        if (this.closed || item.writeAborted || item.state !== "finishing") return;
        if (target.writable) {
          const w = target.writable;
          target.writable = null;
          closingWritable = true;
          await w.close();
          closingWritable = false;
        }
        if (this.closed || item.writeAborted || item.state !== "finishing") return;
        item.transferred = item.writtenBytes || 0;
        if (target._tag === "picker") {
          if (typeof target.handle.getFile === "function") {
            try {
              const savedFile = await target.handle.getFile();
              if (this.closed || item.writeAborted || item.state !== "finishing") return;
              if (isImageType(item.type, item.name)) {
                item.previewUrl = URL.createObjectURL(savedFile);
                this.host.refreshThumb(item);
              }
            } catch {}
          }
          if (this.closed || item.writeAborted || item.state !== "finishing") return;
          item.target = { _tag: "none" };
        } else if (target.handle.getFile) {
          const file = await target.handle.getFile();
          if (this.closed || item.writeAborted || item.state !== "finishing") return;
          const isImg = isImageType(item.type, item.name);
          if (isImg) {
            item.previewUrl = URL.createObjectURL(file);
            this.host.refreshThumb(item);
          }
          triggerDownload(file, item.name);
          if (!isImg) {
            const partName = target.name;
            item.target = { _tag: "none" };
            const keepMs = Math.max(60_000, Math.min(10 * 60_000, Math.ceil(item.size / (5 * 1024 * 1024)) * 1000));
            setTimeout(() => {
              void opfsRemovePart(partName);
            }, keepMs);
          }
        }
      } else if (target._tag === "memory") {
        if (this.closed || item.writeAborted || item.state !== "finishing") return;
        const blob = new Blob(target.chunks as Uint8Array<ArrayBuffer>[], { type: item.type });
        target.chunks = [];
        if (isImageType(item.type, item.name)) {
          item.previewUrl = URL.createObjectURL(blob);
          this.host.refreshThumb(item);
        }
        triggerDownload(blob, item.name);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (closingWritable) item.writeError = msg;
      if (this.closed || item.writeAborted) return;
      await this.failIncomingFile(item, msg);
      return;
    }
    if (this.closed || item.writeAborted || item.state !== "finishing") return;
    item.tail = undefined;
    item.elapsedMs = performance.now() - item.startedAt;
    item.rate = item.meter ? item.meter.sample(item.transferred) : 0;
    item.state = "done";
    this.host.updateTransferItem(item);
    this.incoming.delete(item.fileId);
    try {
      await this.sendFrame(
        F_DONE,
        item.fileId,
        encoder.encode(JSON.stringify({ tid: item.tid, ok: true, bytes: item.transferred })),
      );
    } catch {}
  }

  async failIncomingFile(item: IncomingTransfer, message: string): Promise<void> {
    if (item.state === "error" || item.state === "done" || item.state === "rejected") return;
    item.writeAborted = true;
    item.state = "error";
    item.error = message;
    this.incoming.delete(item.fileId);
    if (item.writeChain) await item.writeChain.catch(() => {});
    cleanupItemStorage(item);
    this.host.updateTransferItem(item);
    if (this.closed || item.error !== message) return;
    void this.sendFrame(
      F_DONE,
      item.fileId,
      encoder.encode(JSON.stringify({ tid: item.tid, ok: false, error: message })),
    ).catch(() => {});
  }

  async disconnect(): Promise<void> {
    if (this.closed) return;
    this.localBye = true;
    try {
      await this.sendFrame(F_BYE, 0);
      await this.conn.flushPendingDerp?.(350);
    } catch {}
    this.destroy(null, "Session ended.", "bye", true);
  }

  destroy(
    notice: string | null,
    endedText: string | null = null,
    closeReason: string | null = null,
    cleanBye = false,
  ): void {
    if (this.closed) return;
    this.closed = true;
    this.conn.onDerpReconnect = null;
    if (this.timersFiber) {
      const f = this.timersFiber;
      this.timersFiber = null;
      Effect.runFork(Fiber.interrupt(f));
    }
    for (const entry of this.priorityQueue) {
      entry.reject(new Error("Disconnected"));
    }
    this.priorityQueue.length = 0;
    this.activeOutgoing.length = 0;
    for (const entry of this.unackedTexts.values()) {
      if (entry.item.state === "sending") {
        entry.item.state = "queued";
        entry.item.error = null;
        this.host.updateTextMessage(entry.item);
      }
    }
    this.unackedTexts.clear();
    // Preserve partial transfers so reconnecting resumes seamlessly from exact flushed byte offset.
    for (const item of this.outgoing.values()) {
      item.slab = null;
      item.prefetch = null;
      item.gen = (item.gen || 0) + 1;
      if (item.state === "sending") {
        item.state = "paused";
        item.autoResume = !item.manualPause;
        if (!item.manualPause) item.pauseReason = "Waiting for reconnect";
        item.transferred = Math.min(item.transferred, item.ackBytes ?? item.transferred);
        this.host.updateTransferItem(item);
      }
    }
    for (const item of this.incoming.values()) {
      if (item.state === "receiving" || item.state === "finishing") {
        item.state = "paused";
        item.autoResume = !item.manualPause;
        if (!item.manualPause) item.pauseReason = "Waiting for reconnect";
        if (getTargetWritable(item)) {
          this.flushWriteBatch(item);
          item.flushPromise = (item.writeChain || Promise.resolve()).finally(() => {
            item.transferred = item.writtenBytes || 0;
            item.stagedBytes = item.writtenBytes || 0;
            this.host.updateTransferItem(item);
          });
        } else {
          item.transferred = item.writtenBytes || 0;
          item.stagedBytes = item.writtenBytes || 0;
        }
        this.host.updateTransferItem(item);
      } else if (item.state === "choosing") {
        item.state = "waiting";
        this.host.updateTransferItem(item);
      }
    }
    this.outgoing.clear();
    this.incoming.clear();
    void this.conn.close(closeReason).catch(() => {});
    this.host.onSessionDestroyed(this, endedText, cleanBye);
    for (const item of this.host.timeline) {
      if (item.kind === "file" && item.state === "waiting") {
        this.host.updateTransferItem(item);
      }
    }
    if (notice) this.host.showAlert(notice);
    this.host.syncView();
  }
}
