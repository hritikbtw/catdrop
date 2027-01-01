import { enc, toHex } from "./crypto";
import type { TransportConn } from "./types";

export const PKT_CTRL = 0x01;
export const PKT_DATA = 0x02;
export const PKT_PAKE_INIT = 0x03;
export const PKT_PAKE_RESP = 0x04;
export const PKT_PAKE_CONFIRM = 0x05;
export const PKT_PAKE_ERR = 0x06;
export const PKT_PAKE_OK = 0x07;

export const SID_LEN = 16;
export const DERP_CHUNK_SIZE = 31 * 1024;
export const DERP_WINDOW = 6;
export const DERP_WINDOW_MAX = 100;
export const DERP_OOO_MAX = 300;
export const DERP_RETRY_MS = 650;
export const DERP_RETRY_MIN_MS = 350;
export const DERP_RETRY_MAX_MS = 4000;
export const DERP_MAX_RETRIES = 12;
export const DC_CHUNK_SIZE = 64 * 1024;
export const DC_BUFFERED_HIGH = 1024 * 1024;
export const DC_BUFFERED_LOW = 512 * 1024;
export const INITIAL_CREDIT = 8 * 1024 * 1024;
export const REFILL_THRESHOLD = 2 * 1024 * 1024;

export function encodeCtrl(sidBytes: Uint8Array, obj: Record<string, unknown>): Uint8Array {
  const json = enc.encode(JSON.stringify(obj));
  const out = new Uint8Array(1 + SID_LEN + json.length);
  out[0] = PKT_CTRL;
  out.set(sidBytes, 1);
  out.set(json, 1 + SID_LEN);
  return out;
}

export function encodeData(sidBytes: Uint8Array, seq: number, chunk: Uint8Array): Uint8Array {
  const out = new Uint8Array(1 + SID_LEN + 4 + chunk.length);
  out[0] = PKT_DATA;
  out.set(sidBytes, 1);
  new DataView(out.buffer).setUint32(1 + SID_LEN, seq, false);
  out.set(chunk, 1 + SID_LEN + 4);
  return out;
}

interface UnackedEntry {
  send: () => void;
  sentAt: number;
  retries: number;
  sacked?: boolean;
}

interface Waiter<T> {
  resolve: (value: T) => void;
  reject: (err: unknown) => void;
}

export interface StreamConnOptions {
  idBytes: Uint8Array;
  peerNodeKey: string;
  onCtrl: (msg: Record<string, unknown>) => void;
  onData: (seq: number, chunk: Uint8Array) => void;
  onClose?: () => void;
  getDerpWindow?: (() => number) | null;
  onEnsureDerpLanes?: (() => void) | null;
}

export type TransportMode =
  | { readonly _tag: "derp"; readonly peerGone: boolean }
  | { readonly _tag: "dc-negotiating"; readonly peerGone: boolean }
  | { readonly _tag: "dc-open"; readonly restarting: boolean; readonly peerGone: boolean };

// Unified reliable byte stream over either WebRTC DataChannel or DERP relay,
// with receiver-driven credit flow control so senders pause until accepted.
export class StreamConn implements TransportConn {
  public readonly idBytes: Uint8Array;
  public readonly id: string;
  public readonly peerNodeKey: string;

  private readonly sendCtrlRemote: (msg: Record<string, unknown>) => void;
  private readonly sendDataRemote: (seq: number, chunk: Uint8Array) => void;
  private readonly onCloseCb?: () => void;
  private readonly getDerpWindow: (() => number) | null;
  private readonly onEnsureDerpLanes: (() => void) | null;
  public onDerpReconnect: (() => void) | null = null;

  public dc: RTCDataChannel | null = null;
  public pc: RTCPeerConnection | null = null;
  public mode: TransportMode = { _tag: "derp", peerGone: false };
  public peerGoneTimer: ReturnType<typeof setTimeout> | null = null;
  public peerClosedBye = false;

  get usingDC(): boolean {
    return this.mode._tag === "dc-open";
  }

  get dcRestarting(): boolean {
    return this.mode._tag === "dc-open" && this.mode.restarting;
  }

  private dcRecoverable(): boolean {
    const st = this.pc?.connectionState;
    return (
      (st === "disconnected" || st === "connecting" || st === "new" || this.dcRestarting) &&
      this.dc?.readyState === "open"
    );
  }

  get peerDerpGone(): boolean {
    return this.mode.peerGone;
  }

  setDcRestarting(restarting: boolean): void {
    if (this.mode._tag === "dc-open" && this.mode.restarting !== restarting) {
      this.mode = { ...this.mode, restarting };
    }
  }

  markPeerDerpGone(): void {
    if (!this.mode.peerGone) {
      this.mode = { ...this.mode, peerGone: true };
    }
  }

  private recvQueue: Uint8Array[] = [];
  private recvWaiters: Array<Waiter<Uint8Array | null>> = [];
  public remoteFin = false;
  public closed = false;
  private localFin = false;
  private pendingCredit = 0;

  public sendCredit = INITIAL_CREDIT;
  private creditWaiters: Array<Waiter<void>> = [];
  public statsTimer: ReturnType<typeof setInterval> | null = null;
  public failError: Error | null = null;

  // Reliable ordered layer for DERP fallback (DERP relays can drop bursts).
  private derpSendSeq = 1;
  private readonly derpUnacked = new Map<number, UnackedEntry>();
  private derpWindowWaiters: Array<Waiter<void>> = [];
  private derpRetryTimer: ReturnType<typeof setInterval> | null = null;
  private derpRecvNext = 1;
  private readonly derpOOO = new Map<number, Uint8Array>();
  private derpFinSeq: number | null = null;
  private derpAckTimer: ReturnType<typeof setTimeout> | null = null;
  private derpUnackedRecv = 0;
  private derpSrtt = 0;
  private derpRttVar = 0;
  private dcFrameBuf: Uint8Array<ArrayBuffer> | null = null;
  private writeLock: Promise<void> = Promise.resolve();

  getDerpStats(): { window: number; srtt: number; rttVar: number; unacked: number } {
    return {
      window: this.getEffectiveDerpWindow(),
      srtt: Math.round(this.derpSrtt),
      rttVar: Math.round(this.derpRttVar),
      unacked: this.derpUnacked.size,
    };
  }

  private getEffectiveDerpWindow(overrideMax: number | null = null): number {
    if (overrideMax !== null) return overrideMax;
    return this.getDerpWindow ? this.getDerpWindow() : DERP_WINDOW;
  }

  private computeDerpRto(): number {
    if (this.derpSrtt <= 0) return DERP_RETRY_MS;
    const raw = this.derpSrtt + Math.max(80, 4 * this.derpRttVar);
    return Math.max(DERP_RETRY_MIN_MS, Math.min(1500, raw));
  }

  constructor(opts: StreamConnOptions) {
    this.idBytes = opts.idBytes;
    this.id = toHex(opts.idBytes);
    this.peerNodeKey = opts.peerNodeKey;
    this.sendCtrlRemote = opts.onCtrl;
    this.sendDataRemote = opts.onData;
    this.onCloseCb = opts.onClose;
    this.getDerpWindow = opts.getDerpWindow ?? null;
    this.onEnsureDerpLanes = opts.onEnsureDerpLanes ?? null;
  }

  /**
   * Drop an active DataChannel by failing the stream cleanly so Effect auto-reconnect
   * re-establishes (preferring WebRTC P2P again) and resumes from the exact flushed byte offset.
   * This removes the fragile mid-stream dc-lost/dc-lost-ack lockstep switching protocol.
   */
  fallbackToDerp(_notifyRemote = true): void {
    if (this.closed) return;
    if (this.mode._tag === "dc-open") {
      if (!this.remoteFin) {
        this.fail(new Error("Connection lost."));
      }
      return;
    }
    if (!this.pc && !this.dc) return;
    if (this.statsTimer) {
      clearInterval(this.statsTimer);
      this.statsTimer = null;
    }
    const oldDc = this.dc;
    const oldPc = this.pc;
    this.dc = null;
    this.pc = null;
    try {
      if (oldDc) {
        oldDc.onopen = null;
        oldDc.onmessage = null;
        oldDc.onclose = null;
        oldDc.onerror = null;
        oldDc.close();
      }
    } catch {}
    try {
      if (oldPc) {
        oldPc.onconnectionstatechange = null;
        oldPc.onicecandidate = null;
        oldPc.ondatachannel = null;
        oldPc.close();
      }
    } catch {}
    this.mode = { _tag: "derp", peerGone: this.mode.peerGone };
  }

  attachDataChannel(dc: RTCDataChannel, onOpen?: () => void): void {
    this.dc = dc;
    if (this.mode._tag !== "dc-open") {
      this.mode = { _tag: "dc-negotiating", peerGone: this.mode.peerGone };
    }
    dc.binaryType = "arraybuffer";
    dc.bufferedAmountLowThreshold = DC_BUFFERED_LOW;
    dc.onopen = () => {
      if (this.closed || this.dc !== dc) return;
      // Never switch a stream from DERP to DC once any sequenced DERP bytes are in flight.
      if (
        this.derpSendSeq > 1 ||
        this.derpUnacked.size > 0 ||
        this.derpRecvNext > 1 ||
        this.derpOOO.size > 0 ||
        this.derpFinSeq !== null
      ) {
        this.fallbackToDerp(false);
        return;
      }
      this.mode = { _tag: "dc-open", restarting: false, peerGone: this.mode.peerGone };
      if (this.derpRetryTimer) {
        clearInterval(this.derpRetryTimer);
        this.derpRetryTimer = null;
      }
      this.wakeDerpWindowWaiters();
      onOpen?.();
    };
    dc.onmessage = (event) => {
      const bytes = new Uint8Array(event.data as ArrayBuffer);
      if (bytes.length < 1) return;
      const kind = bytes[0];
      if (kind === PKT_CTRL) {
        try {
          const msg = JSON.parse(new TextDecoder().decode(bytes.subarray(1))) as Record<string, unknown>;
          this.handleRemoteCtrl(msg);
        } catch {}
      } else if (kind === PKT_DATA) {
        this.pushIncoming(bytes.subarray(1), true);
      }
    };
    dc.onclose = () => {
      if (this.usingDC && !this.closed && !this.remoteFin) {
        this.fallbackToDerp(true);
      }
    };
    dc.onerror = () => {
      if (this.usingDC && !this.closed && !this.remoteFin) {
        this.fallbackToDerp(true);
      }
    };
  }

  private buildDerpSacks(): Array<[number, number]> | undefined {
    if (this.derpOOO.size === 0) return undefined;
    const seqs = Array.from(this.derpOOO.keys()).sort((a, b) => a - b);
    const ranges: Array<[number, number]> = [];
    let start = seqs[0];
    let end = start;
    for (let i = 1; i < seqs.length; i += 1) {
      const s = seqs[i];
      if (s === end + 1) {
        end = s;
      } else {
        ranges.push([start, end]);
        if (ranges.length >= 8) return ranges;
        start = s;
        end = s;
      }
    }
    ranges.push([start, end]);
    return ranges;
  }

  private emitDerpAck(): void {
    if (this.closed) return;
    this.derpUnackedRecv = 0;
    const msg: Record<string, unknown> = { type: "ack", next: this.derpRecvNext };
    const sacks = this.buildDerpSacks();
    if (sacks) msg.sacks = sacks;
    try {
      this.sendCtrlRemote(msg);
    } catch {}
  }

  private scheduleDerpAck(force = false): void {
    if (this.closed) return;
    this.derpUnackedRecv += 1;
    if (force || this.derpUnackedRecv >= 8) {
      if (this.derpAckTimer) {
        clearTimeout(this.derpAckTimer);
        this.derpAckTimer = null;
      }
      this.emitDerpAck();
      return;
    }
    if (this.derpAckTimer) return;
    this.derpAckTimer = setTimeout(() => {
      this.derpAckTimer = null;
      this.emitDerpAck();
    }, 4);
  }

  pushDerpData(body: Uint8Array): void {
    if (this.closed || body.length < 4) return;
    // Ignore stale/unexpected DERP data only while the WebRTC DataChannel is actually healthy.
    if (this.dcHealthy()) return;
    const seq = new DataView(body.buffer, body.byteOffset, 4).getUint32(0, false);
    const data = body.subarray(4);
    if (seq < this.derpRecvNext) {
      this.scheduleDerpAck(true);
      return;
    }
    if (seq === this.derpRecvNext) {
      this.pushIncoming(data);
      this.derpRecvNext += 1;
      while (this.derpOOO.has(this.derpRecvNext)) {
        const nextData = this.derpOOO.get(this.derpRecvNext)!;
        this.derpOOO.delete(this.derpRecvNext);
        this.pushIncoming(nextData, true);
        this.derpRecvNext += 1;
      }
      if (this.derpFinSeq !== null && this.derpRecvNext === this.derpFinSeq) {
        this.derpRecvNext += 1;
        this.derpFinSeq = null;
        this.remoteFin = true;
        this.wakeRecvWaiters();
      }
    } else if (this.derpOOO.size < DERP_OOO_MAX && !this.derpOOO.has(seq)) {
      this.derpOOO.set(seq, data.slice());
    }
    this.scheduleDerpAck();
  }

  private ensureDerpRetryTimer(): void {
    if (this.derpRetryTimer || this.closed || this.mode._tag === "dc-open") return;
    this.derpRetryTimer = setInterval(() => {
      if (this.closed || this.derpUnacked.size === 0 || this.mode._tag === "dc-open") {
        if (this.derpRetryTimer) clearInterval(this.derpRetryTimer);
        this.derpRetryTimer = null;
        return;
      }
      const now = performance.now();
      const base = this.computeDerpRto();
      let resent = 0;
      for (const entry of this.derpUnacked.values()) {
        if (entry.sacked) continue;
        const wait = Math.min(DERP_RETRY_MAX_MS, base * Math.pow(1.4, entry.retries));
        if (now - entry.sentAt < wait) continue;
        if (entry.retries >= DERP_MAX_RETRIES) {
          this.fail(new Error("Connection lost."));
          return;
        }
        entry.retries += 1;
        entry.sentAt = now;
        try {
          entry.send();
        } catch {}
        resent += 1;
        if (resent >= 4) break;
      }
    }, 100);
  }

  kickDerpRetries(): void {
    if (this.closed) return;
    const now = performance.now();
    for (const entry of this.derpUnacked.values()) {
      if (entry.sacked) continue;
      entry.sentAt = now;
      try {
        entry.send();
      } catch {}
    }
    this.onDerpReconnect?.();
  }

  async flushPendingDerp(timeoutMs = 350): Promise<void> {
    if (this.closed || this.usingDC || this.derpUnacked.size === 0) return;
    const deadline = performance.now() + timeoutMs;
    while (!this.closed && !this.usingDC && this.derpUnacked.size > 0 && performance.now() < deadline) {
      await new Promise((r) => setTimeout(r, 25));
    }
  }

  private async waitForDerpWindow(maxWindow: number | null = null): Promise<void> {
    while (true) {
      if (this.mode._tag === "dc-open") break;
      const limit = this.getEffectiveDerpWindow(maxWindow);
      if (this.derpUnacked.size < limit) break;
      if (this.closed) throw this.failError || new Error("Connection closed");
      await new Promise<void>((resolve, reject) => {
        this.derpWindowWaiters.push({ resolve, reject });
      });
    }
  }

  wakeDerpWindowWaiters(): void {
    while (this.derpWindowWaiters.length) {
      const waiter = this.derpWindowWaiters.shift()!;
      if (this.closed) waiter.reject(this.failError || new Error("Connection closed"));
      else waiter.resolve();
    }
  }

  private sendDerpReliable(sendFn: (seq: number) => void): number {
    const seq = this.derpSendSeq++;
    const doSend = () => sendFn(seq);
    this.derpUnacked.set(seq, { send: doSend, sentAt: performance.now(), retries: 0 });
    doSend();
    this.ensureDerpRetryTimer();
    return seq;
  }

  handleRemoteCtrl(msg: Record<string, unknown>): void {
    if (!msg || typeof msg !== "object") return;
    if (msg.type === "win") {
      const n = Number(msg.bytes);
      if (Number.isFinite(n) && n > 0) {
        this.sendCredit += n;
        this.wakeCreditWaiters();
      }
    } else if (msg.type === "ack") {
      const next = Number(msg.next);
      if (Number.isFinite(next) && next > 0) {
        const now = performance.now();
        const sacks = Array.isArray(msg.sacks) ? msg.sacks : null;
        let freed = false;
        const sampleRtt = (entry: UnackedEntry) => {
          if (entry.retries !== 0) return;
          const sample = Math.max(10, Math.min(2000, now - entry.sentAt));
          if (this.derpSrtt <= 0) {
            this.derpSrtt = sample;
            this.derpRttVar = sample * 0.5;
          } else {
            const diff = Math.abs(this.derpSrtt - sample);
            this.derpRttVar = 0.75 * this.derpRttVar + 0.25 * diff;
            this.derpSrtt = 0.875 * this.derpSrtt + 0.125 * sample;
          }
        };
        let firstSackStart = Infinity;
        if (sacks) {
          for (const range of sacks) {
            if (!Array.isArray(range) || range.length !== 2) continue;
            const start = Number(range[0]);
            const end = Number(range[1]);
            if (!Number.isFinite(start) || !Number.isFinite(end) || end < start || end - start > DERP_OOO_MAX) continue;
            if (start >= next && start < firstSackStart) firstSackStart = start;
            for (let s = Math.max(next, start); s <= end; s += 1) {
              const entry = this.derpUnacked.get(s);
              if (entry && !entry.sacked) {
                sampleRtt(entry);
                entry.sacked = true;
              }
            }
          }
        }
        for (const [seq, entry] of Array.from(this.derpUnacked.entries())) {
          if (seq < next) {
            if (!entry.sacked) sampleRtt(entry);
            this.derpUnacked.delete(seq);
            freed = true;
          }
        }
        // Fast-retransmit missing gaps strictly below a received SACK range (capped at 4 per ACK).
        if (Number.isFinite(firstSackStart)) {
          const minGapMs = Math.max(180, this.derpSrtt > 0 ? this.derpSrtt * 0.45 : 220);
          let fastSent = 0;
          for (const [seq, entry] of this.derpUnacked.entries()) {
            if (seq >= firstSackStart || entry.sacked) continue;
            if (now - entry.sentAt < minGapMs) continue;
            if (entry.retries >= DERP_MAX_RETRIES) continue;
            entry.retries += 1;
            entry.sentAt = now;
            try {
              entry.send();
            } catch {}
            fastSent += 1;
            if (fastSent >= 4) break;
          }
        }
        if (freed) this.wakeDerpWindowWaiters();
      }
    } else if (msg.type === "fin") {
      if (typeof msg.seq === "number") {
        if (msg.seq < this.derpRecvNext) {
          this.scheduleDerpAck();
        } else if (msg.seq === this.derpRecvNext) {
          this.derpRecvNext += 1;
          this.remoteFin = true;
          this.wakeRecvWaiters();
          this.scheduleDerpAck();
        } else {
          this.derpFinSeq = msg.seq;
          this.scheduleDerpAck();
        }
      } else {
        this.remoteFin = true;
        this.wakeRecvWaiters();
      }
    } else if (msg.type === "dc-lost") {
      // Backwards compatibility with older peers still running mid-stream fallback.
      this.fallbackToDerp(false);
    } else if (msg.type === "close") {
      if (msg.reason === "bye") this.peerClosedBye = true;
      this.remoteFin = true;
      if (msg.error && !this.failError) this.failError = new Error(String(msg.error));
      this.wakeRecvWaiters();
      this.wakeCreditWaiters();
      this.wakeDerpWindowWaiters();
    }
  }

  dcHealthy(): boolean {
    return Boolean(
      this.mode._tag === "dc-open" &&
        this.dc?.readyState === "open" &&
        (!this.pc?.connectionState || this.pc.connectionState === "connected"),
    );
  }

  clearPeerGoneTimer(): void {
    if (this.mode.peerGone) {
      this.mode = { ...this.mode, peerGone: false };
    }
    if (this.peerGoneTimer) {
      clearTimeout(this.peerGoneTimer);
      this.peerGoneTimer = null;
    }
  }

  private pushIncoming(bytes: Uint8Array, owned = false): void {
    if (this.closed || !bytes.length) return;
    this.clearPeerGoneTimer();
    const out = owned ? bytes : bytes.slice();
    if (this.recvWaiters.length) {
      const waiter = this.recvWaiters.shift()!;
      this.consumeCredit(out.length);
      waiter.resolve(out);
    } else {
      this.recvQueue.push(out);
    }
  }

  private consumeCredit(count: number): void {
    this.pendingCredit += count;
    if (this.pendingCredit >= REFILL_THRESHOLD && !this.closed && !this.remoteFin) {
      const grant = this.pendingCredit;
      this.pendingCredit = 0;
      this.sendControl({ type: "win", bytes: grant });
    }
  }

  private sendControl(msg: Record<string, unknown>): void {
    if (this.closed) return;
    if (this.dcHealthy() && this.dc) {
      const body = enc.encode(JSON.stringify(msg));
      const frame = new Uint8Array(1 + body.length);
      frame[0] = PKT_CTRL;
      frame.set(body, 1);
      try {
        this.dc.send(frame);
        return;
      } catch {}
    }
    try {
      this.sendCtrlRemote(msg);
    } catch {}
  }

  private async waitForCredit(amount: number): Promise<number> {
    while (this.sendCredit <= 0) {
      if (this.closed) throw this.failError || new Error("Connection closed");
      await new Promise<void>((resolve, reject) => {
        this.creditWaiters.push({ resolve, reject });
      });
    }
    return Math.min(amount, this.sendCredit);
  }

  private wakeCreditWaiters(): void {
    while (this.creditWaiters.length) {
      const waiter = this.creditWaiters.shift()!;
      if (this.closed) waiter.reject(this.failError || new Error("Connection closed"));
      else waiter.resolve();
    }
  }

  private wakeRecvWaiters(): void {
    while (this.recvWaiters.length) {
      const waiter = this.recvWaiters.shift()!;
      if (this.recvQueue.length) {
        const next = this.recvQueue.shift()!;
        this.consumeCredit(next.length);
        waiter.resolve(next);
      } else if (this.failError) {
        waiter.reject(this.failError);
      } else {
        waiter.resolve(null);
      }
    }
  }

  private async waitForDataChannelDrain(reserve = 0): Promise<void> {
    const dc = this.dc;
    const high = Math.max(DC_BUFFERED_LOW, DC_BUFFERED_HIGH - reserve);
    if (!dc || dc.readyState !== "open" || dc.bufferedAmount <= high) return;
    await new Promise<void>((resolve) => {
      const done = () => {
        dc.removeEventListener("bufferedamountlow", done);
        dc.removeEventListener("close", done);
        resolve();
      };
      dc.addEventListener("bufferedamountlow", done, { once: true });
      dc.addEventListener("close", done, { once: true });
      if (dc.bufferedAmount <= DC_BUFFERED_LOW || dc.readyState !== "open") done();
    });
  }

  private async waitForDcRecovery(timeoutMs = 8000): Promise<boolean> {
    const deadline = performance.now() + timeoutMs;
    while (!this.closed && this.mode._tag === "dc-open" && performance.now() < deadline) {
      if (this.dcHealthy()) return true;
      await new Promise((r) => setTimeout(r, 100));
    }
    return this.dcHealthy();
  }

  private bulkLock: Promise<void> = Promise.resolve();

  async write(bytes: Uint8Array, { priority = false }: { priority?: boolean } = {}): Promise<void> {
    if (this.closed || this.localFin) throw new Error("Stream is closed for writing");
    const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (priority) {
      await this.runWithWriteLock(() => this.writeSerialized(data, true));
      return;
    }
    // Serialize bulk frames via bulkLock so frames never interleave, while releasing
    // writeLock between waits so priority control frames never starve behind bulk writes.
    const prevBulk = this.bulkLock;
    let releaseBulk!: () => void;
    this.bulkLock = new Promise<void>((res) => {
      releaseBulk = res;
    });
    await prevBulk;
    try {
      await this.writeBulk(data);
    } finally {
      releaseBulk();
    }
  }

  private async runWithWriteLock(fn: () => Promise<void>): Promise<void> {
    const prev = this.writeLock;
    let release!: () => void;
    this.writeLock = new Promise<void>((res) => {
      release = res;
    });
    await prev;
    try {
      await fn();
    } finally {
      release();
    }
  }

  private async waitForCreditAtLeast(need: number): Promise<void> {
    while (this.sendCredit < need) {
      if (this.closed) throw this.failError || new Error("Connection closed");
      await new Promise<void>((resolve, reject) => {
        this.creditWaiters.push({ resolve, reject });
      });
    }
  }

  private async writeBulk(data: Uint8Array): Promise<void> {
    if (data.length === 0) return;
    const creditNeed = Math.min(data.length, INITIAL_CREDIT - REFILL_THRESHOLD);
    // Wait for full frame credit / drain / DERP window outside writeLock so priority frames never starve
    // behind a stalled link, then hold writeLock for the whole frame so frames can never interleave.
    while (true) {
      if (this.closed || this.localFin) throw this.failError || new Error("Stream is closed for writing");
      const wasDcOpen = this.mode._tag === "dc-open";
      let useDC = wasDcOpen && this.dcHealthy();
      if (wasDcOpen && !useDC) {
        if (this.dcRecoverable()) {
          useDC = await this.waitForDcRecovery(8000);
        }
        if (!useDC) {
          this.fallbackToDerp(true);
          throw this.failError || new Error("Connection lost.");
        }
      }
      await this.waitForCreditAtLeast(creditNeed);
      const dcReserve = Math.min(data.length, DC_BUFFERED_HIGH - DC_BUFFERED_LOW);
      if (useDC) {
        await this.waitForDataChannelDrain(dcReserve);
        if (this.mode._tag === "dc-open" && !this.dcHealthy()) {
          if (this.dcRecoverable()) {
            const recovered = await this.waitForDcRecovery(8000);
            if (!recovered) {
              this.fallbackToDerp(true);
              throw this.failError || new Error("Connection lost.");
            }
          } else {
            this.fallbackToDerp(true);
            throw this.failError || new Error("Connection lost.");
          }
        }
      } else if (this.mode._tag !== "dc-open") {
        this.onEnsureDerpLanes?.();
        await this.waitForDerpWindow(this.getEffectiveDerpWindow());
      }
      let retry = false;
      await this.runWithWriteLock(async () => {
        if (this.closed || this.localFin) throw this.failError || new Error("Connection closed");
        const curDcOpen = this.mode._tag === "dc-open";
        const frameUseDC = curDcOpen && this.dcHealthy();
        if (curDcOpen && !frameUseDC) {
          if (this.dcRecoverable()) {
            retry = true;
            return;
          }
          this.fallbackToDerp(true);
          throw this.failError || new Error("Connection lost.");
        }
        if (
          frameUseDC &&
          this.dc &&
          this.dc.bufferedAmount > Math.max(DC_BUFFERED_LOW, DC_BUFFERED_HIGH - dcReserve)
        ) {
          retry = true;
          return;
        }
        if (!frameUseDC && this.derpUnacked.size >= this.getEffectiveDerpWindow()) {
          retry = true;
          return;
        }
        if (this.sendCredit < creditNeed) {
          retry = true;
          return;
        }
        await this.writeFrameLocked(data, frameUseDC, false);
      });
      if (!retry) return;
    }
  }

  private async writeSerialized(bytes: Uint8Array, priority: boolean): Promise<void> {
    if (this.closed || this.localFin) throw new Error("Stream is closed for writing");
    const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (data.length === 0) return;
    const wasDcOpen = this.mode._tag === "dc-open";
    let frameUseDC = wasDcOpen && this.dcHealthy();
    if (wasDcOpen && !frameUseDC) {
      // Give ICE restart a chance to recover during transient disconnect/restart instead of aborting instantly.
      if (this.dcRecoverable()) {
        frameUseDC = await this.waitForDcRecovery(8000);
      }
      if (!frameUseDC) {
        this.fallbackToDerp(true);
        throw this.failError || new Error("Connection lost.");
      }
    }
    await this.writeFrameLocked(data, frameUseDC, priority);
  }

  private async writeFrameLocked(data: Uint8Array, useDC: boolean, priority: boolean): Promise<void> {
    let off = 0;
    while (off < data.length) {
      if (this.closed || this.localFin) throw this.failError || new Error("Stream is closed for writing");
      const chunkMax = useDC ? DC_CHUNK_SIZE : DERP_CHUNK_SIZE;
      const take = priority
        ? Math.min(chunkMax, data.length - off)
        : await this.waitForCredit(Math.min(chunkMax, data.length - off));
      const slice = data.subarray(off, off + take);
      if (useDC) {
        if (!this.dcHealthy() && this.dcRecoverable()) {
          await this.waitForDcRecovery(8000);
        }
        if (!priority) await this.waitForDataChannelDrain();
        if (!this.dcHealthy() || !this.dc) {
          this.fallbackToDerp(true);
          throw this.failError || new Error("Connection lost.");
        }
        if (!this.dcFrameBuf || this.dcFrameBuf.length < 1 + DC_CHUNK_SIZE) {
          this.dcFrameBuf = new Uint8Array(1 + DC_CHUNK_SIZE);
        }
        const frame = this.dcFrameBuf.subarray(0, 1 + slice.length);
        frame[0] = PKT_DATA;
        frame.set(slice, 1);
        try {
          this.dc.send(frame);
        } catch {
          this.fallbackToDerp(true);
          throw this.failError || new Error("Connection lost.");
        }
      } else {
        this.onEnsureDerpLanes?.();
        const baseWin = this.getEffectiveDerpWindow();
        await this.waitForDerpWindow(priority ? baseWin + 10 : baseWin);
        if (this.closed) throw this.failError || new Error("Connection closed");
        if (this.mode._tag === "dc-open") {
          if (off === 0 && this.derpUnacked.size === 0) {
            useDC = true;
            continue;
          }
          this.fallbackToDerp(true);
          throw this.failError || new Error("Connection lost.");
        }
        const copy = slice.slice();
        this.sendDerpReliable((seq) => this.sendDataRemote(seq, copy));
      }
      if (!priority) this.sendCredit -= take;
      off += take;
    }
  }

  async read(): Promise<Uint8Array | null> {
    if (this.recvQueue.length) {
      const next = this.recvQueue.shift()!;
      this.consumeCredit(next.length);
      return next;
    }
    if (this.failError) throw this.failError;
    if (this.remoteFin || this.closed) return null;
    return new Promise<Uint8Array | null>((resolve, reject) => {
      this.recvWaiters.push({ resolve, reject });
    });
  }

  async closeWrite(): Promise<void> {
    if (this.localFin || this.closed) return;
    this.localFin = true;
    if (this.mode._tag === "dc-open") {
      let ok = this.dcHealthy();
      if (!ok && this.dcRecoverable()) {
        ok = await this.waitForDcRecovery(8000);
      }
      if (this.closed) return;
      if (ok) {
        this.sendControl({ type: "fin" });
      } else {
        this.fallbackToDerp(true);
      }
      return;
    }
    await this.waitForDerpWindow();
    if (this.closed) return;
    const modeTag: string = this.mode._tag;
    if (modeTag === "dc-open") {
      let ok = this.dcHealthy();
      if (!ok && this.dcRecoverable()) {
        ok = await this.waitForDcRecovery(8000);
      }
      if (this.closed) return;
      if (ok) {
        this.sendControl({ type: "fin" });
      } else {
        this.fallbackToDerp(true);
      }
      return;
    }
    this.sendDerpReliable((seq) => this.sendCtrlRemote({ type: "fin", seq }));
  }

  fail(error: Error): void {
    if (!this.failError) this.failError = error;
    this.closed = true;
    this.wakeRecvWaiters();
    this.wakeCreditWaiters();
    this.wakeDerpWindowWaiters();
    this.cleanup();
  }

  async close(reason: string | null = null): Promise<void> {
    if (this.closed) return;
    const msg: Record<string, unknown> = reason ? { type: "close", reason } : { type: "close" };
    try {
      this.sendControl(msg);
    } catch {}
    if (this.dcHealthy()) {
      try {
        this.sendCtrlRemote(msg);
      } catch {}
    }
    this.closed = true;
    this.wakeRecvWaiters();
    this.wakeCreditWaiters();
    this.wakeDerpWindowWaiters();
    this.cleanup();
  }

  private cleanup(): void {
    this.clearPeerGoneTimer();
    if (this.statsTimer) {
      clearInterval(this.statsTimer);
      this.statsTimer = null;
    }
    if (this.derpRetryTimer) {
      clearInterval(this.derpRetryTimer);
      this.derpRetryTimer = null;
    }
    if (this.derpAckTimer) {
      clearTimeout(this.derpAckTimer);
      this.derpAckTimer = null;
    }
    this.derpUnacked.clear();
    this.derpOOO.clear();
    try {
      this.dc?.close();
    } catch {}
    try {
      this.pc?.close();
    } catch {}
    this.dc = null;
    this.pc = null;
    this.onCloseCb?.();
  }
}
