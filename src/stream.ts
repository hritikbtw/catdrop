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
export const DERP_WINDOW = 16;
export const DERP_WINDOW_MAX = 100;
export const DERP_OOO_MAX = 300;
export const DERP_RETRY_MS = 450;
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
  onFallbackDerp?: () => void;
  onPeerDerpGoneFallback?: () => void;
  getDerpWindow?: (() => number) | null;
  onEnsureDerpLanes?: (() => void) | null;
}

export type TransportMode =
  | { readonly _tag: "derp"; readonly peerGone: boolean }
  | { readonly _tag: "dc-negotiating"; readonly peerGone: boolean }
  | { readonly _tag: "dc-open"; readonly restarting: boolean; readonly peerGone: boolean }
  | { readonly _tag: "dc-fallback"; readonly retries: number; readonly sentAt: number; readonly peerGone: boolean };

// Unified reliable byte stream over either WebRTC DataChannel or DERP relay,
// with receiver-driven credit flow control so senders pause until accepted.
export class StreamConn implements TransportConn {
  public readonly idBytes: Uint8Array;
  public readonly id: string;
  public readonly peerNodeKey: string;

  private readonly sendCtrlRemote: (msg: Record<string, unknown>) => void;
  private readonly sendDataRemote: (seq: number, chunk: Uint8Array) => void;
  private readonly onCloseCb?: () => void;
  private readonly onFallbackDerp?: () => void;
  private readonly onPeerDerpGoneFallback?: () => void;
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

  get dcLostPending(): boolean {
    return this.mode._tag === "dc-fallback";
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
  private derpSmRtt = 0;
  private dcFrameBuf: Uint8Array<ArrayBuffer> | null = null;

  constructor(opts: StreamConnOptions) {
    this.idBytes = opts.idBytes;
    this.id = toHex(opts.idBytes);
    this.peerNodeKey = opts.peerNodeKey;
    this.sendCtrlRemote = opts.onCtrl;
    this.sendDataRemote = opts.onData;
    this.onCloseCb = opts.onClose;
    this.onFallbackDerp = opts.onFallbackDerp;
    this.onPeerDerpGoneFallback = opts.onPeerDerpGoneFallback;
    this.getDerpWindow = opts.getDerpWindow ?? null;
    this.onEnsureDerpLanes = opts.onEnsureDerpLanes ?? null;
  }

  fallbackToDerp(notifyRemote = true): void {
    if (this.closed) return;
    if (!this.usingDC && !this.pc && !this.dc) return;
    const wasUsingDC = this.mode._tag === "dc-open";
    const peerWasGone = this.mode.peerGone;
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
        oldDc.onclose = null;
        oldDc.onerror = null;
        oldDc.close();
      }
    } catch {}
    try {
      if (oldPc) {
        oldPc.onconnectionstatechange = null;
        oldPc.onicecandidate = null;
        oldPc.close();
      }
    } catch {}
    if (notifyRemote && wasUsingDC && !this.remoteFin) {
      this.mode = { _tag: "dc-fallback", retries: 0, sentAt: performance.now(), peerGone: peerWasGone };
      try {
        this.sendCtrlRemote({ type: "dc-lost" });
      } catch {}
      this.ensureDerpRetryTimer();
    } else {
      this.mode = { _tag: "derp", peerGone: peerWasGone };
      if (!notifyRemote) {
        try {
          this.sendCtrlRemote({ type: "dc-lost-ack" });
        } catch {}
      }
    }
    if (wasUsingDC) {
      this.onFallbackDerp?.();
      if (peerWasGone) this.onPeerDerpGoneFallback?.();
    }
  }

  attachDataChannel(dc: RTCDataChannel, onOpen?: () => void): void {
    this.dc = dc;
    if (this.mode._tag !== "dc-open") {
      this.mode = { _tag: "dc-negotiating", peerGone: this.mode.peerGone };
    }
    dc.binaryType = "arraybuffer";
    dc.bufferedAmountLowThreshold = DC_BUFFERED_LOW;
    dc.onopen = () => {
      if (this.closed) return;
      this.mode = { _tag: "dc-open", restarting: false, peerGone: this.mode.peerGone };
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

  private scheduleDerpAck(force = false): void {
    if (this.closed) return;
    this.derpUnackedRecv += 1;
    if (force || this.derpUnackedRecv >= 8) {
      if (this.derpAckTimer) {
        clearTimeout(this.derpAckTimer);
        this.derpAckTimer = null;
      }
      this.derpUnackedRecv = 0;
      try {
        this.sendCtrlRemote({ type: "ack", next: this.derpRecvNext });
      } catch {}
      return;
    }
    if (this.derpAckTimer) return;
    this.derpAckTimer = setTimeout(() => {
      this.derpAckTimer = null;
      if (this.closed) return;
      this.derpUnackedRecv = 0;
      try {
        this.sendCtrlRemote({ type: "ack", next: this.derpRecvNext });
      } catch {}
    }, 4);
  }

  pushDerpData(body: Uint8Array): void {
    if (this.closed || body.length < 4) return;
    // Peer is actively transmitting on DERP — immediately drop our DC so both sides stay in lockstep.
    if (this.usingDC) {
      this.fallbackToDerp(false);
    }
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
        this.remoteFin = true;
        this.wakeRecvWaiters();
      }
    } else if (this.derpOOO.size < DERP_OOO_MAX && !this.derpOOO.has(seq)) {
      this.derpOOO.set(seq, data.slice());
    }
    this.scheduleDerpAck();
  }

  private ensureDerpRetryTimer(): void {
    if (this.derpRetryTimer || this.closed) return;
    this.derpRetryTimer = setInterval(() => {
      if (this.closed || (this.derpUnacked.size === 0 && !this.dcLostPending)) {
        if (this.derpRetryTimer) clearInterval(this.derpRetryTimer);
        this.derpRetryTimer = null;
        return;
      }
      const now = performance.now();
      if (this.mode._tag === "dc-fallback") {
        const wait = Math.min(DERP_RETRY_MAX_MS, DERP_RETRY_MS * Math.pow(1.4, this.mode.retries));
        if (now - this.mode.sentAt >= wait) {
          if (this.mode.retries >= DERP_MAX_RETRIES) {
            this.mode = { _tag: "derp", peerGone: this.mode.peerGone };
          } else {
            this.mode = { ...this.mode, retries: this.mode.retries + 1, sentAt: now };
            try {
              this.sendCtrlRemote({ type: "dc-lost" });
            } catch {}
          }
        }
      }
      for (const entry of this.derpUnacked.values()) {
        const base = this.derpSmRtt > 0 ? Math.max(DERP_RETRY_MS, this.derpSmRtt * 2.5) : DERP_RETRY_MS;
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
      }
    }, 150);
  }

  kickDerpRetries(): void {
    if (this.closed) return;
    const now = performance.now();
    if (this.mode._tag === "dc-fallback") {
      this.mode = { ...this.mode, sentAt: now };
      try {
        this.sendCtrlRemote({ type: "dc-lost" });
      } catch {}
    }
    for (const entry of this.derpUnacked.values()) {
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
      const limit = maxWindow ?? (this.getDerpWindow ? this.getDerpWindow() : DERP_WINDOW);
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
        let freed = false;
        for (const [seq, entry] of Array.from(this.derpUnacked.entries())) {
          if (seq < next) {
            if (entry.retries === 0) {
              const sample = Math.max(10, Math.min(2000, now - entry.sentAt));
              this.derpSmRtt = this.derpSmRtt > 0 ? this.derpSmRtt * 0.8 + sample * 0.2 : sample;
            }
            this.derpUnacked.delete(seq);
            freed = true;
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
      this.fallbackToDerp(false);
    } else if (msg.type === "dc-lost-ack") {
      if (this.mode._tag === "dc-fallback") {
        this.mode = { _tag: "derp", peerGone: this.mode.peerGone };
      }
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

  private async waitForDataChannelDrain(): Promise<void> {
    const dc = this.dc;
    if (!dc || dc.readyState !== "open" || dc.bufferedAmount <= DC_BUFFERED_HIGH) return;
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

  async write(bytes: Uint8Array, { priority = false }: { priority?: boolean } = {}): Promise<void> {
    if (this.closed || this.localFin) throw new Error("Stream is closed for writing");
    const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let off = 0;
    while (off < data.length) {
      const useDC = this.dcHealthy();
      const chunkMax = useDC ? DC_CHUNK_SIZE : DERP_CHUNK_SIZE;
      const take = priority
        ? Math.min(chunkMax, data.length - off)
        : await this.waitForCredit(Math.min(chunkMax, data.length - off));
      const slice = data.subarray(off, off + take);
      let sentViaDC = false;
      if (useDC && this.dcHealthy() && this.dc) {
        if (!priority) await this.waitForDataChannelDrain();
        if (this.dcHealthy() && this.dc) {
          if (!this.dcFrameBuf || this.dcFrameBuf.length < 1 + DC_CHUNK_SIZE) {
            this.dcFrameBuf = new Uint8Array(1 + DC_CHUNK_SIZE);
          }
          const frame = this.dcFrameBuf.subarray(0, 1 + slice.length);
          frame[0] = PKT_DATA;
          frame.set(slice, 1);
          try {
            this.dc.send(frame);
            sentViaDC = true;
          } catch {
            this.fallbackToDerp(true);
          }
        }
      }
      if (!sentViaDC) {
        if (!priority && slice.length >= 1024) this.onEnsureDerpLanes?.();
        const baseWin = this.getDerpWindow ? this.getDerpWindow() : DERP_WINDOW;
        await this.waitForDerpWindow(priority ? baseWin + 16 : baseWin);
        if (this.closed) throw this.failError || new Error("Connection closed");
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
    if (this.dcHealthy()) {
      this.sendControl({ type: "fin" });
    } else {
      await this.waitForDerpWindow();
      if (!this.closed) {
        this.sendDerpReliable((seq) => this.sendCtrlRemote({ type: "fin", seq }));
      }
    }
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
