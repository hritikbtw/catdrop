import { Effect } from "effect";
import { bytesEqual, concatBytes, enc, getNacl } from "./crypto";
import { DerpError, type DerpMap, type DerpRegion, type KeyPair } from "./types";

export const DERP_MAGIC = new Uint8Array([0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91]);
export const FRAME_SERVER_KEY = 0x01;
export const FRAME_CLIENT_INFO = 0x02;
export const FRAME_SERVER_INFO = 0x03;
export const FRAME_SEND_PACKET = 0x04;
export const FRAME_RECV_PACKET = 0x05;
export const FRAME_KEEP_ALIVE = 0x06;
export const FRAME_NOTE_PREFERRED = 0x07;
export const FRAME_PEER_GONE = 0x08;
export const FRAME_PING = 0x12;
export const FRAME_PONG = 0x13;

export const DERP_CONNECT_TIMEOUT_MS = 10_000;

export function packDerpFrame(type: number, payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(5 + payload.length);
  out[0] = type;
  new DataView(out.buffer).setUint32(1, payload.length, false);
  out.set(payload, 5);
  return out;
}

export function derpNodeUrl(region: DerpRegion): string {
  const node = Array.isArray(region?.Nodes) ? region.Nodes[0] : null;
  if (!node?.HostName) throw new Error("DERP region has no nodes");
  return `wss://${node.HostName}/derp`;
}

export const fetchDerpMapEffect = (url: string): Effect.Effect<DerpMap, DerpError> =>
  Effect.tryPromise({
    try: async () => {
      const res = await fetch(url);
      if (!res.ok) throw new Error(`Could not load DERP map (HTTP ${res.status})`);
      return (await res.json()) as DerpMap;
    },
    catch: (cause) =>
      new DerpError({
        message: cause instanceof Error ? cause.message : "Could not load DERP map",
        url,
        cause,
      }),
  });

export interface DerpClientCallbacks {
  onPacket?: (srcPub: Uint8Array, payload: Uint8Array) => void;
  onPeerGone?: (pubKey: Uint8Array, reason: number) => void;
  onClose?: () => void;
}

export class DerpClient {
  private readonly nacl = getNacl();
  public readonly url: string;
  public readonly keyPair: KeyPair;
  private readonly onPacket?: (srcPub: Uint8Array, payload: Uint8Array) => void;
  private readonly onPeerGone?: (pubKey: Uint8Array, reason: number) => void;
  private readonly onClose?: () => void;

  public ws: WebSocket | null = null;
  public closed = false;
  public ready = false;
  private buffer: Uint8Array<ArrayBuffer> = new Uint8Array(0);
  private serverPub: Uint8Array | null = null;
  private sendBuf: Uint8Array<ArrayBuffer> | null = null;
  private sendView: DataView | null = null;

  constructor(url: string, keyPair: KeyPair, callbacks: DerpClientCallbacks = {}) {
    this.url = url;
    this.keyPair = keyPair;
    this.onPacket = callbacks.onPacket;
    this.onPeerGone = callbacks.onPeerGone;
    this.onClose = callbacks.onClose;
  }

  /** Interruptible Effect-based WebSocket + NaCl DERP handshake. */
  connectEffect(timeoutMs = DERP_CONNECT_TIMEOUT_MS): Effect.Effect<DerpClient, DerpError> {
    return Effect.callback<DerpClient, DerpError>((resume, signal) => {
      if (signal.aborted) {
        this.close();
        resume(Effect.fail(new DerpError({ message: "Aborted", url: this.url, cause: signal.reason })));
        return;
      }

      let settled = false;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        this.close();
        resume(Effect.fail(new DerpError({ message: `DERP relay timed out (${this.url})`, url: this.url })));
      }, timeoutMs);

      const fail = (err: unknown) => {
        clearTimeout(timer);
        if (!settled) {
          settled = true;
          resume(
            Effect.fail(
              err instanceof DerpError
                ? err
                : new DerpError({
                    message: err instanceof Error ? err.message : String(err),
                    url: this.url,
                    cause: err,
                  }),
            ),
          );
        }
      };

      const onAbort = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        this.close();
        resume(Effect.fail(new DerpError({ message: "Aborted", url: this.url, cause: signal.reason })));
      };
      signal.addEventListener("abort", onAbort, { once: true });

      let ws: WebSocket;
      try {
        ws = new WebSocket(this.url, ["derp"]);
      } catch (err) {
        signal.removeEventListener("abort", onAbort);
        fail(err);
        return;
      }
      ws.binaryType = "arraybuffer";
      this.ws = ws;

      ws.onmessage = (event) => {
        if (this.closed) return;
        const chunk = new Uint8Array(event.data as ArrayBuffer);
        this.buffer = this.buffer.length === 0 ? chunk : (concatBytes(this.buffer, chunk) as Uint8Array<ArrayBuffer>);
        try {
          this.drain(() => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            signal.removeEventListener("abort", onAbort);
            resume(Effect.succeed(this));
          }, fail);
        } catch (err) {
          const wasReady = this.ready;
          signal.removeEventListener("abort", onAbort);
          fail(err);
          this.close();
          if (wasReady) this.onClose?.();
        }
      };

      ws.onerror = () => {
        signal.removeEventListener("abort", onAbort);
        fail(new DerpError({ message: `Could not connect to DERP relay (${this.url})`, url: this.url }));
      };

      ws.onclose = () => {
        const wasReady = this.ready;
        this.ready = false;
        signal.removeEventListener("abort", onAbort);
        if (!settled) fail(new DerpError({ message: `DERP relay closed (${this.url})`, url: this.url }));
        if (!this.closed && wasReady) this.onClose?.();
      };

      return Effect.sync(() => {
        clearTimeout(timer);
        signal.removeEventListener("abort", onAbort);
        if (!settled) {
          settled = true;
          this.close();
        }
      });
    });
  }

  connect(timeoutMs = DERP_CONNECT_TIMEOUT_MS, signal: AbortSignal | null = null): Promise<DerpClient> {
    return Effect.runPromise(this.connectEffect(timeoutMs), signal ? { signal } : undefined);
  }

  private drain(onReady: () => void, onError: (err: Error) => void): void {
    let off = 0;
    const total = this.buffer.length;
    while (total - off >= 5) {
      const type = this.buffer[off];
      const len = new DataView(this.buffer.buffer, this.buffer.byteOffset + off, 5).getUint32(1, false);
      if (len > 1024 * 1024) throw new Error("Oversized DERP frame");
      if (total - off < 5 + len) break;
      const body = this.buffer.subarray(off + 5, off + 5 + len);
      off += 5 + len;

      if (type === FRAME_SERVER_KEY) {
        if (body.length < 40 || !bytesEqual(body.subarray(0, 8), DERP_MAGIC)) {
          onError(new Error("Invalid DERP server greeting"));
          this.close();
          return;
        }
        this.serverPub = body.slice(8, 40);
        const info = enc.encode(JSON.stringify({ Version: 2 }));
        const nonce = this.nacl.randomBytes(24);
        const boxed = this.nacl.box(info, nonce, this.serverPub, this.keyPair.secretKey);
        const payload = concatBytes(this.keyPair.publicKey, nonce, boxed);
        this.ws?.send(packDerpFrame(FRAME_CLIENT_INFO, payload) as Uint8Array<ArrayBuffer>);
      } else if (type === FRAME_SERVER_INFO) {
        if (body.length < 24 || !this.serverPub) {
          onError(new Error("Invalid DERP server info"));
          this.close();
          return;
        }
        const nonce = body.subarray(0, 24);
        const plain = this.nacl.box.open(body.subarray(24), nonce, this.serverPub, this.keyPair.secretKey);
        if (!plain) {
          onError(new Error("Failed to verify DERP server info"));
          this.close();
          return;
        }
        this.ws?.send(packDerpFrame(FRAME_NOTE_PREFERRED, new Uint8Array([1])) as Uint8Array<ArrayBuffer>);
        this.ready = true;
        onReady();
      } else if (type === FRAME_RECV_PACKET) {
        if (body.length >= 32) {
          this.onPacket?.(body.subarray(0, 32), body.subarray(32));
        }
      } else if (type === FRAME_PING) {
        if (this.ws?.readyState === WebSocket.OPEN) {
          this.ws.send(packDerpFrame(FRAME_PONG, body) as Uint8Array<ArrayBuffer>);
        }
      } else if (type === FRAME_PEER_GONE) {
        if (body.length >= 32) {
          this.onPeerGone?.(body.subarray(0, 32), body[32] ?? 0);
        }
      } else if (type === FRAME_KEEP_ALIVE) {
        // No-op.
      }
    }
    if (off > 0) {
      this.buffer = off >= total ? new Uint8Array(0) : this.buffer.slice(off);
    }
  }

  sendPacket(destPub: Uint8Array, payload: Uint8Array): void {
    if (!this.ready || this.closed || this.ws?.readyState !== WebSocket.OPEN) {
      throw new Error("DERP relay is not connected");
    }
    const bodyLen = 32 + payload.length;
    const frameLen = 5 + bodyLen;
    if (!this.sendBuf || this.sendBuf.length < frameLen) {
      this.sendBuf = new Uint8Array(Math.max(frameLen, 32768));
      this.sendView = new DataView(this.sendBuf.buffer);
    }
    this.sendBuf[0] = FRAME_SEND_PACKET;
    this.sendView!.setUint32(1, bodyLen, false);
    this.sendBuf.set(destPub, 5);
    this.sendBuf.set(payload, 37);
    this.ws.send(this.sendBuf.subarray(0, frameLen));
  }

  close(): void {
    this.closed = true;
    this.ready = false;
    try {
      this.ws?.close();
    } catch {}
    this.ws = null;
  }
}
