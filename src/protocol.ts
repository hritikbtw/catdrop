import { Effect } from "effect";
import { ProtocolError, type EngineMode, type RateMeterLike, type TransportConn } from "./types";

// CDP2: bidirectional multiplexed framing over any full-duplex stream
// (works identically over Fast JS WebRTC/DERP and Tailcat WASM).
export const MAGIC = new Uint8Array([0x43, 0x44, 0x50, 0x32]); // "CDP2"
export const F_OFFER = 0x01;
export const F_ACCEPT = 0x02;
export const F_REJECT = 0x03;
export const F_DATA = 0x04;
export const F_DONE = 0x05;
export const F_CANCEL = 0x06;
export const F_BYE = 0x07;
export const F_TEXT = 0x08;
export const F_HELLO = 0x09;
export const F_MSG_ACK = 0x0a;
export const F_PING = 0x0b;
export const F_PONG = 0x0c;
export const F_RESUME = 0x0d;
export const F_PAUSE = 0x0e;
export const F_PROG = 0x0f;

export const CHUNK_SIZE_FAST = 256 * 1024;
export const CHUNK_SIZE_DERP = 30 * 1024;
export const MAX_FRAME_LEN = 1024 * 1024;
export const SMALL_FILE_PRIORITY_BYTES = 256 * 1024;
export const WRITE_BATCH_BYTES = 1024 * 1024;
export const MAX_INCOMING_PENDING_WRITE = 16 * 1024 * 1024;
export const READ_SLAB_BYTES = 1024 * 1024;
export const PROG_REPORT_MS = 250;
export const MAX_TEXT_LEN = 64 * 1024;
export const DIAL_TIMEOUT_MS = 90_000;
export const MSG_RETRY_MS = 2500;
export const MSG_MAX_RETRIES = 6;
export const HEARTBEAT_MS = 3000;
export const HEARTBEAT_TIMEOUT_MS = 45_000;

export const THUMB_DATA_URL_RE = /^data:image\/(webp|jpeg|png);base64,[A-Za-z0-9+/=]+$/;
export const MAX_THUMB_LEN = 48_000;
export const MAX_THUMB_SOURCE_BYTES = 25 * 1024 * 1024;
export const MAX_SEEN_INCOMING_IDS = 2000;
export const TID_RE = /^[0-9a-f]{8,32}$/i;
export const TAIL_CHECK_BYTES = 64 * 1024;
export const TAIL_HASH_RE = /^[0-9a-f]{64}$/;

export async function hashTailBytes(data: Uint8Array<ArrayBuffer>): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
  let out = "";
  for (let i = 0; i < digest.length; i += 1) out += digest[i].toString(16).padStart(2, "0");
  return out;
}

export async function hashFileTail(blob: Blob, offset: number): Promise<string | null> {
  if (offset <= 0 || offset > blob.size || !globalThis.crypto?.subtle?.digest) return null;
  const start = Math.max(0, offset - TAIL_CHECK_BYTES);
  const buf = new Uint8Array(await blob.slice(start, offset).arrayBuffer());
  return hashTailBytes(buf);
}

export const encoder = new TextEncoder();
export const decoder = new TextDecoder();

export function fmtBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes;
  let unit = "B";
  for (const next of units) {
    if (value < 1024) break;
    value /= 1024;
    unit = next;
  }
  const digits = value >= 100 ? 0 : value >= 10 ? 1 : 2;
  return `${value.toFixed(digits)} ${unit}`;
}

export function fmtRate(bps: number): string {
  return Number.isFinite(bps) && bps > 0 ? `${fmtBytes(bps)}/s` : "0 B/s";
}

export function fmtDuration(ms: number): string {
  if (ms < 1000) return `${Math.max(1, Math.round(ms))} ms`;
  const s = ms / 1000;
  if (s < 60) return `${s.toFixed(1)} s`;
  return `${Math.floor(s / 60)}m ${Math.round(s % 60)}s`;
}

export function fmtEta(bytesLeft: number, rate: number): string {
  if (!Number.isFinite(bytesLeft) || bytesLeft <= 0 || !Number.isFinite(rate) || rate <= 1024) return "";
  const sec = Math.ceil(bytesLeft / rate);
  if (sec < 60) return `~${sec}s left`;
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  if (m < 60) return s ? `~${m}m ${s}s left` : `~${m}m left`;
  const h = Math.floor(m / 60);
  return `~${h}h ${m % 60}m left`;
}

export function fmtClock(ts?: number): string {
  const d = new Date(ts || Date.now());
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
}

export function dayKey(ts?: number): string {
  const d = new Date(ts || Date.now());
  return `${d.getFullYear()}-${d.getMonth() + 1}-${d.getDate()}`;
}

export function fmtDayLabel(ts?: number): string {
  const d = new Date(ts || Date.now());
  const now = new Date();
  const today = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
  const target = new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
  const diffDays = Math.round((today - target) / 86_400_000);
  if (diffDays === 0) return "Today";
  if (diffDays === 1) return "Yesterday";
  return d.toLocaleDateString([], {
    month: "short",
    day: "numeric",
    year: d.getFullYear() === now.getFullYear() ? undefined : "numeric",
  });
}

export function cleanFilename(name: unknown): string {
  let v = String(name ?? "file")
    .replace(/[\u0000-\u001f\u007f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, "")
    .replace(/[\\/]+/g, "_")
    .trim()
    .replace(/^\.+/, "");
  if (!v) v = "file";
  if (v.length > 180) {
    const dot = v.lastIndexOf(".");
    const ext = dot > 0 && v.length - dot <= 16 ? v.slice(dot) : "";
    v = v.slice(0, 180 - ext.length) + ext;
  }
  return v;
}

export function fileExtension(name: string): string {
  const clean = String(name || "");
  const dot = clean.lastIndexOf(".");
  if (dot <= 0 || dot === clean.length - 1) return "";
  const ext = clean.slice(dot + 1).toLowerCase();
  return ext.length <= 5 ? ext : "";
}

export function isImageType(type: string | undefined, name: string): boolean {
  const t = String(type || "").toLowerCase();
  const ext = fileExtension(name);
  if (t.includes("svg") || ext === "svg" || ext === "svgz") return false;
  if (t.startsWith("image/")) return true;
  return ["jpg", "jpeg", "png", "webp", "gif", "avif", "bmp"].includes(ext);
}

export function validateThumbDataUrl(value: unknown): string | null {
  if (typeof value !== "string" || value.length > MAX_THUMB_LEN) return null;
  return THUMB_DATA_URL_RE.test(value) ? value : null;
}

export function makeTransferId(): string {
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function formatPeerShort(key: string): string {
  if (!key) return "";
  const clean = String(key).replace(/^(nodekey:|js:)/, "");
  return clean.length >= 4 ? clean.slice(0, 4) : clean;
}

export function isMagic(bytes: Uint8Array | null | undefined): boolean {
  return Boolean(
    bytes &&
      bytes.length === 4 &&
      bytes[0] === MAGIC[0] &&
      bytes[1] === MAGIC[1] &&
      bytes[2] === MAGIC[2] &&
      bytes[3] === MAGIC[3],
  );
}

export function packFrame(type: number, fileId: number, payload: Uint8Array = new Uint8Array(0)): Uint8Array {
  const out = new Uint8Array(9 + payload.length);
  out[0] = type;
  const view = new DataView(out.buffer);
  view.setUint32(1, fileId >>> 0, false);
  view.setUint32(5, payload.length, false);
  if (payload.length) out.set(payload, 9);
  return out;
}

export class RateMeter implements RateMeterLike {
  private samples: Array<{ t: number; b: number }> = [{ t: performance.now(), b: 0 }];

  sample(bytes: number): number {
    const now = performance.now();
    const last = this.samples[this.samples.length - 1];
    if (bytes < last.b || now < last.t) {
      this.samples = [{ t: now, b: bytes }];
      return 0;
    }
    if (now > last.t) this.samples.push({ t: now, b: bytes });
    while (this.samples.length > 2 && this.samples[1].t < now - 3000) this.samples.shift();
    const first = this.samples[0];
    const dt = (now - first.t) / 1000;
    return dt > 0 ? (bytes - first.b) / dt : 0;
  }
}

export class StreamReader {
  private readonly conn: TransportConn;
  private chunk: Uint8Array | null = null;
  private offset = 0;

  constructor(conn: TransportConn) {
    this.conn = conn;
  }

  private async fill(): Promise<boolean> {
    while (!this.chunk || this.offset >= this.chunk.length) {
      const next = await this.conn.read();
      if (next === null) {
        this.chunk = null;
        this.offset = 0;
        return false;
      }
      if (!next.length) continue;
      this.chunk = next;
      this.offset = 0;
    }
    return true;
  }

  async readExact(count: number): Promise<Uint8Array | null> {
    if (count === 0) return new Uint8Array(0);
    if (!(await this.fill())) return null;
    const avail = this.chunk!.length - this.offset;
    if (avail >= count) {
      if (this.offset === 0 && avail === count) {
        const whole = this.chunk!;
        this.chunk = null;
        this.offset = 0;
        return whole;
      }
      const view = this.chunk!.subarray(this.offset, this.offset + count);
      this.offset += count;
      if (this.offset >= this.chunk!.length) {
        this.chunk = null;
        this.offset = 0;
      }
      return view;
    }
    const out = new Uint8Array(count);
    let filled = 0;
    while (filled < count) {
      if (!(await this.fill())) {
        if (filled === 0) return null;
        throw new Error("Stream ended unexpectedly");
      }
      const take = Math.min(count - filled, this.chunk!.length - this.offset);
      out.set(this.chunk!.subarray(this.offset, this.offset + take), filled);
      this.offset += take;
      filled += take;
    }
    return out;
  }

  readExactEffect(count: number): Effect.Effect<Uint8Array | null, ProtocolError> {
    return Effect.tryPromise({
      try: () => this.readExact(count),
      catch: (cause) =>
        new ProtocolError({
          message: cause instanceof Error ? cause.message : String(cause),
          cause,
        }),
    });
  }
}

export function makeResumeToken(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function constantTimeEqual(a: string, b: string): boolean {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export function createAddressHelpers(
  isPairingCode: (raw: unknown) => boolean,
  normalizePairingCode: (raw: unknown) => string,
  isJsAddress: (raw: unknown) => boolean,
) {
  function parseInviteInput(value: unknown): { address: string; resumeToken: string } {
    let text = String(value ?? "").trim();
    if (/^https?:\/\//i.test(text)) {
      const hash = text.split("#")[1];
      if (hash) {
        try {
          text = decodeURIComponent(hash);
        } catch {
          text = hash;
        }
      }
    }
    if (text.startsWith("#")) text = text.slice(1);
    let resumeToken = "";
    const ampIdx = text.indexOf("&");
    if (ampIdx >= 0) {
      const params = new URLSearchParams(text.slice(ampIdx + 1));
      const r = params.get("r") || "";
      if (/^[0-9a-f]{32}$/i.test(r)) resumeToken = r.toLowerCase();
      text = text.slice(0, ampIdx);
    }
    if (text.startsWith("tailcat=")) text = text.slice("tailcat=".length);
    const address = isPairingCode(text) ? normalizePairingCode(text) : text.replace(/\s+/g, "");
    return { address, resumeToken };
  }

  function normalizeAddress(value: unknown): string {
    return parseInviteInput(value).address;
  }

  function detectAddressEngine(address: string): EngineMode | null {
    if (isPairingCode(address) || isJsAddress(address)) return "js";
    if (address.startsWith("tc")) return "wasm";
    return null;
  }

  return { parseInviteInput, normalizeAddress, detectAddressEngine };
}
