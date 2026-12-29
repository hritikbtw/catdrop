import { Effect } from "effect";
import { AddressError, CryptoError } from "./types";

export const ADDR_PREFIX = "cd1";
export const GCM_PKT_TAG = 0xa5;

export const enc = new TextEncoder();
export const dec = new TextDecoder();

export function getNacl() {
  const nacl = globalThis.nacl;
  if (!nacl?.box || !nacl?.secretbox || !nacl?.hash || !nacl?.randomBytes || !nacl?.scalarMult || !nacl?.verify) {
    throw new Error("Crypto library (tweetnacl) failed to load");
  }
  return nacl;
}

export const getNaclEffect = Effect.try({
  try: getNacl,
  catch: (cause) =>
    new CryptoError({
      message: cause instanceof Error ? cause.message : "Crypto library failed to load",
      cause,
    }),
});

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function bytesEqual(a: Uint8Array | null | undefined, b: Uint8Array | null | undefined): boolean {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export function toBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromBase64Url(str: string): Uint8Array {
  if (typeof str !== "string" || !/^[A-Za-z0-9_-]+$/.test(str)) {
    throw new Error("Invalid base64url encoding");
  }
  const pad = str.length % 4 === 0 ? "" : "=".repeat(4 - (str.length % 4));
  const bin = atob(str.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

export function toHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) out += bytes[i].toString(16).padStart(2, "0");
  return out;
}

export function encodeAddress(regionId: number, pubKey: Uint8Array, psk: Uint8Array): string {
  return `${ADDR_PREFIX}.${regionId}.${toBase64Url(pubKey)}.${toBase64Url(psk)}`;
}

export function isJsAddress(value: unknown): value is string {
  return typeof value === "string" && value.startsWith(`${ADDR_PREFIX}.`);
}

export interface ParsedJsAddress {
  regionId: number;
  pubKey: Uint8Array;
  psk: Uint8Array;
  pubKeyHex: string;
}

export function parseAddress(raw: string): ParsedJsAddress {
  const parts = String(raw || "").trim().split(".");
  if (parts.length !== 4 || parts[0] !== ADDR_PREFIX) {
    throw new Error("Invalid CatDrop JS address");
  }
  const regionId = Number(parts[1]);
  if (!Number.isInteger(regionId) || regionId <= 0) {
    throw new Error("Invalid relay region in address");
  }
  const pubKey = fromBase64Url(parts[2]);
  const psk = fromBase64Url(parts[3]);
  if (pubKey.length !== 32 || psk.length !== 32) {
    throw new Error("Invalid key length in address");
  }
  return { regionId, pubKey, psk, pubKeyHex: toHex(pubKey) };
}

export const parseAddressEffect = (raw: string): Effect.Effect<ParsedJsAddress, AddressError> =>
  Effect.try({
    try: () => parseAddress(raw),
    catch: (cause) =>
      new AddressError({
        message: cause instanceof Error ? cause.message : "Invalid CatDrop JS address",
      }),
  });

function makeCounterNonce(counter: number): Uint8Array {
  const nonce = new Uint8Array(24);
  const view = new DataView(nonce.buffer);
  const hi = Math.floor(counter / 0x100000000);
  const lo = counter >>> 0;
  view.setUint32(0, hi, false);
  view.setUint32(4, lo, false);
  return nonce;
}

function readCounter(nonce: Uint8Array): number {
  const view = new DataView(nonce.buffer, nonce.byteOffset, nonce.byteLength);
  return view.getUint32(0, false) * 0x100000000 + view.getUint32(4, false);
}

export function deriveStreamKey(
  nacl: ReturnType<typeof getNacl>,
  psk: Uint8Array,
  fromPub: Uint8Array,
  toPub: Uint8Array,
  label: string,
): Uint8Array {
  return nacl.hash(concatBytes(enc.encode(`catdrop-js-v1:${label}:`), psk, fromPub, toPub)).subarray(0, 32);
}

// Replay-safe symmetric box per (peer, direction) with monotonic 64-bit nonce.
export class PeerCipher {
  private readonly nacl: ReturnType<typeof getNacl>;
  private readonly sendKey: Uint8Array;
  private readonly recvKey: Uint8Array;
  private sendCounter = 1;
  private maxRecv = 0;
  private readonly seen = new Set<number>();

  public gcmSendKey: CryptoKey | null = null;
  private gcmRecvKey: CryptoKey | null = null;
  private gcmInitPromise: Promise<boolean> | null = null;
  private gcmMaxRecv = 0;
  private readonly gcmSeen = new Set<number>();
  private gcmSendCounter = 1;

  constructor(sendKey: Uint8Array, recvKey: Uint8Array) {
    this.nacl = getNacl();
    this.sendKey = sendKey;
    this.recvKey = recvKey;
  }

  initGcm(): Promise<boolean> {
    if (this.gcmInitPromise) return this.gcmInitPromise;
    const subtle = globalThis.crypto?.subtle;
    if (!subtle) return Promise.resolve(false);
    const sendRaw = this.nacl.hash(concatBytes(enc.encode("catdrop-gcm-v1:"), this.sendKey)).slice(0, 32);
    const recvRaw = this.nacl.hash(concatBytes(enc.encode("catdrop-gcm-v1:"), this.recvKey)).slice(0, 32);
    this.gcmInitPromise = Promise.all([
      subtle.importKey("raw", sendRaw, "AES-GCM", false, ["encrypt"]),
      subtle.importKey("raw", recvRaw, "AES-GCM", false, ["decrypt"]),
    ])
      .then(([sk, rk]) => {
        this.gcmSendKey = sk;
        this.gcmRecvKey = rk;
        return true;
      })
      .catch(() => false);
    return this.gcmInitPromise;
  }

  seal(plaintext: Uint8Array): Uint8Array {
    const counter = this.sendCounter++;
    const nonce = makeCounterNonce(counter);
    const box = this.nacl.secretbox(plaintext, nonce, this.sendKey);
    return concatBytes(nonce.subarray(0, 8), box);
  }

  async sealGcm(plaintext: Uint8Array): Promise<Uint8Array | null> {
    if (!this.gcmSendKey) return null;
    const counter = this.gcmSendCounter++;
    const iv = new Uint8Array(12);
    const view = new DataView(iv.buffer);
    view.setUint32(0, Math.floor(counter / 0x100000000), false);
    view.setUint32(4, counter >>> 0, false);
    const ctBuf = await globalThis.crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      this.gcmSendKey,
      plaintext as Uint8Array<ArrayBuffer>,
    );
    const out = new Uint8Array(9 + ctBuf.byteLength);
    out[0] = GCM_PKT_TAG;
    out.set(iv.subarray(0, 8), 1);
    out.set(new Uint8Array(ctBuf), 9);
    return out;
  }

  async openAsync(ciphertext: Uint8Array): Promise<Uint8Array | null> {
    if (!ciphertext || ciphertext.length < 1) return null;
    if (ciphertext[0] !== GCM_PKT_TAG) return this.open(ciphertext);
    if (ciphertext.length < 9 + 16) return null;
    if (!this.gcmRecvKey) {
      const ok = await this.initGcm();
      if (!ok || !this.gcmRecvKey) return null;
    }
    const iv = new Uint8Array(12);
    iv.set(ciphertext.subarray(1, 9), 0);
    const counter = readCounter(iv);
    if (counter <= 0) return null;
    if (this.gcmSeen.has(counter) || counter <= this.gcmMaxRecv - 2048) return null;
    let plainBuf: ArrayBuffer;
    try {
      plainBuf = await globalThis.crypto.subtle.decrypt(
        { name: "AES-GCM", iv },
        this.gcmRecvKey,
        ciphertext.subarray(9) as Uint8Array<ArrayBuffer>,
      );
    } catch {
      return null;
    }
    this.gcmSeen.add(counter);
    if (counter > this.gcmMaxRecv) {
      this.gcmMaxRecv = counter;
      if (this.gcmSeen.size > 4096) {
        for (const c of this.gcmSeen) {
          if (c <= this.gcmMaxRecv - 2048) this.gcmSeen.delete(c);
        }
      }
    }
    return new Uint8Array(plainBuf);
  }

  open(ciphertext: Uint8Array): Uint8Array | null {
    if (!ciphertext || ciphertext.length < 8 + 16) return null;
    const nonce = new Uint8Array(24);
    nonce.set(ciphertext.subarray(0, 8), 0);
    const counter = readCounter(nonce);
    if (counter <= 0) return null;
    if (this.seen.has(counter) || counter <= this.maxRecv - 2048) return null;
    const plain = this.nacl.secretbox.open(ciphertext.subarray(8), nonce, this.recvKey);
    if (!plain) return null;
    this.seen.add(counter);
    if (counter > this.maxRecv) {
      this.maxRecv = counter;
      if (this.seen.size > 4096) {
        for (const c of this.seen) {
          if (c <= this.maxRecv - 2048) this.seen.delete(c);
        }
      }
    }
    return plain;
  }
}
