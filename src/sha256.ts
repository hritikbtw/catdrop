// Streaming SHA-256 (FIPS 180-4) with WebCrypto fast-path for <= 64 MB blobs.
// Zero dependencies; keeps memory flat when hashing multi-GB files.

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export const SHA256_RE = /^[0-9a-f]{64}$/;
export const FAST_HASH_MAX_BYTES = 64 * 1024 * 1024;
const STREAM_HASH_SLICE_BYTES = 4 * 1024 * 1024;

function toHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export class Sha256 {
  private h0 = 0x6a09e667;
  private h1 = 0xbb67ae85;
  private h2 = 0x3c6ef372;
  private h3 = 0xa54ff53a;
  private h4 = 0x510e527f;
  private h5 = 0x9b05688c;
  private h6 = 0x1f83d9ab;
  private h7 = 0x5be0cd19;
  private readonly buf = new Uint8Array(64);
  private readonly bufView = new DataView(this.buf.buffer);
  private readonly w = new Uint32Array(64);
  private bufLen = 0;
  private totalBytes = 0;

  private processBlock(block: Uint8Array, off: number): void {
    const w = this.w;
    for (let i = 0; i < 16; i += 1) {
      const j = off + i * 4;
      w[i] =
        ((block[j] << 24) | (block[j + 1] << 16) | (block[j + 2] << 8) | block[j + 3]) >>> 0;
    }
    for (let i = 16; i < 64; i += 1) {
      const v15 = w[i - 15];
      const v2 = w[i - 2];
      const s0 = (((v15 >>> 7) | (v15 << 25)) ^ ((v15 >>> 18) | (v15 << 14)) ^ (v15 >>> 3)) >>> 0;
      const s1 = (((v2 >>> 17) | (v2 << 15)) ^ ((v2 >>> 19) | (v2 << 13)) ^ (v2 >>> 10)) >>> 0;
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = this.h0;
    let b = this.h1;
    let c = this.h2;
    let d = this.h3;
    let e = this.h4;
    let f = this.h5;
    let g = this.h6;
    let h = this.h7;

    for (let i = 0; i < 64; i += 1) {
      const S1 = (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) >>> 0;
      const ch = ((e & f) ^ (~e & g)) >>> 0;
      const temp1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = (((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) >>> 0;
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    this.h0 = (this.h0 + a) >>> 0;
    this.h1 = (this.h1 + b) >>> 0;
    this.h2 = (this.h2 + c) >>> 0;
    this.h3 = (this.h3 + d) >>> 0;
    this.h4 = (this.h4 + e) >>> 0;
    this.h5 = (this.h5 + f) >>> 0;
    this.h6 = (this.h6 + g) >>> 0;
    this.h7 = (this.h7 + h) >>> 0;
  }

  update(data: Uint8Array): this {
    let off = 0;
    let len = data.length;
    this.totalBytes += len;

    if (this.bufLen > 0) {
      const take = Math.min(64 - this.bufLen, len);
      this.buf.set(data.subarray(0, take), this.bufLen);
      this.bufLen += take;
      off += take;
      len -= take;
      if (this.bufLen === 64) {
        this.processBlock(this.buf, 0);
        this.bufLen = 0;
      }
    }

    while (len >= 64) {
      this.processBlock(data, off);
      off += 64;
      len -= 64;
    }

    if (len > 0) {
      this.buf.set(data.subarray(off, off + len), 0);
      this.bufLen = len;
    }
    return this;
  }

  digest(): Uint8Array {
    const bitLenHi = Math.floor((this.totalBytes * 8) / 0x100000000) >>> 0;
    const bitLenLo = (this.totalBytes * 8) >>> 0;

    this.buf[this.bufLen++] = 0x80;
    if (this.bufLen > 56) {
      this.buf.fill(0, this.bufLen, 64);
      this.processBlock(this.buf, 0);
      this.bufLen = 0;
    }
    this.buf.fill(0, this.bufLen, 56);
    this.bufView.setUint32(56, bitLenHi, false);
    this.bufView.setUint32(60, bitLenLo, false);
    this.processBlock(this.buf, 0);

    const out = new Uint8Array(32);
    const dv = new DataView(out.buffer);
    dv.setUint32(0, this.h0, false);
    dv.setUint32(4, this.h1, false);
    dv.setUint32(8, this.h2, false);
    dv.setUint32(12, this.h3, false);
    dv.setUint32(16, this.h4, false);
    dv.setUint32(20, this.h5, false);
    dv.setUint32(24, this.h6, false);
    dv.setUint32(28, this.h7, false);
    return out;
  }

  digestHex(): string {
    return toHex(this.digest());
  }
}

export async function sha256Hex(blob: Blob): Promise<string> {
  if (blob.size <= FAST_HASH_MAX_BYTES && globalThis.crypto?.subtle?.digest) {
    const buf = await blob.arrayBuffer();
    const digest = await globalThis.crypto.subtle.digest("SHA-256", buf);
    return toHex(new Uint8Array(digest));
  }
  const hasher = new Sha256();
  for (let off = 0; off < blob.size; off += STREAM_HASH_SLICE_BYTES) {
    const slice = await blob.slice(off, Math.min(blob.size, off + STREAM_HASH_SLICE_BYTES)).arrayBuffer();
    hasher.update(new Uint8Array(slice));
  }
  return hasher.digestHex();
}
