// Native WebCrypto file integrity hashing (HTTPS/localhost secure contexts).
// - <= 64 MB: standard single-pass SHA-256 ("<64hex>")
// - >  64 MB: 4 MB chunked Merkle SHA-256 ("sha256-4m:<64hex>") via TreeHasher
//   so memory stays flat at ~4 MB and hashing runs at native C++ speed (>1 GB/s).

export const HASH_TAG_RE = /^(?:[0-9a-f]{64}|sha256-4m:[0-9a-f]{64})$/;
export const FAST_HASH_MAX_BYTES = 64 * 1024 * 1024;
export const TREE_CHUNK_BYTES = 4 * 1024 * 1024;

function toHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export class TreeHasher {
  private readonly chunkBytes: number;
  private buf: Uint8Array<ArrayBuffer>;
  private bufLen = 0;
  private readonly pending: Promise<Uint8Array>[] = [];

  constructor(chunkBytes = TREE_CHUNK_BYTES) {
    this.chunkBytes = chunkBytes;
    this.buf = new Uint8Array(chunkBytes);
  }

  private flushBlock(): void {
    const block = this.bufLen === this.chunkBytes ? this.buf : this.buf.subarray(0, this.bufLen).slice();
    this.buf = new Uint8Array(this.chunkBytes);
    this.bufLen = 0;
    this.pending.push(crypto.subtle.digest("SHA-256", block).then((d) => new Uint8Array(d)));
  }

  update(data: Uint8Array): void {
    let off = 0;
    while (off < data.length) {
      const take = Math.min(this.chunkBytes - this.bufLen, data.length - off);
      this.buf.set(data.subarray(off, off + take), this.bufLen);
      this.bufLen += take;
      off += take;
      if (this.bufLen === this.chunkBytes) {
        this.flushBlock();
      }
    }
  }

  async digest(): Promise<string> {
    if (this.bufLen > 0 || this.pending.length === 0) {
      this.flushBlock();
    }
    const hashes = await Promise.all(this.pending);
    const leaves = new Uint8Array(hashes.length * 32);
    for (let i = 0; i < hashes.length; i += 1) {
      leaves.set(hashes[i], i * 32);
    }
    const root = await crypto.subtle.digest("SHA-256", leaves);
    return `sha256-4m:${toHex(new Uint8Array(root))}`;
  }
}

export async function sha256TreeHex(blob: Blob, chunkBytes = TREE_CHUNK_BYTES): Promise<string> {
  const hasher = new TreeHasher(chunkBytes);
  for (let off = 0; off < blob.size; off += chunkBytes) {
    const buf = await blob.slice(off, Math.min(blob.size, off + chunkBytes)).arrayBuffer();
    hasher.update(new Uint8Array(buf));
  }
  return hasher.digest();
}

export async function fileHash(blob: Blob): Promise<string> {
  if (blob.size <= FAST_HASH_MAX_BYTES) {
    const buf = await blob.arrayBuffer();
    const digest = await crypto.subtle.digest("SHA-256", buf);
    return toHex(new Uint8Array(digest));
  }
  return sha256TreeHex(blob);
}
