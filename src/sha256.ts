// Native WebCrypto file integrity hashing (HTTPS/localhost secure contexts).
// - <= 64 MB: standard single-pass SHA-256 ("<64hex>")
// - >  64 MB: 4 MB chunked Merkle SHA-256 ("sha256-4m:<64hex>") so memory stays
//   flat at ~4 MB and hashing runs at native C++ speed (>1 GB/s) instead of pure JS.

export const SHA256_RE = /^[0-9a-f]{64}$/;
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

export async function sha256TreeHex(blob: Blob, chunkBytes = TREE_CHUNK_BYTES): Promise<string> {
  const numChunks = Math.max(1, Math.ceil(blob.size / chunkBytes));
  const leaves = new Uint8Array(numChunks * 32);
  let off = 0;
  let idx = 0;
  while (off < blob.size) {
    const end = Math.min(blob.size, off + chunkBytes);
    const buf = await blob.slice(off, end).arrayBuffer();
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", buf));
    leaves.set(digest, idx * 32);
    off = end;
    idx += 1;
  }
  if (blob.size === 0) {
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(0)));
    leaves.set(digest, 0);
  }
  const root = await crypto.subtle.digest("SHA-256", leaves);
  return `sha256-4m:${toHex(new Uint8Array(root))}`;
}

export async function fileHash(blob: Blob): Promise<string> {
  if (blob.size <= FAST_HASH_MAX_BYTES) {
    const buf = await blob.arrayBuffer();
    const digest = await crypto.subtle.digest("SHA-256", buf);
    return toHex(new Uint8Array(digest));
  }
  return sha256TreeHex(blob);
}
