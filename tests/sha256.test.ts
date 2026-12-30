import assert from "node:assert/strict";
import crypto from "node:crypto";
import { fileHash, HASH_TAG_RE, sha256TreeHex } from "../src/sha256";

const sizes = [0, 1, 55, 64, 1024, 65537, 2 * 1024 * 1024 + 13];
for (const n of sizes) {
  const buf = crypto.randomBytes(n);
  const exp = crypto.createHash("sha256").update(buf).digest("hex");
  const got = await fileHash(new Blob([buf]));
  assert.equal(got, exp, `fileHash mismatch at ${n}`);
  assert.ok(HASH_TAG_RE.test(got), `invalid tag format: ${got}`);
}

// Tree hash consistency + tamper detection (using 256 KB chunks to test multi-leaf path quickly)
const big = crypto.randomBytes(900 * 1024);
const h1 = await sha256TreeHex(new Blob([big]), 256 * 1024);
const h2 = await sha256TreeHex(new Blob([big]), 256 * 1024);
assert.equal(h1, h2, "tree hash must be deterministic");
assert.ok(HASH_TAG_RE.test(h1) && h1.startsWith("sha256-4m:"), "tree hash tag prefix");

const tampered = Buffer.from(big);
tampered[500_000] ^= 0x01;
const h3 = await sha256TreeHex(new Blob([tampered]), 256 * 1024);
assert.notEqual(h1, h3, "1-bit flip must change tree hash");

console.log(`PASS sha256: ${sizes.length} standard vectors + deterministic/tamper tree-hash checks.`);
