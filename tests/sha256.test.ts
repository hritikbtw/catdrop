import assert from "node:assert/strict";
import crypto from "node:crypto";
import { Sha256, sha256Hex } from "../src/sha256";

const sizes = [0, 1, 3, 55, 56, 63, 64, 65, 119, 120, 128, 1024, 65537, 2 * 1024 * 1024 + 13];
for (const n of sizes) {
  const buf = crypto.randomBytes(n);
  const exp = crypto.createHash("sha256").update(buf).digest("hex");
  const h = new Sha256();
  for (let i = 0; i < buf.length; i += 73) h.update(buf.subarray(i, Math.min(buf.length, i + 73)));
  assert.equal(h.digestHex(), exp, `streaming mismatch at ${n}`);
  assert.equal(await sha256Hex(new Blob([buf])), exp, `blob mismatch at ${n}`);
}
console.log(`PASS sha256: ${sizes.length} streaming + WebCrypto vectors matched.`);
