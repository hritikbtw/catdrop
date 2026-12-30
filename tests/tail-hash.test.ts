import assert from "node:assert/strict";
import crypto from "node:crypto";
import { hashFileTail, hashTailBytes, TAIL_CHECK_BYTES, TAIL_HASH_RE } from "../src/protocol";

const sha256 = (buf: Uint8Array) => crypto.createHash("sha256").update(buf).digest("hex");

// hashTailBytes matches Node crypto SHA-256 and TAIL_HASH_RE.
const sample = new Uint8Array(1024);
for (let i = 0; i < sample.length; i += 1) sample[i] = (i * 37) & 0xff;
const digest = await hashTailBytes(sample);
assert.equal(digest, sha256(sample));
assert.match(digest, TAIL_HASH_RE);

// hashFileTail handles boundary offsets.
const big = new Uint8Array(TAIL_CHECK_BYTES + 12345);
for (let i = 0; i < big.length; i += 1) big[i] = (i * 13 + 7) & 0xff;
const blob = new Blob([big]);

assert.equal(await hashFileTail(blob, 0), null, "offset 0 should return null");
assert.equal(await hashFileTail(blob, big.length + 1), null, "offset > size should return null");

// Offset smaller than TAIL_CHECK_BYTES hashes [0, offset).
assert.equal(await hashFileTail(blob, 5000), sha256(big.subarray(0, 5000)));

// Offset larger than TAIL_CHECK_BYTES hashes [offset - 64KB, offset).
const midOff = TAIL_CHECK_BYTES + 1000;
assert.equal(await hashFileTail(blob, midOff), sha256(big.subarray(midOff - TAIL_CHECK_BYTES, midOff)));

// Exact end offset.
assert.equal(await hashFileTail(blob, big.length), sha256(big.subarray(big.length - TAIL_CHECK_BYTES, big.length)));

console.log("PASS tail-hash: hashTailBytes and hashFileTail boundary cases.");
