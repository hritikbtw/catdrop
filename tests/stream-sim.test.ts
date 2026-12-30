// Deterministic packet-loss & reordering simulator for StreamConn.
// Run via: npm test

import assert from "node:assert/strict";
import crypto from "node:crypto";
import { StreamConn, DERP_CHUNK_SIZE } from "../src/stream";

// Seeded PRNG (mulberry32) so tests are 100% deterministic.
function makeRng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

interface SimOptions {
  seed: number;
  payloadBytes: number;
  dropRate: number;
  ctrlDropRate?: number;
  minDelayMs: number;
  maxDelayMs: number;
  reorderRate?: number;
  burstDropProb?: number;
  burstLen?: number;
  derpWindow?: number;
}

interface SimResult {
  elapsedMs: number;
  dataSent: number;
  ctrlSent: number;
  droppedData: number;
  droppedCtrl: number;
  bytesReceived: number;
  shaMatch: boolean;
  retransmitRatio: number;
}

async function runSim(opts: SimOptions): Promise<SimResult> {
  const rng = makeRng(opts.seed);
  const payload = crypto.randomBytes(opts.payloadBytes);
  const expectedHash = crypto.createHash("sha256").update(payload).digest("hex");

  let dataSent = 0;
  let ctrlSent = 0;
  let droppedData = 0;
  let droppedCtrl = 0;
  let burstLeft = 0;
  const timers: Array<ReturnType<typeof setTimeout>> = [];

  const schedule = (delayMs: number, fn: () => void) => {
    const t = setTimeout(fn, delayMs);
    timers.push(t);
  };

  const sampleDelay = () => {
    const base = opts.minDelayMs + rng() * (opts.maxDelayMs - opts.minDelayMs);
    const reorder = opts.reorderRate && rng() < opts.reorderRate ? 25 + rng() * 60 : 0;
    return Math.max(1, Math.round(base + reorder));
  };

  const shouldDropData = () => {
    if (burstLeft > 0) {
      burstLeft -= 1;
      return true;
    }
    if (opts.burstDropProb && rng() < opts.burstDropProb) {
      burstLeft = Math.max(0, (opts.burstLen ?? 3) - 1);
      return true;
    }
    return rng() < opts.dropRate;
  };

  let a!: StreamConn;
  let b!: StreamConn;
  const winLimit = opts.derpWindow;
  const makeStream = (peer: () => StreamConn, key: string) =>
    new StreamConn({
      idBytes: crypto.randomBytes(16),
      peerNodeKey: key,
      getDerpWindow: winLimit ? () => winLimit : null,
      onCtrl: (msg) => {
        ctrlSent += 1;
        if (rng() < (opts.ctrlDropRate ?? 0)) {
          droppedCtrl += 1;
          return;
        }
        schedule(sampleDelay(), () => peer().handleRemoteCtrl(msg));
      },
      onData: (seq, chunk) => {
        dataSent += 1;
        if (shouldDropData()) {
          droppedData += 1;
          return;
        }
        const pkt = new Uint8Array(4 + chunk.length);
        new DataView(pkt.buffer).setUint32(0, seq, false);
        pkt.set(chunk, 4);
        schedule(sampleDelay(), () => peer().pushDerpData(pkt));
      },
    });

  a = makeStream(() => b, "peer-b");
  b = makeStream(() => a, "peer-a");

  const start = performance.now();
  const recvChunks: Uint8Array[] = [];
  const reader = (async () => {
    while (true) {
      const chunk = await b.read();
      if (chunk === null) break;
      recvChunks.push(chunk);
    }
  })();

  await a.write(payload);
  await a.closeWrite();
  await reader;
  const elapsedMs = performance.now() - start;

  for (const t of timers) clearTimeout(t);
  await a.close("bye");
  await b.close("bye");

  const totalLen = recvChunks.reduce((s, c) => s + c.length, 0);
  const out = Buffer.concat(recvChunks.map((c) => Buffer.from(c)));
  const actualHash = crypto.createHash("sha256").update(out).digest("hex");
  const minPackets = Math.ceil(opts.payloadBytes / DERP_CHUNK_SIZE);

  return {
    elapsedMs: Math.round(elapsedMs),
    dataSent,
    ctrlSent,
    droppedData,
    droppedCtrl,
    bytesReceived: totalLen,
    shaMatch: actualHash === expectedHash,
    retransmitRatio: Number((dataSent / Math.max(1, minPackets)).toFixed(2)),
  };
}

const scenarios: Array<{ name: string; opts: SimOptions }> = [
  {
    name: "clean-40ms",
    opts: {
      seed: 101,
      payloadBytes: 512 * 1024,
      dropRate: 0,
      minDelayMs: 18,
      maxDelayMs: 24,
      derpWindow: 24,
    },
  },
  {
    name: "reorder-10pct-loss",
    opts: {
      seed: 202,
      payloadBytes: 384 * 1024,
      dropRate: 0.1,
      ctrlDropRate: 0.05,
      reorderRate: 0.35,
      minDelayMs: 10,
      maxDelayMs: 25,
      derpWindow: 24,
    },
  },
  {
    name: "bursty-20pct-loss",
    opts: {
      seed: 303,
      payloadBytes: 256 * 1024,
      dropRate: 0.12,
      ctrlDropRate: 0.05,
      burstDropProb: 0.06,
      burstLen: 3,
      reorderRate: 0.25,
      minDelayMs: 15,
      maxDelayMs: 35,
      derpWindow: 36,
    },
  },
  {
    name: "credit-refill-small-and-large",
    opts: {
      seed: 404,
      payloadBytes: 1024 * 1024,
      dropRate: 0.02,
      minDelayMs: 4,
      maxDelayMs: 10,
      derpWindow: 36,
    },
  },
  {
    name: "aimd-heavy-loss-backpressure",
    opts: {
      seed: 505,
      payloadBytes: 512 * 1024,
      dropRate: 0.15,
      ctrlDropRate: 0.05,
      burstDropProb: 0.05,
      burstLen: 2,
      reorderRate: 0.2,
      minDelayMs: 12,
      maxDelayMs: 30,
      derpWindow: 48,
    },
  },
];

let failed = 0;
for (const s of scenarios) {
  try {
    const r = await runSim(s.opts);
    assert.equal(r.bytesReceived, s.opts.payloadBytes, `${s.name}: byte count mismatch`);
    assert.equal(r.shaMatch, true, `${s.name}: SHA-256 mismatch`);
    console.log(
      `PASS ${s.name}: ${r.elapsedMs}ms | sent=${r.dataSent} drop=${r.droppedData} ctrlDrop=${r.droppedCtrl} ratio=${r.retransmitRatio}x`,
    );
  } catch (err) {
    failed += 1;
    console.error(`FAIL ${s.name}:`, err);
  }
}

if (failed > 0) process.exit(1);
console.log(`All ${scenarios.length} stream simulation scenarios passed.`);
