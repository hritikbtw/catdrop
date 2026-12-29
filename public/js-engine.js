// Pure-JS browser-to-browser transport for CatDrop.
// Uses Tailscale's public DERP WebSocket relays for E2E-encrypted signaling
// and relay fallback, with native browser WebRTC DataChannels for direct P2P.

import {
  cpaceRespondReceiver,
  cpaceStartSender,
  derivePairingRendezvous,
  generatePairingCode,
  isPairingCode,
  normalizePairingCode,
} from "./cpace.js";

const DERP_MAGIC = new Uint8Array([0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91]);
const FRAME_SERVER_KEY = 0x01;
const FRAME_CLIENT_INFO = 0x02;
const FRAME_SERVER_INFO = 0x03;
const FRAME_SEND_PACKET = 0x04;
const FRAME_RECV_PACKET = 0x05;
const FRAME_KEEP_ALIVE = 0x06;
const FRAME_NOTE_PREFERRED = 0x07;
const FRAME_PEER_GONE = 0x08;
const FRAME_PING = 0x12;
const FRAME_PONG = 0x13;

const PKT_CTRL = 0x01;
const PKT_DATA = 0x02;
const PKT_PAKE_INIT = 0x03;
const PKT_PAKE_RESP = 0x04;
const PKT_PAKE_CONFIRM = 0x05;
const PKT_PAKE_ERR = 0x06;
const PKT_PAKE_OK = 0x07;

const PAKE_TIMEOUT_MS = 12_000;
const PAKE_MAX_FAILURES = 3;

export { isPairingCode, normalizePairingCode };

const SID_LEN = 16;
const DERP_CHUNK_SIZE = 31 * 1024;
const DERP_WINDOW = 16;
const DERP_WINDOW_MAX = 100;
const DERP_OOO_MAX = 300;
const DERP_TX_LANES = 7;
const DERP_RETRY_MS = 450;
const DERP_RETRY_MAX_MS = 4000;
const DERP_MAX_RETRIES = 12;
const DC_CHUNK_SIZE = 64 * 1024;
const DC_BUFFERED_HIGH = 1024 * 1024;
const DC_BUFFERED_LOW = 512 * 1024;
const INITIAL_CREDIT = 8 * 1024 * 1024;
const REFILL_THRESHOLD = 2 * 1024 * 1024;
const WEBRTC_WAIT_MS = 6500;
const ICE_RESTART_GRACE_MS = 8000;
const PEER_GONE_GRACE_MS = 6_000;
const DERP_CONNECT_TIMEOUT_MS = 10_000;
const ADDR_PREFIX = "cd1";

const DEFAULT_ICE_SERVERS = [{ urls: "stun:stun.l.google.com:19302" }];

const enc = new TextEncoder();
const dec = new TextDecoder();

function getNacl() {
  const nacl = globalThis.nacl;
  if (!nacl?.box || !nacl?.secretbox || !nacl?.hash || !nacl?.randomBytes) {
    throw new Error("Crypto library (tweetnacl) failed to load");
  }
  return nacl;
}

function concatBytes(...parts) {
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

function bytesEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function toBase64Url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(str) {
  if (typeof str !== "string" || !/^[A-Za-z0-9_-]+$/.test(str)) {
    throw new Error("Invalid base64url encoding");
  }
  const pad = str.length % 4 === 0 ? "" : "=".repeat(4 - (str.length % 4));
  const bin = atob(str.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

function toHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) out += bytes[i].toString(16).padStart(2, "0");
  return out;
}

function encodeAddress(regionId, pubKey, psk) {
  return `${ADDR_PREFIX}.${regionId}.${toBase64Url(pubKey)}.${toBase64Url(psk)}`;
}

export function isJsAddress(value) {
  return typeof value === "string" && value.startsWith(`${ADDR_PREFIX}.`);
}

function parseAddress(raw) {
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

function makeCounterNonce(counter) {
  const nonce = new Uint8Array(24);
  const view = new DataView(nonce.buffer);
  const hi = Math.floor(counter / 0x100000000);
  const lo = counter >>> 0;
  view.setUint32(0, hi, false);
  view.setUint32(4, lo, false);
  return nonce;
}

function readCounter(nonce) {
  const view = new DataView(nonce.buffer, nonce.byteOffset, nonce.byteLength);
  return view.getUint32(0, false) * 0x100000000 + view.getUint32(4, false);
}

function deriveStreamKey(nacl, psk, fromPub, toPub, label) {
  return nacl.hash(concatBytes(enc.encode(`catdrop-js-v1:${label}:`), psk, fromPub, toPub)).subarray(0, 32);
}

const GCM_PKT_TAG = 0xa5;

// Replay-safe symmetric box per (peer, direction) with monotonic 64-bit nonce.
class PeerCipher {
  constructor(sendKey, recvKey) {
    this.nacl = getNacl();
    this.sendKey = sendKey;
    this.recvKey = recvKey;
    this.sendCounter = 1;
    this.maxRecv = 0;
    this.seen = new Set();
    this.gcmSendKey = null;
    this.gcmRecvKey = null;
    this.gcmInitPromise = null;
    this.gcmMaxRecv = 0;
    this.gcmSeen = new Set();
    this.gcmSendCounter = 1;
  }

  initGcm() {
    if (this.gcmInitPromise) return this.gcmInitPromise;
    const subtle = globalThis.crypto?.subtle;
    if (!subtle) return Promise.resolve(false);
    const sendRaw = this.nacl.hash(concatBytes(enc.encode("catdrop-gcm-v1:"), this.sendKey)).subarray(0, 32);
    const recvRaw = this.nacl.hash(concatBytes(enc.encode("catdrop-gcm-v1:"), this.recvKey)).subarray(0, 32);
    this.gcmInitPromise = Promise.all([
      subtle.importKey("raw", sendRaw, "AES-GCM", false, ["encrypt"]),
      subtle.importKey("raw", recvRaw, "AES-GCM", false, ["decrypt"]),
    ]).then(([sk, rk]) => {
      this.gcmSendKey = sk;
      this.gcmRecvKey = rk;
      return true;
    }).catch(() => false);
    return this.gcmInitPromise;
  }

  seal(plaintext) {
    const counter = this.sendCounter++;
    const nonce = makeCounterNonce(counter);
    const box = this.nacl.secretbox(plaintext, nonce, this.sendKey);
    return concatBytes(nonce.subarray(0, 8), box);
  }

  async sealGcm(plaintext) {
    if (!this.gcmSendKey) return null;
    const counter = this.gcmSendCounter++;
    const iv = new Uint8Array(12);
    const view = new DataView(iv.buffer);
    view.setUint32(0, Math.floor(counter / 0x100000000), false);
    view.setUint32(4, counter >>> 0, false);
    const ctBuf = await globalThis.crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      this.gcmSendKey,
      plaintext
    );
    const out = new Uint8Array(9 + ctBuf.byteLength);
    out[0] = GCM_PKT_TAG;
    out.set(iv.subarray(0, 8), 1);
    out.set(new Uint8Array(ctBuf), 9);
    return out;
  }

  async openAsync(ciphertext) {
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
    let plainBuf;
    try {
      plainBuf = await globalThis.crypto.subtle.decrypt(
        { name: "AES-GCM", iv },
        this.gcmRecvKey,
        ciphertext.subarray(9)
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

  open(ciphertext) {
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

function packDerpFrame(type, payload) {
  const out = new Uint8Array(5 + payload.length);
  out[0] = type;
  new DataView(out.buffer).setUint32(1, payload.length, false);
  out.set(payload, 5);
  return out;
}

class DerpClient {
  constructor(url, keyPair, { onPacket, onPeerGone, onClose } = {}) {
    this.nacl = getNacl();
    this.url = url;
    this.keyPair = keyPair;
    this.onPacket = onPacket;
    this.onPeerGone = onPeerGone;
    this.onClose = onClose;
    this.ws = null;
    this.closed = false;
    this.ready = false;
    this.buffer = new Uint8Array(0);
    this.serverPub = null;
  }

  connect(timeoutMs = DERP_CONNECT_TIMEOUT_MS, signal = null) {
    return new Promise((resolve, reject) => {
      if (signal?.aborted) {
        reject(signal.reason || new DOMException("Aborted", "AbortError"));
        return;
      }
      let settled = false;
      const onAbort = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        this.close();
        reject(signal.reason || new DOMException("Aborted", "AbortError"));
      };
      signal?.addEventListener("abort", onAbort, { once: true });
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        signal?.removeEventListener("abort", onAbort);
        this.close();
        reject(new Error(`DERP relay timed out (${this.url})`));
      }, timeoutMs);

      const fail = (err) => {
        clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
        if (!settled) {
          settled = true;
          reject(err);
        }
      };

      let ws;
      try {
        ws = new WebSocket(this.url, ["derp"]);
      } catch (err) {
        fail(err);
        return;
      }
      ws.binaryType = "arraybuffer";
      this.ws = ws;

      ws.onmessage = (event) => {
        if (this.closed) return;
        const chunk = new Uint8Array(event.data);
        if (this.buffer.length === 0) {
          this.buffer = chunk;
        } else {
          this.buffer = concatBytes(this.buffer, chunk);
        }
        try {
          this.drain(() => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            signal?.removeEventListener("abort", onAbort);
            resolve(this);
          }, fail);
        } catch (err) {
          fail(err);
          this.close();
        }
      };

      ws.onerror = () => {
        fail(new Error(`Could not connect to DERP relay (${this.url})`));
      };

      ws.onclose = () => {
        const wasReady = this.ready;
        this.ready = false;
        if (!settled) fail(new Error(`DERP relay closed (${this.url})`));
        if (!this.closed && wasReady) this.onClose?.();
      };
    });
  }

  drain(onReady, onError) {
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
        this.ws.send(packDerpFrame(FRAME_CLIENT_INFO, payload));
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
        this.ws.send(packDerpFrame(FRAME_NOTE_PREFERRED, new Uint8Array([1])));
        this.ready = true;
        onReady();
      } else if (type === FRAME_RECV_PACKET) {
        if (body.length >= 32) {
          this.onPacket?.(body.subarray(0, 32), body.subarray(32));
        }
      } else if (type === FRAME_PING) {
        if (this.ws?.readyState === WebSocket.OPEN) {
          this.ws.send(packDerpFrame(FRAME_PONG, body));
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

  sendPacket(destPub, payload) {
    if (!this.ready || this.closed || this.ws?.readyState !== WebSocket.OPEN) {
      throw new Error("DERP relay is not connected");
    }
    const bodyLen = 32 + payload.length;
    const frameLen = 5 + bodyLen;
    if (!this._sendBuf || this._sendBuf.length < frameLen) {
      this._sendBuf = new Uint8Array(Math.max(frameLen, 32768));
      this._sendView = new DataView(this._sendBuf.buffer);
    }
    this._sendBuf[0] = FRAME_SEND_PACKET;
    this._sendView.setUint32(1, bodyLen, false);
    this._sendBuf.set(destPub, 5);
    this._sendBuf.set(payload, 37);
    this.ws.send(this._sendBuf.subarray(0, frameLen));
  }

  close() {
    this.closed = true;
    this.ready = false;
    try { this.ws?.close(); } catch {}
    this.ws = null;
  }
}

function encodeCtrl(sidBytes, obj) {
  const json = enc.encode(JSON.stringify(obj));
  const out = new Uint8Array(1 + SID_LEN + json.length);
  out[0] = PKT_CTRL;
  out.set(sidBytes, 1);
  out.set(json, 1 + SID_LEN);
  return out;
}

function encodeData(sidBytes, seq, chunk) {
  const out = new Uint8Array(1 + SID_LEN + 4 + chunk.length);
  out[0] = PKT_DATA;
  out.set(sidBytes, 1);
  new DataView(out.buffer).setUint32(1 + SID_LEN, seq, false);
  out.set(chunk, 1 + SID_LEN + 4);
  return out;
}

// Unified reliable byte stream over either WebRTC DataChannel or DERP relay,
// with receiver-driven credit flow control so senders pause until accepted.
class StreamConn {
  constructor({ idBytes, peerNodeKey, onCtrl, onData, onClose, onFallbackDerp, onPeerDerpGoneFallback, getDerpWindow, onEnsureDerpLanes }) {
    this.idBytes = idBytes;
    this.id = toHex(idBytes);
    this.peerNodeKey = peerNodeKey;
    this.sendCtrlRemote = onCtrl;
    this.sendDataRemote = onData;
    this.onClose = onClose;
    this.onFallbackDerp = onFallbackDerp;
    this.onPeerDerpGoneFallback = onPeerDerpGoneFallback;
    this.getDerpWindow = getDerpWindow || null;
    this.onEnsureDerpLanes = onEnsureDerpLanes || null;
    this.onDerpReconnect = null;

    this.dc = null;
    this.pc = null;
    this.usingDC = false;
    this.dcRestarting = false;
    this.peerGoneTimer = null;
    this.peerDerpGone = false;
    this.peerClosedBye = false;

    this.recvQueue = [];
    this.recvWaiters = [];
    this.remoteFin = false;
    this.closed = false;
    this.localFin = false;
    this.pendingCredit = 0;

    this.sendCredit = INITIAL_CREDIT;
    this.creditWaiters = [];
    this.statsTimer = null;
    this.failError = null;

    // Reliable ordered layer for DERP fallback (DERP relays can drop bursts).
    this.derpSendSeq = 1;
    this.derpUnacked = new Map(); // seq -> { send, sentAt, retries }
    this.derpWindowWaiters = [];
    this.derpRetryTimer = null;
    this.derpRecvNext = 1;
    this.derpOOO = new Map(); // seq -> Uint8Array
    this.derpFinSeq = null;
    this.derpAckTimer = null;
  }

  fallbackToDerp(notifyRemote = true) {
    if (this.closed) return;
    if (!this.usingDC && !this.pc && !this.dc) return;
    const wasUsingDC = this.usingDC;
    this.usingDC = false;
    this.dcRestarting = false;
    if (this.statsTimer) {
      clearInterval(this.statsTimer);
      this.statsTimer = null;
    }
    const oldDc = this.dc;
    const oldPc = this.pc;
    this.dc = null;
    this.pc = null;
    try { if (oldDc) { oldDc.onclose = null; oldDc.onerror = null; oldDc.close(); } } catch {}
    try { if (oldPc) { oldPc.onconnectionstatechange = null; oldPc.onicecandidate = null; oldPc.close(); } } catch {}
    if (notifyRemote && wasUsingDC && !this.remoteFin) {
      this.dcLostPending = true;
      this.dcLostRetries = 0;
      this.dcLostSentAt = performance.now();
      try { this.sendCtrlRemote({ type: "dc-lost" }); } catch {}
      this.ensureDerpRetryTimer();
    } else if (!notifyRemote) {
      this.dcLostPending = false;
      try { this.sendCtrlRemote({ type: "dc-lost-ack" }); } catch {}
    }
    if (wasUsingDC) {
      this.onFallbackDerp?.();
      if (this.peerDerpGone) this.onPeerDerpGoneFallback?.();
    }
  }

  attachDataChannel(dc, onOpen) {
    this.dc = dc;
    dc.binaryType = "arraybuffer";
    dc.bufferedAmountLowThreshold = DC_BUFFERED_LOW;
    dc.onopen = () => {
      if (this.closed) return;
      this.usingDC = true;
      onOpen?.();
    };
    dc.onmessage = (event) => {
      const bytes = new Uint8Array(event.data);
      if (bytes.length < 1) return;
      const kind = bytes[0];
      if (kind === PKT_CTRL) {
        try {
          const msg = JSON.parse(dec.decode(bytes.subarray(1)));
          this.handleRemoteCtrl(msg);
        } catch {}
      } else if (kind === PKT_DATA) {
        this.pushIncoming(bytes.subarray(1), true);
      }
    };
    dc.onclose = () => {
      if (this.usingDC && !this.closed && !this.remoteFin) {
        this.fallbackToDerp(true);
      }
    };
    dc.onerror = () => {
      if (this.usingDC && !this.closed && !this.remoteFin) {
        this.fallbackToDerp(true);
      }
    };
  }

  scheduleDerpAck(force = false) {
    if (this.closed) return;
    this.derpUnackedRecv = (this.derpUnackedRecv || 0) + 1;
    if (force || this.derpUnackedRecv >= 8) {
      if (this.derpAckTimer) {
        clearTimeout(this.derpAckTimer);
        this.derpAckTimer = null;
      }
      this.derpUnackedRecv = 0;
      try { this.sendCtrlRemote({ type: "ack", next: this.derpRecvNext }); } catch {}
      return;
    }
    if (this.derpAckTimer) return;
    this.derpAckTimer = setTimeout(() => {
      this.derpAckTimer = null;
      if (this.closed) return;
      this.derpUnackedRecv = 0;
      try { this.sendCtrlRemote({ type: "ack", next: this.derpRecvNext }); } catch {}
    }, 4);
  }

  pushDerpData(body) {
    if (this.closed || body.length < 4) return;
    // Peer is actively transmitting on DERP — immediately drop our DC so both sides stay in lockstep.
    if (this.usingDC) {
      this.fallbackToDerp(false);
    }
    const seq = new DataView(body.buffer, body.byteOffset, 4).getUint32(0, false);
    const data = body.subarray(4);
    if (seq < this.derpRecvNext) {
      this.scheduleDerpAck(true);
      return;
    }
    if (seq === this.derpRecvNext) {
      this.pushIncoming(data);
      this.derpRecvNext += 1;
      while (this.derpOOO.has(this.derpRecvNext)) {
        const nextData = this.derpOOO.get(this.derpRecvNext);
        this.derpOOO.delete(this.derpRecvNext);
        this.pushIncoming(nextData, true);
        this.derpRecvNext += 1;
      }
      if (this.derpFinSeq !== null && this.derpRecvNext === this.derpFinSeq) {
        this.remoteFin = true;
        this.wakeRecvWaiters();
      }
    } else if (this.derpOOO.size < DERP_OOO_MAX && !this.derpOOO.has(seq)) {
      this.derpOOO.set(seq, data.slice());
    }
    this.scheduleDerpAck();
  }

  ensureDerpRetryTimer() {
    if (this.derpRetryTimer || this.closed) return;
    this.derpRetryTimer = setInterval(() => {
      if (this.closed || (this.derpUnacked.size === 0 && !this.dcLostPending)) {
        clearInterval(this.derpRetryTimer);
        this.derpRetryTimer = null;
        return;
      }
      const now = performance.now();
      if (this.dcLostPending) {
        const wait = Math.min(DERP_RETRY_MAX_MS, DERP_RETRY_MS * Math.pow(1.4, this.dcLostRetries || 0));
        if (now - (this.dcLostSentAt || 0) >= wait) {
          if ((this.dcLostRetries || 0) >= DERP_MAX_RETRIES) {
            this.dcLostPending = false;
          } else {
            this.dcLostRetries = (this.dcLostRetries || 0) + 1;
            this.dcLostSentAt = now;
            try { this.sendCtrlRemote({ type: "dc-lost" }); } catch {}
          }
        }
      }
      for (const [seq, entry] of this.derpUnacked) {
        const base = this.derpSmRtt > 0 ? Math.max(DERP_RETRY_MS, this.derpSmRtt * 2.5) : DERP_RETRY_MS;
        const wait = Math.min(DERP_RETRY_MAX_MS, base * Math.pow(1.4, entry.retries));
        if (now - entry.sentAt < wait) continue;
        if (entry.retries >= DERP_MAX_RETRIES) {
          this.fail(new Error("Connection lost."));
          return;
        }
        entry.retries += 1;
        entry.sentAt = now;
        try { entry.send(); } catch {}
      }
    }, 150);
  }

  kickDerpRetries() {
    if (this.closed) return;
    const now = performance.now();
    if (this.dcLostPending) {
      this.dcLostSentAt = now;
      try { this.sendCtrlRemote({ type: "dc-lost" }); } catch {}
    }
    for (const entry of this.derpUnacked.values()) {
      entry.sentAt = now;
      try { entry.send(); } catch {}
    }
    this.onDerpReconnect?.();
  }

  async flushPendingDerp(timeoutMs = 350) {
    if (this.closed || this.usingDC || this.derpUnacked.size === 0) return;
    const deadline = performance.now() + timeoutMs;
    while (!this.closed && !this.usingDC && this.derpUnacked.size > 0 && performance.now() < deadline) {
      await new Promise((r) => setTimeout(r, 25));
    }
  }

  async waitForDerpWindow(maxWindow = null) {
    while (true) {
      const limit = maxWindow ?? (this.getDerpWindow ? this.getDerpWindow() : DERP_WINDOW);
      if (this.derpUnacked.size < limit) break;
      if (this.closed) throw this.failError || new Error("Connection closed");
      await new Promise((resolve, reject) => {
        this.derpWindowWaiters.push({ resolve, reject });
      });
    }
  }

  wakeDerpWindowWaiters() {
    while (this.derpWindowWaiters.length) {
      const waiter = this.derpWindowWaiters.shift();
      if (this.closed) waiter.reject(this.failError || new Error("Connection closed"));
      else waiter.resolve();
    }
  }

  sendDerpReliable(sendFn) {
    const seq = this.derpSendSeq++;
    const doSend = () => sendFn(seq);
    this.derpUnacked.set(seq, { send: doSend, sentAt: performance.now(), retries: 0 });
    doSend();
    this.ensureDerpRetryTimer();
    return seq;
  }

  handleRemoteCtrl(msg) {
    if (!msg || typeof msg !== "object") return;
    if (msg.type === "win") {
      const n = Number(msg.bytes);
      if (Number.isFinite(n) && n > 0) {
        this.sendCredit += n;
        this.wakeCreditWaiters();
      }
    } else if (msg.type === "ack") {
      const next = Number(msg.next);
      if (Number.isFinite(next) && next > 0) {
        const now = performance.now();
        let freed = false;
        for (const [seq, entry] of Array.from(this.derpUnacked.entries())) {
          if (seq < next) {
            if (entry.retries === 0) {
              const sample = Math.max(10, Math.min(2000, now - entry.sentAt));
              this.derpSmRtt = this.derpSmRtt > 0 ? this.derpSmRtt * 0.8 + sample * 0.2 : sample;
            }
            this.derpUnacked.delete(seq);
            freed = true;
          }
        }
        if (freed) this.wakeDerpWindowWaiters();
      }
    } else if (msg.type === "fin") {
      if (typeof msg.seq === "number") {
        if (msg.seq < this.derpRecvNext) {
          this.scheduleDerpAck();
        } else if (msg.seq === this.derpRecvNext) {
          this.derpRecvNext += 1;
          this.remoteFin = true;
          this.wakeRecvWaiters();
          this.scheduleDerpAck();
        } else {
          this.derpFinSeq = msg.seq;
          this.scheduleDerpAck();
        }
      } else {
        this.remoteFin = true;
        this.wakeRecvWaiters();
      }
    } else if (msg.type === "dc-lost") {
      this.fallbackToDerp(false);
    } else if (msg.type === "dc-lost-ack") {
      this.dcLostPending = false;
    } else if (msg.type === "close") {
      if (msg.reason === "bye") this.peerClosedBye = true;
      this.remoteFin = true;
      if (msg.error && !this.failError) this.failError = new Error(String(msg.error));
      this.wakeRecvWaiters();
      this.wakeCreditWaiters();
      this.wakeDerpWindowWaiters();
    }
  }

  dcHealthy() {
    return Boolean(
      this.usingDC &&
      this.dc?.readyState === "open" &&
      (!this.pc?.connectionState || this.pc.connectionState === "connected")
    );
  }

  clearPeerGoneTimer() {
    this.peerDerpGone = false;
    if (this.peerGoneTimer) {
      clearTimeout(this.peerGoneTimer);
      this.peerGoneTimer = null;
    }
  }

  pushIncoming(bytes, owned = false) {
    if (this.closed || !bytes.length) return;
    this.clearPeerGoneTimer();
    const out = owned ? bytes : bytes.slice();
    if (this.recvWaiters.length) {
      const waiter = this.recvWaiters.shift();
      this.consumeCredit(out.length);
      waiter.resolve(out);
    } else {
      this.recvQueue.push(out);
    }
  }

  consumeCredit(count) {
    this.pendingCredit += count;
    if (this.pendingCredit >= REFILL_THRESHOLD && !this.closed && !this.remoteFin) {
      const grant = this.pendingCredit;
      this.pendingCredit = 0;
      this.sendControl({ type: "win", bytes: grant });
    }
  }

  sendControl(msg) {
    if (this.closed) return;
    if (this.dcHealthy()) {
      const body = enc.encode(JSON.stringify(msg));
      const frame = new Uint8Array(1 + body.length);
      frame[0] = PKT_CTRL;
      frame.set(body, 1);
      try { this.dc.send(frame); return; } catch {}
    }
    try { this.sendCtrlRemote(msg); } catch {}
  }

  async waitForCredit(amount) {
    while (this.sendCredit <= 0) {
      if (this.closed) throw this.failError || new Error("Connection closed");
      await new Promise((resolve, reject) => {
        this.creditWaiters.push({ resolve, reject });
      });
    }
    return Math.min(amount, this.sendCredit);
  }

  wakeCreditWaiters() {
    while (this.creditWaiters.length) {
      const waiter = this.creditWaiters.shift();
      if (this.closed) waiter.reject(this.failError || new Error("Connection closed"));
      else waiter.resolve();
    }
  }

  wakeRecvWaiters() {
    while (this.recvWaiters.length) {
      const waiter = this.recvWaiters.shift();
      if (this.recvQueue.length) {
        const next = this.recvQueue.shift();
        this.consumeCredit(next.length);
        waiter.resolve(next);
      } else if (this.failError) {
        waiter.reject(this.failError);
      } else {
        waiter.resolve(null);
      }
    }
  }

  async waitForDataChannelDrain() {
    const dc = this.dc;
    if (!dc || dc.readyState !== "open" || dc.bufferedAmount <= DC_BUFFERED_HIGH) return;
    await new Promise((resolve) => {
      const done = () => {
        dc.removeEventListener("bufferedamountlow", done);
        dc.removeEventListener("close", done);
        resolve();
      };
      dc.addEventListener("bufferedamountlow", done, { once: true });
      dc.addEventListener("close", done, { once: true });
      if (dc.bufferedAmount <= DC_BUFFERED_LOW || dc.readyState !== "open") done();
    });
  }

  async write(bytes, { priority = false } = {}) {
    if (this.closed || this.localFin) throw new Error("Stream is closed for writing");
    const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let off = 0;
    while (off < data.length) {
      const useDC = this.dcHealthy();
      const chunkMax = useDC ? DC_CHUNK_SIZE : DERP_CHUNK_SIZE;
      const take = priority
        ? Math.min(chunkMax, data.length - off)
        : await this.waitForCredit(Math.min(chunkMax, data.length - off));
      const slice = data.subarray(off, off + take);
      let sentViaDC = false;
      if (useDC && this.dcHealthy()) {
        if (!priority) await this.waitForDataChannelDrain();
        if (this.dcHealthy()) {
          if (!this._dcFrameBuf || this._dcFrameBuf.length < 1 + DC_CHUNK_SIZE) {
            this._dcFrameBuf = new Uint8Array(1 + DC_CHUNK_SIZE);
          }
          const frame = this._dcFrameBuf.subarray(0, 1 + slice.length);
          frame[0] = PKT_DATA;
          frame.set(slice, 1);
          try {
            this.dc.send(frame);
            sentViaDC = true;
          } catch {
            this.fallbackToDerp(true);
          }
        }
      }
      if (!sentViaDC) {
        if (!priority && slice.length >= 1024) this.onEnsureDerpLanes?.();
        const baseWin = this.getDerpWindow ? this.getDerpWindow() : DERP_WINDOW;
        await this.waitForDerpWindow(priority ? baseWin + 16 : baseWin);
        if (this.closed) throw this.failError || new Error("Connection closed");
        const copy = slice.slice();
        this.sendDerpReliable((seq) => this.sendDataRemote(seq, copy));
      }
      if (!priority) this.sendCredit -= take;
      off += take;
    }
  }

  async read() {
    if (this.recvQueue.length) {
      const next = this.recvQueue.shift();
      this.consumeCredit(next.length);
      return next;
    }
    if (this.failError) throw this.failError;
    if (this.remoteFin || this.closed) return null;
    return new Promise((resolve, reject) => {
      this.recvWaiters.push({ resolve, reject });
    });
  }

  async closeWrite() {
    if (this.localFin || this.closed) return;
    this.localFin = true;
    if (this.dcHealthy()) {
      this.sendControl({ type: "fin" });
    } else {
      await this.waitForDerpWindow();
      if (!this.closed) {
        this.sendDerpReliable((seq) => this.sendCtrlRemote({ type: "fin", seq }));
      }
    }
  }

  fail(error) {
    if (!this.failError) this.failError = error;
    this.closed = true;
    this.wakeRecvWaiters();
    this.wakeCreditWaiters();
    this.wakeDerpWindowWaiters();
    this.cleanup();
  }

  async close(reason = null) {
    if (this.closed) return;
    const msg = reason ? { type: "close", reason } : { type: "close" };
    try { this.sendControl(msg); } catch {}
    if (this.dcHealthy()) {
      try { this.sendCtrlRemote(msg); } catch {}
    }
    this.closed = true;
    this.wakeRecvWaiters();
    this.wakeCreditWaiters();
    this.wakeDerpWindowWaiters();
    this.cleanup();
  }

  cleanup() {
    this.clearPeerGoneTimer();
    if (this.statsTimer) {
      clearInterval(this.statsTimer);
      this.statsTimer = null;
    }
    if (this.derpRetryTimer) {
      clearInterval(this.derpRetryTimer);
      this.derpRetryTimer = null;
    }
    if (this.derpAckTimer) {
      clearTimeout(this.derpAckTimer);
      this.derpAckTimer = null;
    }
    this.derpUnacked.clear();
    this.derpOOO.clear();
    try { this.dc?.close(); } catch {}
    try { this.pc?.close(); } catch {}
    this.dc = null;
    this.pc = null;
    this.onClose?.();
  }
}

async function fetchDerpMap(url) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`Could not load DERP map (HTTP ${res.status})`);
  return res.json();
}

function derpNodeUrl(region) {
  const node = Array.isArray(region?.Nodes) ? region.Nodes[0] : null;
  if (!node?.HostName) throw new Error("DERP region has no nodes");
  return `wss://${node.HostName}/derp`;
}

async function readPeerStats(pc, peerNodeKey) {
  if (!pc || typeof pc.getStats !== "function") return null;
  try {
    const report = await pc.getStats();
    let selectedPair = null;
    const candidates = new Map();
    for (const stat of report.values()) {
      if (stat.type === "local-candidate" || stat.type === "remote-candidate") {
        candidates.set(stat.id, stat);
      } else if (stat.type === "candidate-pair" && (stat.nominated || stat.selected || stat.state === "succeeded")) {
        if (!selectedPair || stat.selected || (stat.nominated && !selectedPair.selected)) {
          selectedPair = stat;
        }
      }
    }
    if (!selectedPair) return null;
    const local = candidates.get(selectedPair.localCandidateId);
    const remote = candidates.get(selectedPair.remoteCandidateId);
    const isRelay = local?.candidateType === "relay" || remote?.candidateType === "relay";
    return {
      peerNodeKey,
      state: isRelay ? "webrtc-relay" : "direct",
      candidateProtocol: local?.protocol || remote?.protocol || "",
      localCandidateType: local?.candidateType || "",
      remoteCandidateType: remote?.candidateType || "",
      rttMS: typeof selectedPair.currentRoundTripTime === "number"
        ? selectedPair.currentRoundTripTime * 1000
        : undefined,
    };
  } catch {
    return null;
  }
}

export async function createJsEngine({
  onConnection,
  onTransportChange,
  onPairingCodeChange,
  onError,
} = {}) {
  const nacl = getNacl();
  let webRTCEnabled = true;
  let closed = false;
  let derpMapCache = null;
  let savedDerpMapURL = null;

  if (typeof document !== "undefined") {
    document.addEventListener("visibilitychange", onResumeNudge);
  }
  if (typeof window !== "undefined") {
    window.addEventListener("online", onResumeNudge);
  }

  const listenKeyPair = nacl.box.keyPair();
  const listenPsk = nacl.randomBytes(32);
  let listenRegion = null;
  let listenDerp = null;
  let listenAddress = "";

  // Separate DERP rendezvous socket for CPace short-code pairing.
  let pairingCode = "";
  let pakeDerp = null;
  let pakeKeyPair = null;
  let pakeFailures = 0;
  let pakeSeq = 0;
  const pakePending = new Map(); // senderPubHex:sidHex -> receiver CPace state
  const pakeCiphers = new Map(); // senderPubHex -> { cipher, peerPub }

  const peers = new Map(); // peerNodeKey -> transport state
  const sessions = new Map(); // sidHex -> { stream, cipher, peerPub, pc, isSender, ... }
  const peerCiphers = new Map(); // peerPubHex -> { cipher, peerPub }
  const laneAliases = new Map(); // lanePubHex -> primaryPeerPubHex
  const dialClients = new Map(); // regionId -> DerpClient

  function makeTxLanes() {
    return { clients: [], acked: false, starting: false, rr: 0 };
  }

  function closeTxLanes(txLanes) {
    if (!txLanes) return;
    txLanes.acked = false;
    txLanes.starting = false;
    for (const c of txLanes.clients) {
      try { c.close(); } catch {}
    }
    txLanes.clients.length = 0;
  }

  function getTxWindow(txLanes) {
    if (!txLanes?.acked) return DERP_WINDOW;
    let readyCount = 1; // primary socket
    for (const c of txLanes.clients) {
      if (c.ready && !c.closed) readyCount += 1;
    }
    return Math.min(DERP_WINDOW_MAX, DERP_WINDOW + (readyCount - 1) * 12);
  }

  function pickTxClient(primary, txLanes) {
    if (!txLanes?.acked || !txLanes.clients.length) return primary;
    const pool = [];
    if (primary?.ready && !primary.closed) pool.push(primary);
    for (const c of txLanes.clients) {
      if (c.ready && !c.closed) pool.push(c);
    }
    if (!pool.length) return primary;
    if (pool.length === 1) return pool[0];
    const start = txLanes.rr++ % pool.length;
    let best = pool[start];
    let bestBuf = best.ws?.bufferedAmount ?? 0;
    for (let i = 1; i < pool.length; i++) {
      const cand = pool[(start + i) % pool.length];
      const buf = cand.ws?.bufferedAmount ?? 0;
      if (buf < bestBuf) {
        best = cand;
        bestBuf = buf;
      }
    }
    return best;
  }

  function ensureTxLanes(session, getUrl) {
    const txLanes = session?.txLanes;
    if (!txLanes || txLanes.starting) return;
    // Prune dead lanes so a network switch doesn't permanently degrade throughput to 1 socket.
    for (let i = txLanes.clients.length - 1; i >= 0; i--) {
      const c = txLanes.clients[i];
      if (!c || c.closed || !c.ready) {
        try { c?.close(); } catch {}
        txLanes.clients.splice(i, 1);
      }
    }
    if (txLanes.clients.length > 0) return;
    if (closed || session.stream.closed || session.stream.usingDC) return;
    const url = getUrl();
    if (!url) return;
    txLanes.starting = true;
    const created = [];
    const promises = [];
    for (let i = 0; i < DERP_TX_LANES; i++) {
      const kp = nacl.box.keyPair();
      const lane = new DerpClient(url, kp, {});
      created.push(lane);
      promises.push(
        lane.connect(DERP_CONNECT_TIMEOUT_MS).then(() => lane).catch(() => {
          try { lane.close(); } catch {}
          return null;
        })
      );
    }
    void Promise.all([session.cipher.initGcm(), ...promises]).then(([gcmOk, ...results]) => {
      txLanes.starting = false;
      const alive = results.filter(Boolean);
      if (closed || session.stream.closed || session.stream.usingDC) {
        for (const c of alive) { try { c.close(); } catch {} }
        return;
      }
      if (!alive.length) return;
      txLanes.clients.push(...alive);
      txLanes.acked = false;
      txLanes.gcm = false;
      const keys = alive.map((c) => toHex(c.keyPair.publicKey));
      try {
        session.sendCtrl({ type: "derp-lanes", keys, gcm: Boolean(gcmOk) });
      } catch {}
    });
  }

  function registerLaneAliases(primaryHex, keys) {
    if (!Array.isArray(keys)) return;
    const max = Math.min(keys.length, 12);
    for (let i = 0; i < max; i++) {
      const k = keys[i];
      if (typeof k !== "string" || !/^[0-9a-f]{64}$/.test(k)) continue;
      if (k === primaryHex) continue;
      const existingOwner = laneAliases.get(k);
      if (existingOwner && existingOwner !== primaryHex) continue;
      // Never let a peer alias another active peer's primary public key.
      if (peerCiphers.has(k) || peers.has(`js:${k}`)) continue;
      laneAliases.set(k, primaryHex);
    }
  }

  function removeLaneAliasesFor(primaryHex, closingSid = null) {
    const peerKey = `js:${primaryHex}`;
    for (const [otherSid, other] of sessions) {
      if (otherSid !== closingSid && other.stream.peerNodeKey === peerKey && !other.stream.closed) {
        return;
      }
    }
    for (const [laneHex, owner] of laneAliases) {
      if (owner === primaryHex) laneAliases.delete(laneHex);
    }
  }

  function emitTransport() {
    onTransportChange?.(Array.from(peers.values()));
  }

  function setPeerState(peerNodeKey, next) {
    if (!next) peers.delete(peerNodeKey);
    else peers.set(peerNodeKey, { ...next, peerNodeKey });
    emitTransport();
  }

  function removePeerIfIdle(peerNodeKey) {
    for (const s of sessions.values()) {
      if (s.stream.peerNodeKey === peerNodeKey && !s.stream.closed) return;
    }
    peers.delete(peerNodeKey);
    emitTransport();
  }

  function startStatsLoop(stream, pc) {
    const update = async () => {
      if (stream.closed || !stream.usingDC) return;
      if (pc.connectionState && pc.connectionState !== "connected") return;
      const stats = await readPeerStats(pc, stream.peerNodeKey);
      if (stats && !stream.closed && stream.usingDC && (!pc.connectionState || pc.connectionState === "connected")) {
        setPeerState(stream.peerNodeKey, stats);
      }
    };
    void update();
    stream.statsTimer = setInterval(() => { void update(); }, 2500);
  }

  // Attempt ICE restart on brief WebRTC drops and fall back cleanly to DERP instead of killing the session.
  function watchPeerConnection(stream, pc, peerNodeKey, onPreOpenFail, onRestart) {
    let graceTimer = null;
    const clearGrace = () => {
      if (graceTimer) {
        clearTimeout(graceTimer);
        graceTimer = null;
      }
    };
    pc.onconnectionstatechange = () => {
      if (stream.closed || stream.pc !== pc) { clearGrace(); return; }
      const st = pc.connectionState;
      if (!stream.usingDC) {
        if (st === "failed" || st === "closed") onPreOpenFail?.();
        return;
      }
      if (st === "connected") {
        clearGrace();
        stream.dcRestarting = false;
        void readPeerStats(pc, peerNodeKey).then((stats) => {
          if (stats && !stream.closed && stream.usingDC && stream.pc === pc) setPeerState(peerNodeKey, stats);
        });
      } else if (st === "disconnected") {
        setPeerState(peerNodeKey, { state: "connecting" });
        onRestart?.();
        if (!graceTimer) {
          graceTimer = setTimeout(() => {
            graceTimer = null;
            if (!stream.closed && stream.usingDC && stream.pc === pc && pc.connectionState !== "connected") {
              stream.fallbackToDerp(true);
            }
          }, ICE_RESTART_GRACE_MS);
        }
      } else if (st === "failed" || st === "closed") {
        clearGrace();
        stream.fallbackToDerp(true);
      }
    };
  }

  function triggerIceRestart(session) {
    if (!session || session.stream.closed || !session.stream.usingDC || !webRTCEnabled) return;
    const { stream } = session;
    const pc = stream.pc;
    if (!pc || stream.dcRestarting) return;
    stream.dcRestarting = true;
    setPeerState(stream.peerNodeKey, { state: "connecting" });
    if (session.isDialer) {
      pc.createOffer({ iceRestart: true })
        .then((offer) => pc.setLocalDescription(offer))
        .then(() => {
          if (stream.closed || !stream.usingDC || stream.pc !== pc) return;
          session.sendCtrl({ type: "offer", restart: true, sdp: pc.localDescription.toJSON() });
        })
        .catch(() => {
          stream.dcRestarting = false;
          stream.fallbackToDerp(true);
        });
    } else {
      try {
        session.sendCtrl({ type: "ice-restart-req" });
      } catch {
        stream.dcRestarting = false;
      }
    }
  }

  function schedulePeerGoneFail(stream, message) {
    if (stream.closed || stream.remoteFin || stream.peerGoneTimer) return;
    stream.peerGoneTimer = setTimeout(() => {
      stream.peerGoneTimer = null;
      if (!stream.closed && !stream.usingDC && !stream.remoteFin) {
        stream.fail(new Error(message));
      }
    }, PEER_GONE_GRACE_MS);
  }

  function getServerCipherForPeer(senderPub) {
    const key = toHex(senderPub);
    let entry = peerCiphers.get(key);
    if (!entry) {
      const recvKey = deriveStreamKey(nacl, listenPsk, senderPub, listenKeyPair.publicKey, "s2r");
      const sendKey = deriveStreamKey(nacl, listenPsk, listenKeyPair.publicKey, senderPub, "r2s");
      entry = { cipher: new PeerCipher(sendKey, recvKey), peerPub: senderPub.slice() };
      peerCiphers.set(key, entry);
    }
    return entry.cipher;
  }

  function sendEncrypted(derp, destPub, cipher, plaintext) {
    const sealed = cipher.seal(plaintext);
    derp.sendPacket(destPub, sealed);
  }

  function sendEncryptedData(derp, destPub, cipher, plaintext, txLanes, fallbackDerp = null) {
    if (txLanes?.acked && txLanes?.gcm && cipher.gcmSendKey) {
      void cipher.sealGcm(plaintext).then((sealed) => {
        if (!sealed || closed) return;
        const target = derp?.ready && !derp.closed ? derp : fallbackDerp;
        if (target?.ready && !target.closed) {
          try { target.sendPacket(destPub, sealed); } catch {}
        }
      }).catch(() => {});
      return;
    }
    const sealed = cipher.seal(plaintext);
    derp.sendPacket(destPub, sealed);
  }

  function makeIceConfig() {
    return { iceServers: DEFAULT_ICE_SERVERS };
  }

  function setupReceiverIce(stream, pc, sendCtrl) {
    pc.onicecandidate = (event) => {
      if (!event.candidate || stream.closed) return;
      try {
        sendCtrl({
          type: "ice",
          candidate: event.candidate.toJSON(),
        });
      } catch {}
    };
    pc.ondatachannel = (event) => {
      stream.attachDataChannel(event.channel, () => {
        startStatsLoop(stream, pc);
      });
    };
  }

  async function handleIncomingPacket(srcPub, ciphertext, derp = listenDerp, cipherMap = peerCiphers, isPake = false) {
    const rawSrcHex = toHex(srcPub);
    const primaryHex = laneAliases.get(rawSrcHex) || rawSrcHex;
    let cipher = null;
    if (isPake) {
      if (primaryHex === rawSrcHex && ciphertext.length >= 1 + SID_LEN && (ciphertext[0] === PKT_PAKE_INIT || ciphertext[0] === PKT_PAKE_CONFIRM)) {
        await handlePakeServerPacket(derp, srcPub, ciphertext);
        return;
      }
      cipher = cipherMap.get(primaryHex)?.cipher || null;
      if (!cipher) return;
    } else {
      cipher = cipherMap.get(primaryHex)?.cipher || getServerCipherForPeer(srcPub);
    }
    const plain = ciphertext[0] === GCM_PKT_TAG
      ? await cipher.openAsync(ciphertext)
      : cipher.open(ciphertext);
    if (!plain || plain.length < 1 + SID_LEN) return;
    const kind = plain[0];
    const sidBytes = plain.slice(1, 1 + SID_LEN);
    const sid = toHex(sidBytes);
    const body = plain.subarray(1 + SID_LEN);
    const peerNodeKey = `js:${primaryHex}`;

    if (kind === PKT_DATA) {
      const session = sessions.get(sid);
      if (session) session.stream.pushDerpData(body);
      return;
    }
    if (kind !== PKT_CTRL) return;

    let msg;
    try {
      msg = JSON.parse(dec.decode(body));
    } catch {
      return;
    }
    if (!msg || typeof msg !== "object") return;

    if (msg.type === "open") {
      if (sessions.has(sid)) return;
      const peerPub = srcPub.slice();
      const txLanes = makeTxLanes();
      let sessionObj = null;
      const sendCtrl = (ctrl) => {
        const active = isPake ? pakeDerp : listenDerp;
        if (active?.ready) sendEncrypted(active, peerPub, cipher, encodeCtrl(sidBytes, ctrl));
      };
      const sendData = (seq, chunk) => {
        const primary = isPake ? pakeDerp : listenDerp;
        const active = pickTxClient(primary, txLanes);
        if (active?.ready) sendEncryptedData(active, peerPub, cipher, encodeData(sidBytes, seq, chunk), txLanes, primary);
      };
      const stream = new StreamConn({
        idBytes: sidBytes,
        peerNodeKey,
        onCtrl: sendCtrl,
        onData: sendData,
        getDerpWindow: () => getTxWindow(txLanes),
        onEnsureDerpLanes: () => {
          if (sessionObj) ensureTxLanes(sessionObj, () => (isPake ? pakeDerp?.url : listenDerp?.url) || null);
        },
        onFallbackDerp: () => {
          if (!stream.closed) setPeerState(peerNodeKey, { state: "derp" });
        },
        onPeerDerpGoneFallback: () => {
          schedulePeerGoneFail(stream, "Connection lost.");
        },
        onClose: () => {
          closeTxLanes(txLanes);
          sessions.delete(sid);
          removeLaneAliasesFor(primaryHex, sid);
          removePeerIfIdle(peerNodeKey);
        },
      });
      sessionObj = { stream, cipher, peerPub, pendingCandidates: [], isDialer: false, sendCtrl, txLanes };
      sessions.set(sid, sessionObj);
      setPeerState(peerNodeKey, {
        state: msg.webrtc && webRTCEnabled ? "connecting" : "derp",
      });
      onConnection?.(stream);
      return;
    }

    const session = sessions.get(sid);
    if (!session) return;
    const { stream } = session;
    stream.clearPeerGoneTimer();

    if (msg.type === "derp-lanes") {
      registerLaneAliases(primaryHex, msg.keys);
      const gcmOk = msg.gcm ? await session.cipher.initGcm() : false;
      try { session.sendCtrl({ type: "derp-lanes-ack", gcm: Boolean(gcmOk) }); } catch {}
      return;
    }
    if (msg.type === "derp-lanes-ack") {
      if (session.txLanes) {
        session.txLanes.gcm = Boolean(msg.gcm && session.cipher.gcmSendKey);
        session.txLanes.acked = true;
        stream.wakeDerpWindowWaiters();
      }
      return;
    }

    if (msg.type === "offer") {
      if (msg.restart && stream.pc && stream.usingDC) {
        if (!webRTCEnabled) { stream.fallbackToDerp(true); return; }
        try {
          const pc = stream.pc;
          stream.dcRestarting = true;
          await pc.setRemoteDescription(msg.sdp);
          const answer = await pc.createAnswer();
          await pc.setLocalDescription(answer);
          session.sendCtrl({
            type: "answer",
            restart: true,
            sdp: pc.localDescription.toJSON(),
          });
        } catch {
          stream.fallbackToDerp(true);
        }
        return;
      }
      if (!webRTCEnabled || typeof RTCPeerConnection !== "function") {
        try {
          session.sendCtrl({ type: "answer-declined" });
        } catch {}
        setPeerState(peerNodeKey, { state: "derp" });
        return;
      }
      try {
        const pc = new RTCPeerConnection(makeIceConfig());
        stream.pc = pc;
        setupReceiverIce(stream, pc, session.sendCtrl);
        watchPeerConnection(
          stream,
          pc,
          peerNodeKey,
          () => { if (!stream.usingDC) setPeerState(peerNodeKey, { state: "derp" }); },
          () => triggerIceRestart(session)
        );
        await pc.setRemoteDescription(msg.sdp);
        for (const c of session.pendingCandidates) {
          await pc.addIceCandidate(c).catch(() => {});
        }
        session.pendingCandidates = [];
        const answer = await pc.createAnswer();
        await pc.setLocalDescription(answer);
        session.sendCtrl({
          type: "answer",
          sdp: pc.localDescription.toJSON(),
        });
      } catch {
        setPeerState(peerNodeKey, { state: "derp" });
      }
      return;
    }

    if (msg.type === "ice" && msg.candidate) {
      if (stream.pc?.remoteDescription) {
        await stream.pc.addIceCandidate(msg.candidate).catch(() => {});
      } else {
        session.pendingCandidates.push(msg.candidate);
      }
      return;
    }

    stream.handleRemoteCtrl(msg);
  }

  function handlePeerGone(pubKey) {
    const rawHex = toHex(pubKey);
    if (laneAliases.has(rawHex)) return;
    const peerNodeKey = `js:${rawHex}`;
    for (const s of sessions.values()) {
      if (s.stream.peerNodeKey !== peerNodeKey || s.stream.remoteFin || s.stream.closed) continue;
      if (!s.stream.usingDC) {
        schedulePeerGoneFail(s.stream, "Connection lost.");
      } else {
        s.stream.peerDerpGone = true;
      }
    }
  }

  function sortedRegionIds(map) {
    return Object.keys(map?.Regions || {}).map(Number).filter((n) => n > 0).sort((a, b) => a - b);
  }

  async function handlePakeServerPacket(derp, srcPub, bytes) {
    const type = bytes[0];
    const sidBytes = bytes.slice(1, 1 + SID_LEN);
    const sidHex = toHex(sidBytes);
    const srcHex = toHex(srcPub);
    const key = `${srcHex}:${sidHex}`;

    if (type === PKT_PAKE_INIT) {
      if (bytes.length !== 1 + SID_LEN + 32) return;
      pakeFailures += 1;
      if (pakeFailures > PAKE_MAX_FAILURES && !closed) {
        try { derp.sendPacket(srcPub, concatBytes(new Uint8Array([PKT_PAKE_ERR]), sidBytes)); } catch {}
        void rotatePairingCode();
        return;
      }
      const Ya = bytes.subarray(1 + SID_LEN, 1 + SID_LEN + 32);
      const resp = cpaceRespondReceiver(pairingCode, sidBytes, Ya);
      if (!resp) {
        try { derp.sendPacket(srcPub, concatBytes(new Uint8Array([PKT_PAKE_ERR]), sidBytes)); } catch {}
        return;
      }
      pakePending.set(key, { resp, peerPub: srcPub.slice(), createdAt: performance.now() });
      if (pakePending.size > 32) {
        const oldest = pakePending.keys().next().value;
        if (oldest) pakePending.delete(oldest);
      }
      try {
        derp.sendPacket(srcPub, concatBytes(new Uint8Array([PKT_PAKE_RESP]), sidBytes, resp.publicMsg, resp.confirmR));
      } catch {}
      return;
    }

    if (type === PKT_PAKE_CONFIRM) {
      if (bytes.length !== 1 + SID_LEN + 32) return;
      const entry = pakePending.get(key);
      if (!entry) return;
      pakePending.delete(key);
      const confirmS = bytes.subarray(1 + SID_LEN, 1 + SID_LEN + 32);
      if (!entry.resp.verifySender(confirmS)) {
        try { derp.sendPacket(srcPub, concatBytes(new Uint8Array([PKT_PAKE_ERR]), sidBytes)); } catch {}
        if (pakeFailures >= PAKE_MAX_FAILURES && !closed) {
          void rotatePairingCode();
        }
        return;
      }
      pakeFailures = 0;
      const recvKey = deriveStreamKey(nacl, entry.resp.isk, entry.peerPub, pakeKeyPair.publicKey, "s2r");
      const sendKey = deriveStreamKey(nacl, entry.resp.isk, pakeKeyPair.publicKey, entry.peerPub, "r2s");
      pakeCiphers.set(srcHex, { cipher: new PeerCipher(sendKey, recvKey), peerPub: entry.peerPub });
      try { derp.sendPacket(srcPub, concatBytes(new Uint8Array([PKT_PAKE_OK]), sidBytes)); } catch {}
    }
  }

  async function rotatePairingCode() {
    if (closed || !savedDerpMapURL) return pairingCode;
    const seq = ++pakeSeq;
    const prev = pakeDerp;
    pakeDerp = null;
    pakePending.clear();
    pakeCiphers.clear();
    pakeFailures = 0;
    if (prev) {
      try { prev.close(); } catch {}
    }
    const map = await ensureDerpMap(savedDerpMapURL);
    const ids = sortedRegionIds(map);
    if (!ids.length) throw new Error("DERP map has no regions");
    const nextCode = generatePairingCode();
    const { regionId, rxKeyPair } = derivePairingRendezvous(nextCode, ids);
    const region = map.Regions[String(regionId)];
    const client = new DerpClient(derpNodeUrl(region), rxKeyPair, {
      onPacket: (src, pkt) => {
        if (seq !== pakeSeq) return;
        void handleIncomingPacket(src, pkt, client, pakeCiphers, true);
      },
      onPeerGone: handlePeerGone,
      onClose: () => {
        if (!closed && seq === pakeSeq && pakeDerp === client) {
          setTimeout(() => {
            if (!closed && seq === pakeSeq) void reconnectPake(seq, region, rxKeyPair);
          }, 1500);
        }
      },
    });
    await client.connect();
    if (closed || seq !== pakeSeq) {
      client.close();
      return pairingCode;
    }
    pairingCode = nextCode;
    pakeKeyPair = rxKeyPair;
    pakeDerp = client;
    onPairingCodeChange?.(pairingCode);
    return pairingCode;
  }

  async function reconnectPake(seq, region, rxKeyPair) {
    if (closed || seq !== pakeSeq) return;
    try {
      const client = new DerpClient(derpNodeUrl(region), rxKeyPair, {
        onPacket: (src, pkt) => {
          if (seq !== pakeSeq) return;
          void handleIncomingPacket(src, pkt, client, pakeCiphers, true);
        },
        onPeerGone: handlePeerGone,
        onClose: () => {
          if (!closed && seq === pakeSeq && pakeDerp === client) {
            setTimeout(() => {
              if (!closed && seq === pakeSeq) void reconnectPake(seq, region, rxKeyPair);
            }, 2500);
          }
        },
      });
      await client.connect();
      if (closed || seq !== pakeSeq) { client.close(); return; }
      pakeDerp = client;
    } catch {
      if (!closed && seq === pakeSeq) {
        setTimeout(() => {
          if (!closed && seq === pakeSeq) void reconnectPake(seq, region, rxKeyPair);
        }, 3000);
      }
    }
  }

  async function ensureDerpMap(url) {
    if (!derpMapCache) derpMapCache = await fetchDerpMap(url);
    return derpMapCache;
  }

  function notifyListenerDerpState(online) {
    for (const s of sessions.values()) {
      if (s.isDialer || s.stream.closed || s.stream.usingDC) continue;
      if (online) {
        setPeerState(s.stream.peerNodeKey, { state: "derp" });
        s.stream.kickDerpRetries();
      } else {
        setPeerState(s.stream.peerNodeKey, { state: "connecting", detail: "reconnecting relay" });
      }
    }
  }

  async function connectListenDerp(derpMapURL) {
    const map = await ensureDerpMap(derpMapURL);
    const regions = Object.values(map?.Regions || {});
    if (!regions.length) throw new Error("DERP map has no regions");
    // Race all regions in parallel and pick the lowest-RTT relay (3.5x faster than random).
    const candidates = regions.map((region) => {
      const client = new DerpClient(derpNodeUrl(region), listenKeyPair, {
        onPacket: (src, pkt) => { void handleIncomingPacket(src, pkt); },
        onPeerGone: handlePeerGone,
        onClose: () => {
          if (!closed && listenDerp === client) {
            notifyListenerDerpState(false);
            void reconnectListener(derpMapURL, region, 0);
          }
        },
      });
      return { region, client };
    });
    let winner = null;
    try {
      winner = await Promise.any(
        candidates.map((entry) =>
          entry.client.connect(DERP_CONNECT_TIMEOUT_MS).then(() => {
            if (closed) { entry.client.close(); throw new Error("Engine closed"); }
            return entry;
          })
        )
      );
    } catch {
      for (const entry of candidates) { try { entry.client.close(); } catch {} }
      throw new Error("Could not connect to any DERP relay");
    }
    for (const entry of candidates) {
      if (entry !== winner) { try { entry.client.close(); } catch {} }
    }
    listenRegion = winner.region;
    listenDerp = winner.client;
  }

  async function reconnectListener(derpMapURL, preferredRegion, attempt = 0) {
    if (closed) return;
    const delay = Math.min(2500, 400 * Math.pow(1.6, attempt));
    await new Promise((r) => setTimeout(r, delay));
    if (closed) return;
    try {
      const client = new DerpClient(derpNodeUrl(preferredRegion), listenKeyPair, {
        onPacket: (src, pkt) => { void handleIncomingPacket(src, pkt); },
        onPeerGone: handlePeerGone,
        onClose: () => {
          if (!closed && listenDerp === client) {
            notifyListenerDerpState(false);
            void reconnectListener(derpMapURL, preferredRegion, 0);
          }
        },
      });
      await client.connect();
      listenDerp = client;
      notifyListenerDerpState(true);
    } catch {
      if (!closed) {
        void reconnectListener(derpMapURL, preferredRegion, attempt + 1);
      }
    }
  }

  async function handleDialerSessionPacket(activeCipher, pkt) {
    const plain = pkt[0] === GCM_PKT_TAG
      ? await activeCipher.openAsync(pkt)
      : activeCipher.open(pkt);
    if (!plain || plain.length < 1 + SID_LEN) return;
    const kind = plain[0];
    const pktSid = toHex(plain.subarray(1, 1 + SID_LEN));
    const body = plain.subarray(1 + SID_LEN);
    const session = sessions.get(pktSid);
    if (!session) return;
    session.stream.clearPeerGoneTimer();
    if (kind === PKT_DATA) {
      session.stream.pushDerpData(body);
      return;
    }
    if (kind !== PKT_CTRL) return;
    let msg;
    try { msg = JSON.parse(dec.decode(body)); } catch { return; }
    if (!msg || typeof msg !== "object") return;
    if (msg.type === "answer") {
      if (msg.restart && session.onRestartAnswer) void session.onRestartAnswer(msg.sdp);
      else if (session.onAnswer) void session.onAnswer(msg.sdp);
    } else if (msg.type === "derp-lanes") {
      const peerHex = toHex(session.peerPub);
      registerLaneAliases(peerHex, msg.keys);
      const gcmOk = msg.gcm ? await session.cipher.initGcm() : false;
      try { session.sendCtrl({ type: "derp-lanes-ack", gcm: Boolean(gcmOk) }); } catch {}
    } else if (msg.type === "derp-lanes-ack") {
      if (session.txLanes) {
        session.txLanes.gcm = Boolean(msg.gcm && session.cipher.gcmSendKey);
        session.txLanes.acked = true;
        session.stream.wakeDerpWindowWaiters();
      }
    } else if (msg.type === "ice-restart-req") {
      triggerIceRestart(session);
    } else if (msg.type === "answer-declined" && session.onAnswerDeclined) {
      session.onAnswerDeclined();
    } else if (msg.type === "ice" && msg.candidate && session.onIce) {
      void session.onIce(msg.candidate);
    } else {
      session.stream.handleRemoteCtrl(msg);
    }
  }

  function hasActiveSessionForRegion(regionId) {
    for (const s of sessions.values()) {
      if (s.dialRegionId === regionId && !s.stream.closed) return true;
    }
    return false;
  }

  function notifyDialDerpState(regionId, online) {
    for (const s of sessions.values()) {
      if (s.dialRegionId !== regionId || s.stream.closed || s.stream.usingDC) continue;
      if (online) {
        setPeerState(s.stream.peerNodeKey, { state: "derp" });
        s.stream.kickDerpRetries();
      } else {
        setPeerState(s.stream.peerNodeKey, { state: "connecting", detail: "reconnecting relay" });
      }
    }
  }

  async function reconnectDialClient(regionId, region, prevClient, attempt = 0) {
    if (closed || !hasActiveSessionForRegion(regionId)) return;
    const delay = Math.min(2500, 400 * Math.pow(1.6, attempt));
    await new Promise((r) => setTimeout(r, delay));
    if (closed || !hasActiveSessionForRegion(regionId)) return;
    if (dialClients.get(regionId)?.ready) return;
    try {
      const next = makeDialClientInstance(regionId, region, prevClient.keyPair, prevClient);
      dialClients.set(regionId, next);
      await next.connect(DERP_CONNECT_TIMEOUT_MS);
      if (closed || dialClients.get(regionId) !== next) {
        next.close();
        return;
      }
      notifyDialDerpState(regionId, true);
    } catch {
      if (!closed && hasActiveSessionForRegion(regionId)) {
        void reconnectDialClient(regionId, region, prevClient, attempt + 1);
      }
    }
  }

  function makeDialClientInstance(regionId, region, kp, carry = null) {
    const client = new DerpClient(derpNodeUrl(region), kp, {
      onPacket: (src, pkt) => {
        const rawHex = toHex(src);
        const primaryHex = laneAliases.get(rawHex) || rawHex;
        const handler = client._packetHandlers.get(primaryHex);
        if (handler) handler(pkt);
      },
      onPeerGone: (pubKey) => {
        const rawHex = toHex(pubKey);
        if (laneAliases.has(rawHex)) return;
        const peerNodeKey = `js:${rawHex}`;
        for (const s of sessions.values()) {
          if (s.stream.peerNodeKey !== peerNodeKey || s.stream.remoteFin || s.stream.closed) continue;
          if (!s.stream.usingDC) {
            schedulePeerGoneFail(s.stream, "Connection lost.");
          } else {
            s.stream.peerDerpGone = true;
          }
        }
      },
      onClose: () => {
        if (dialClients.get(regionId) === client) {
          if (!closed && hasActiveSessionForRegion(regionId)) {
            notifyDialDerpState(regionId, false);
            void reconnectDialClient(regionId, region, client, 0);
          } else {
            dialClients.delete(regionId);
          }
        }
      },
    });
    client._packetHandlers = carry ? carry._packetHandlers : new Map();
    client._ciphers = carry ? carry._ciphers : new Map();
    client._pairedCodes = carry ? carry._pairedCodes : new Map();
    client._pakeWaiters = carry ? carry._pakeWaiters : new Map();
    return client;
  }

  async function getDialClient(regionId, derpMapURL, signal = null) {
    const existing = dialClients.get(regionId);
    if (existing?.ready && !existing.closed) return existing;
    const map = await ensureDerpMap(derpMapURL);
    const region = map?.Regions?.[String(regionId)];
    if (!region) throw new Error(`Unknown relay region ${regionId}`);
    const kp = nacl.box.keyPair();
    const client = makeDialClientInstance(regionId, region, kp);
    await client.connect(DERP_CONNECT_TIMEOUT_MS, signal);
    dialClients.set(regionId, client);
    return client;
  }

  async function pairWithCode(client, code, rxPub, signal) {
    const existing = client._pairedCodes.get(code);
    if (existing) return existing;
    if (signal?.aborted) throw signal.reason || new DOMException("Aborted", "AbortError");

    const targetKey = toHex(rxPub);
    const pakeSid = nacl.randomBytes(SID_LEN);
    const pakeSidHex = toHex(pakeSid);
    const senderState = cpaceStartSender(code, pakeSid);
    let cipher = null;

    await new Promise((resolve, reject) => {
      const onAbort = () => fail(signal.reason || new DOMException("Aborted", "AbortError"));
      const cleanup = () => {
        clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
        client._pakeWaiters.delete(pakeSidHex);
      };
      const timer = setTimeout(() => {
        cleanup();
        reject(new Error("Pairing timed out — check the code and confirm the receiver tab is open."));
      }, PAKE_TIMEOUT_MS);

      const fail = (err) => {
        cleanup();
        reject(err);
      };

      const finishOk = () => {
        cleanup();
        resolve();
      };
      signal?.addEventListener("abort", onAbort, { once: true });

      client._pakeWaiters.set(pakeSidHex, (bytes) => {
        const type = bytes[0];
        if (type === PKT_PAKE_RESP) {
          if (bytes.length !== 1 + SID_LEN + 32 + 32) {
            fail(new Error("Invalid pairing response"));
            return;
          }
          const Yb = bytes.subarray(1 + SID_LEN, 1 + SID_LEN + 32);
          const confirmR = bytes.subarray(1 + SID_LEN + 32, 1 + SID_LEN + 64);
          const done = senderState.finish(Yb, confirmR);
          if (!done) {
            fail(new Error("Wrong pairing code — check spelling and try again."));
            return;
          }
          const sendKey = deriveStreamKey(nacl, done.isk, client.keyPair.publicKey, rxPub, "s2r");
          const recvKey = deriveStreamKey(nacl, done.isk, rxPub, client.keyPair.publicKey, "r2s");
          cipher = new PeerCipher(sendKey, recvKey);
          try {
            client.sendPacket(rxPub, concatBytes(new Uint8Array([PKT_PAKE_CONFIRM]), pakeSid, done.confirmS));
          } catch (err) {
            fail(err);
          }
        } else if (type === PKT_PAKE_OK) {
          finishOk();
        } else if (type === PKT_PAKE_ERR) {
          fail(new Error("Pairing rejected — check the code and try again."));
        }
      });

      client._packetHandlers.set(targetKey, (pkt) => {
        if (pkt.length >= 1 + SID_LEN && (pkt[0] === PKT_PAKE_RESP || pkt[0] === PKT_PAKE_OK || pkt[0] === PKT_PAKE_ERR)) {
          const waiter = client._pakeWaiters.get(toHex(pkt.subarray(1, 1 + SID_LEN)));
          if (waiter) waiter(pkt);
          return;
        }
        const activeCipher = client._ciphers.get(targetKey);
        if (!activeCipher) return;
        handleDialerSessionPacket(activeCipher, pkt);
      });

      try {
        client.sendPacket(rxPub, concatBytes(new Uint8Array([PKT_PAKE_INIT]), pakeSid, senderState.publicMsg));
      } catch (err) {
        fail(err);
      }
    });

    client._ciphers.set(targetKey, cipher);
    const entry = { targetPub: rxPub, cipher };
    client._pairedCodes.set(code, entry);
    return entry;
  }

  return {
    engine: "js",

    get pairingCode() { return pairingCode; },

    rotatePairingCode,

    setWebRTCEnabled(enabled) {
      webRTCEnabled = Boolean(enabled);
    },

    async listenWithIdentity(derpMapURL) {
      savedDerpMapURL = derpMapURL;
      await connectListenDerp(derpMapURL);
      listenAddress = encodeAddress(listenRegion.RegionID, listenKeyPair.publicKey, listenPsk);
      // Start short-code CPace rendezvous in background so initial boot stays instant.
      void rotatePairingCode().catch(() => {});
      return {
        address: listenAddress,
        nodeKey: `js:${toHex(listenKeyPair.publicKey)}`,
        region: listenRegion,
      };
    },

    async describeAddress(address) {
      if (isPairingCode(address)) {
        const map = derpMapCache;
        const ids = sortedRegionIds(map);
        if (!ids.length) return { RegionID: null, Region: [] };
        const { regionId } = derivePairingRendezvous(address, ids);
        const region = map?.Regions?.[String(regionId)] || null;
        return { RegionID: regionId, Region: region ? [region] : [] };
      }
      const parsed = parseAddress(address);
      const map = derpMapCache;
      const region = map?.Regions?.[String(parsed.regionId)] || null;
      return {
        RegionID: parsed.regionId,
        Region: region ? [region] : [],
      };
    },

    async dial(address, derpMapURL, { signal } = {}) {
      if (closed) throw new Error("Engine is closed");
      if (signal?.aborted) throw signal.reason || new Error("Aborted");

      let client;
      let dialRegionId;
      let targetPub;
      let targetKey;
      let cipher;
      let pairedCode = null;

      if (isPairingCode(address)) {
        const code = normalizePairingCode(address);
        pairedCode = code;
        const map = await ensureDerpMap(derpMapURL);
        const ids = sortedRegionIds(map);
        const { regionId, rxKeyPair } = derivePairingRendezvous(code, ids);
        dialRegionId = regionId;
        client = await getDialClient(regionId, derpMapURL, signal);
        if (signal?.aborted) throw signal.reason || new Error("Aborted");
        const paired = await pairWithCode(client, code, rxKeyPair.publicKey, signal);
        targetPub = paired.targetPub;
        targetKey = toHex(targetPub);
        cipher = paired.cipher;
      } else {
        const target = parseAddress(address);
        dialRegionId = target.regionId;
        client = await getDialClient(target.regionId, derpMapURL, signal);
        if (signal?.aborted) throw signal.reason || new Error("Aborted");
        targetPub = target.pubKey;
        targetKey = target.pubKeyHex;
        cipher = client._ciphers.get(targetKey);
        if (!cipher) {
          const sendKey = deriveStreamKey(nacl, target.psk, client.keyPair.publicKey, target.pubKey, "s2r");
          const recvKey = deriveStreamKey(nacl, target.psk, target.pubKey, client.keyPair.publicKey, "r2s");
          cipher = new PeerCipher(sendKey, recvKey);
          client._ciphers.set(targetKey, cipher);
        }
      }

      const sidBytes = nacl.randomBytes(SID_LEN);
      const sid = toHex(sidBytes);
      const peerNodeKey = `js:${targetKey}`;
      const pendingCandidates = [];
      let answerDeclined = null;

      const txLanes = makeTxLanes();
      let session = null;
      const sendCtrl = (ctrl) => {
        const active = dialClients.get(dialRegionId);
        if (active?.ready) sendEncrypted(active, targetPub, cipher, encodeCtrl(sidBytes, ctrl));
      };
      const sendData = (seq, chunk) => {
        const primary = dialClients.get(dialRegionId);
        const active = pickTxClient(primary, txLanes);
        if (active?.ready) sendEncryptedData(active, targetPub, cipher, encodeData(sidBytes, seq, chunk), txLanes, primary);
      };

      const stream = new StreamConn({
        idBytes: sidBytes,
        peerNodeKey,
        onCtrl: sendCtrl,
        onData: sendData,
        getDerpWindow: () => getTxWindow(txLanes),
        onEnsureDerpLanes: () => {
          if (session) ensureTxLanes(session, () => dialClients.get(dialRegionId)?.url || null);
        },
        onFallbackDerp: () => {
          if (!stream.closed) setPeerState(peerNodeKey, { state: "derp" });
        },
        onPeerDerpGoneFallback: () => {
          schedulePeerGoneFail(stream, "Connection lost.");
        },
        onClose: () => {
          closeTxLanes(txLanes);
          sessions.delete(sid);
          removeLaneAliasesFor(targetKey, sid);
          if (pairedCode) {
            const activeClient = dialClients.get(dialRegionId) || client;
            activeClient?._pairedCodes?.delete(pairedCode);
            client?._pairedCodes?.delete(pairedCode);
          }
          removePeerIfIdle(peerNodeKey);
        },
      });
      session = {
        stream,
        cipher,
        peerPub: targetPub,
        pendingCandidates,
        isDialer: true,
        dialRegionId,
        sendCtrl,
        txLanes,
      };
      sessions.set(sid, session);

      if (!client._packetHandlers.has(targetKey)) {
        client._packetHandlers.set(targetKey, (ciphertext) => {
          handleDialerSessionPacket(cipher, ciphertext);
        });
      }

      const tryWebRTC = webRTCEnabled && typeof RTCPeerConnection === "function";
      setPeerState(peerNodeKey, { state: tryWebRTC ? "connecting" : "derp" });

      sendCtrl({
        type: "open",
        webrtc: tryWebRTC,
      });

      if (tryWebRTC) {
        await new Promise((resolve) => {
          let settled = false;
          const finish = (state) => {
            if (settled) return;
            settled = true;
            clearTimeout(waitTimer);
            if (!stream.closed && !stream.usingDC && state) {
              // Lock this stream to DERP so late WebRTC open can't reorder chunks.
              try { stream.dc?.close(); } catch {}
              try { stream.pc?.close(); } catch {}
              stream.dc = null;
              stream.pc = null;
              setPeerState(peerNodeKey, { state });
            }
            resolve();
          };
          const waitTimer = setTimeout(() => finish("derp"), WEBRTC_WAIT_MS);

          answerDeclined = () => finish("derp");
          if (!sessions.has(sid)) { finish("derp"); return; }

          const pc = new RTCPeerConnection(makeIceConfig());
          stream.pc = pc;
          const dc = pc.createDataChannel("catdrop", { ordered: true });
          stream.attachDataChannel(dc, () => {
            startStatsLoop(stream, pc);
            finish();
          });

          pc.onicecandidate = (event) => {
            if (!event.candidate || stream.closed) return;
            try {
              sendCtrl({
                type: "ice",
                candidate: event.candidate.toJSON(),
              });
            } catch {}
          };
          watchPeerConnection(
            stream,
            pc,
            peerNodeKey,
            () => finish("derp"),
            () => triggerIceRestart(session)
          );

          session.onAnswerDeclined = answerDeclined;
          session.onAnswer = async (sdp) => {
            try {
              await pc.setRemoteDescription(sdp);
              for (const c of pendingCandidates) {
                await pc.addIceCandidate(c).catch(() => {});
              }
              pendingCandidates.length = 0;
            } catch {
              finish("derp");
            }
          };
          session.onRestartAnswer = async (sdp) => {
            try {
              if (stream.pc === pc && stream.usingDC) {
                await pc.setRemoteDescription(sdp);
              }
            } catch {
              stream.fallbackToDerp(true);
            }
          };
          session.onIce = async (candidate) => {
            if (pc.remoteDescription) {
              await pc.addIceCandidate(candidate).catch(() => {});
            } else {
              pendingCandidates.push(candidate);
            }
          };

          pc.createOffer()
            .then((offer) => pc.setLocalDescription(offer))
            .then(() => {
              if (stream.closed) { finish(); return; }
              sendCtrl({
                type: "offer",
                sdp: pc.localDescription.toJSON(),
              });
            })
            .catch(() => finish("derp"));
        });
      }

      return stream;
    },

    close() {
      closed = true;
      pakeSeq += 1;
      if (typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", onResumeNudge);
      }
      if (typeof window !== "undefined") {
        window.removeEventListener("online", onResumeNudge);
      }
      for (const s of Array.from(sessions.values())) {
        try { void s.stream.close(); } catch {}
      }
      sessions.clear();
      try { listenDerp?.close(); } catch {}
      listenDerp = null;
      try { pakeDerp?.close(); } catch {}
      pakeDerp = null;
      pakePending.clear();
      pakeCiphers.clear();
      for (const client of dialClients.values()) {
        try { client.close(); } catch {}
      }
      dialClients.clear();
      peers.clear();
      emitTransport();
    },
  };

  function onResumeNudge() {
    if (closed) return;
    if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
    for (const s of sessions.values()) {
      if (s.stream.closed) continue;
      if (s.stream.dcLostPending) {
        try { s.sendCtrl({ type: "dc-lost" }); } catch {}
      } else if (s.stream.usingDC && s.stream.pc && s.stream.pc.connectionState !== "connected") {
        triggerIceRestart(s);
      }
    }
  }
}
