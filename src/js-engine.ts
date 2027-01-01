// Pure-JS browser-to-browser transport for CatDrop (Effect v4 + TypeScript).
// Uses Tailscale's public DERP WebSocket relays for E2E-encrypted signaling
// and relay fallback, with native browser WebRTC DataChannels for direct P2P.

import { Effect, Fiber } from "effect";
import {
  cpaceRespondReceiver,
  cpaceStartSender,
  derivePairingRendezvous,
  generatePairingCode,
  isPairingCode,
  normalizePairingCode,
  type CPaceReceiverState,
} from "./cpace";
import {
  concatBytes,
  dec,
  deriveStreamKey,
  encodeAddress,
  GCM_PKT_TAG,
  getNacl,
  isJsAddress,
  parseAddress,
  PeerCipher,
  toHex,
} from "./crypto";
import {
  DERP_CONNECT_TIMEOUT_MS,
  DerpClient,
  derpNodeUrl,
  fetchDerpMapEffect,
} from "./derp";
import {
  DERP_WINDOW,
  DERP_WINDOW_MAX,
  encodeCtrl,
  encodeData,
  PKT_CTRL,
  PKT_DATA,
  PKT_PAKE_CONFIRM,
  PKT_PAKE_ERR,
  PKT_PAKE_INIT,
  PKT_PAKE_OK,
  PKT_PAKE_RESP,
  SID_LEN,
  StreamConn,
} from "./stream";
import {
  EngineError,
  PairingError,
  type AddressDescription,
  type DerpMap,
  type DerpRegion,
  type EngineCallbacks,
  type KeyPair,
  type ListenerInfo,
  type PeerTransportInfo,
  type TransportEngine,
} from "./types";

export { isJsAddress, isPairingCode, normalizePairingCode };

const PAKE_TIMEOUT_MS = 12_000;
const PAKE_MAX_FAILURES = 3;
const DERP_TX_LANES = 7;
const DERP_LANE_TIMEOUT_MS = 3500;
const WEBRTC_WAIT_MS = 6500;
const ICE_RESTART_GRACE_MS = 8000;
const PEER_GONE_GRACE_MS = 25_000;
const FASTEST_REGION_KEY = "telepathy:fastestRegion";

const sharedDerpMaps = new Map<string, Promise<DerpMap>>();

export function primeDerpMap(url: string, promise: Promise<DerpMap | null>): void {
  if (sharedDerpMaps.has(url)) return;
  const p = promise.then((m) => {
    if (!m) {
      sharedDerpMaps.delete(url);
      throw new Error("Could not load DERP map");
    }
    return m;
  });
  p.catch(() => {
    if (sharedDerpMaps.get(url) === p) sharedDerpMaps.delete(url);
  });
  sharedDerpMaps.set(url, p);
}

function readCachedRegionId(): number | undefined {
  try {
    const raw = globalThis.localStorage?.getItem(FASTEST_REGION_KEY);
    if (!raw) return undefined;
    const n = Number(raw);
    return Number.isInteger(n) && n > 0 ? n : undefined;
  } catch {
    return undefined;
  }
}

function saveCachedRegionId(regionId: number): void {
  try {
    globalThis.localStorage?.setItem(FASTEST_REGION_KEY, String(regionId));
  } catch {}
}

const DEFAULT_ICE_SERVERS: RTCIceServer[] = [
  { urls: "stun:stun.l.google.com:19302" },
  { urls: "stun:stun.cloudflare.com:3478" },
];

type TxLaneState = "idle" | "starting" | "negotiating" | "active";

interface TxLanes {
  clients: DerpClient[];
  state: TxLaneState;
  gcm: boolean;
  rr: number;
  lastOfferAt: number;
  offeredGcm: boolean;
}

interface CipherEntry {
  cipher: PeerCipher;
  peerPub: Uint8Array;
}

interface PakePendingEntry {
  resp: CPaceReceiverState;
  peerPub: Uint8Array;
  createdAt: number;
}

interface SessionRecord {
  stream: StreamConn;
  cipher: PeerCipher;
  peerPub: Uint8Array;
  pendingCandidates: RTCIceCandidateInit[];
  isDialer: boolean;
  useListenDerp?: boolean;
  isPake?: boolean;
  pakeSeq?: number;
  dialRegionId?: number;
  sendCtrl: (ctrl: Record<string, unknown>) => void;
  txLanes: TxLanes;
  onAnswerDeclined?: (() => void) | null;
  onAnswer?: ((sdp: RTCSessionDescriptionInit) => Promise<void>) | null;
  notifyReady?: (() => void) | null;
  onRestartAnswer?: ((sdp: RTCSessionDescriptionInit) => Promise<void>) | null;
  onIce?: ((candidate: RTCIceCandidateInit) => Promise<void>) | null;
}

interface DialDerpClient extends DerpClient {
  packetHandlers: Map<string, (pkt: Uint8Array) => void>;
  ciphers: Map<string, PeerCipher>;
  pairedCodes: Map<string, { targetPub: Uint8Array; cipher: PeerCipher }>;
  pakeWaiters: Map<string, (bytes: Uint8Array) => void>;
}

async function readPeerStats(pc: RTCPeerConnection, peerNodeKey: string): Promise<PeerTransportInfo | null> {
  if (!pc || typeof pc.getStats !== "function") return null;
  try {
    const report = await pc.getStats();
    let selectedPair: Record<string, unknown> | null = null;
    const candidates = new Map<string, Record<string, unknown>>();
    for (const stat of report.values()) {
      const s = stat as Record<string, unknown>;
      if (s.type === "local-candidate" || s.type === "remote-candidate") {
        candidates.set(String(s.id), s);
      } else if (
        s.type === "candidate-pair" &&
        (s.nominated || s.selected || s.state === "succeeded")
      ) {
        if (!selectedPair || s.selected || (s.nominated && !selectedPair.selected)) {
          selectedPair = s;
        }
      }
    }
    if (!selectedPair) return null;
    const local = candidates.get(String(selectedPair.localCandidateId));
    const remote = candidates.get(String(selectedPair.remoteCandidateId));
    const isRelay = local?.candidateType === "relay" || remote?.candidateType === "relay";
    return {
      peerNodeKey,
      state: isRelay ? "webrtc-relay" : "direct",
      candidateProtocol: String(local?.protocol || remote?.protocol || ""),
      localCandidateType: String(local?.candidateType || ""),
      remoteCandidateType: String(remote?.candidateType || ""),
      rttMS:
        typeof selectedPair.currentRoundTripTime === "number"
          ? selectedPair.currentRoundTripTime * 1000
          : undefined,
    };
  } catch {
    return null;
  }
}

export async function createJsEngine(callbacks: EngineCallbacks = {}): Promise<TransportEngine> {
  const { onConnection, onTransportChange, onPairingCodeChange } = callbacks;
  const nacl = getNacl();

  let webRTCEnabled = true;
  let closed = false;
  let derpMapCache: DerpMap | null = null;
  let savedDerpMapURL: string | null = null;

  const listenKeyPair = nacl.box.keyPair();
  const listenKeyHex = toHex(listenKeyPair.publicKey);
  const listenPsk = nacl.randomBytes(32);
  let listenRegion: DerpRegion | null = null;
  let listenDerp: DerpClient | null = null;
  let listenAddress = "";

  // Allow outgoing same-region dials to reuse the already-open listenDerp socket (saves ~600ms).
  const listenDialPacketHandlers = new Map<string, (pkt: Uint8Array) => void>();
  const listenDialCiphers = new Map<string, PeerCipher>();
  const listenDialPairedCodes = new Map<string, { targetPub: Uint8Array; cipher: PeerCipher }>();
  const listenDialPakeWaiters = new Map<string, (bytes: Uint8Array) => void>();
  const listenDialClient = {
    keyPair: listenKeyPair,
    get url() {
      return listenDerp?.url || "";
    },
    get ready() {
      return Boolean(listenDerp?.ready);
    },
    get closed() {
      return !listenDerp || listenDerp.closed;
    },
    sendPacket(destPub: Uint8Array, payload: Uint8Array) {
      if (!listenDerp?.ready || listenDerp.closed) throw new Error("DERP relay is not connected");
      listenDerp.sendPacket(destPub, payload);
    },
    close() {
      // Never close listenDerp from a dialer path.
    },
    packetHandlers: listenDialPacketHandlers,
    ciphers: listenDialCiphers,
    pairedCodes: listenDialPairedCodes,
    pakeWaiters: listenDialPakeWaiters,
  } as unknown as DialDerpClient;

  // Separate DERP rendezvous socket for CPace short-code pairing.
  let pairingCode = "";
  let pakeDerp: DerpClient | null = null;
  let pakeKeyPair: KeyPair | null = null;
  let pakeFailures = 0;
  let pakeSeq = 0;
  const pakePending = new Map<string, PakePendingEntry>();
  const pakeCiphers = new Map<string, CipherEntry>();

  const peers = new Map<string, PeerTransportInfo>();
  const sessions = new Map<string, SessionRecord>();
  const peerCiphers = new Map<string, CipherEntry>();
  const laneAliases = new Map<string, string>();
  const dialClients = new Map<number, DialDerpClient>();
  const reconnectFibers = new Map<string, Fiber.Fiber<void, never>>();

  function cancelReconnect(key: string): void {
    const fiber = reconnectFibers.get(key);
    if (!fiber) return;
    reconnectFibers.delete(key);
    Effect.runFork(Fiber.interrupt(fiber));
  }

  function cancelAllReconnects(): void {
    for (const key of Array.from(reconnectFibers.keys())) {
      cancelReconnect(key);
    }
  }

  function scheduleReconnect(key: string, delayMs: number, task: () => Promise<void>): void {
    if (closed) return;
    cancelReconnect(key);
    let self: Fiber.Fiber<void, never> | null = null;
    const eff = Effect.sleep(delayMs).pipe(
      Effect.flatMap(() => {
        if (self && reconnectFibers.get(key) === self) {
          reconnectFibers.delete(key);
        }
        return closed ? Effect.void : Effect.promise(() => task().catch(() => {}));
      }),
      Effect.ensuring(
        Effect.sync(() => {
          if (self && reconnectFibers.get(key) === self) {
            reconnectFibers.delete(key);
          }
        }),
      ),
    );
    self = Effect.runFork(eff);
    reconnectFibers.set(key, self);
  }

  const onResumeNudge = () => {
    if (closed) return;
    if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
    for (const s of sessions.values()) {
      if (s.stream.closed) continue;
      if (s.stream.usingDC && s.stream.pc && s.stream.pc.connectionState !== "connected") {
        triggerIceRestart(s);
      }
    }
  };

  if (typeof document !== "undefined") {
    document.addEventListener("visibilitychange", onResumeNudge);
  }
  if (typeof window !== "undefined") {
    window.addEventListener("online", onResumeNudge);
  }

  function makeTxLanes(): TxLanes {
    return { clients: [], state: "idle", gcm: false, rr: 0, lastOfferAt: 0, offeredGcm: false };
  }

  function closeTxLanes(txLanes: TxLanes | null | undefined): void {
    if (!txLanes) return;
    txLanes.state = "idle";
    txLanes.gcm = false;
    txLanes.lastOfferAt = 0;
    txLanes.offeredGcm = false;
    for (const c of txLanes.clients) {
      try {
        c.close();
      } catch {}
    }
    txLanes.clients.length = 0;
  }

  function getTxWindow(txLanes: TxLanes | null | undefined): number {
    if (txLanes?.state !== "active") return DERP_WINDOW;
    let readyCount = 1; // primary socket
    for (const c of txLanes.clients) {
      if (c.ready && !c.closed) readyCount += 1;
    }
    return Math.min(DERP_WINDOW_MAX, DERP_WINDOW + (readyCount - 1) * 12);
  }

  function pickTxClient(primary: DerpClient | null | undefined, txLanes: TxLanes): DerpClient | null | undefined {
    if (txLanes?.state !== "active" || !txLanes.clients.length) return primary;
    const pool: DerpClient[] = [];
    if (primary?.ready && !primary.closed) pool.push(primary);
    for (const c of txLanes.clients) {
      if (c.ready && !c.closed) pool.push(c);
    }
    if (!pool.length) return primary;
    if (pool.length === 1) return pool[0];
    const start = txLanes.rr++ % pool.length;
    let best = pool[start];
    let bestBuf = best.ws?.bufferedAmount ?? 0;
    for (let i = 1; i < pool.length; i += 1) {
      const cand = pool[(start + i) % pool.length];
      const buf = cand.ws?.bufferedAmount ?? 0;
      if (buf < bestBuf) {
        best = cand;
        bestBuf = buf;
      }
    }
    return best;
  }

  function ensureTxLanes(session: SessionRecord, getUrl: () => string | null): void {
    const txLanes = session.txLanes;
    if (!txLanes || txLanes.state === "starting") return;
    // Prune dead lanes so a network switch doesn't permanently degrade throughput to 1 socket.
    for (let i = txLanes.clients.length - 1; i >= 0; i -= 1) {
      const c = txLanes.clients[i];
      if (!c || c.closed || !c.ready) {
        try {
          c?.close();
        } catch {}
        txLanes.clients.splice(i, 1);
      }
    }
    if (txLanes.clients.length > 0) {
      // Retry fire-and-forget derp-lanes offer if the ack was dropped on a lossy relay.
      if (txLanes.state === "negotiating" && performance.now() - txLanes.lastOfferAt > 2000) {
        txLanes.lastOfferAt = performance.now();
        const keys = txLanes.clients.map((c) => toHex(c.keyPair.publicKey));
        try {
          session.sendCtrl({ type: "derp-lanes", keys, gcm: txLanes.offeredGcm });
        } catch {}
      }
      return;
    }
    if (closed || session.stream.closed || session.stream.usingDC) return;
    const url = getUrl();
    if (!url) return;
    txLanes.state = "starting";

    const laneEffects = Array.from({ length: DERP_TX_LANES }, () =>
      Effect.gen(function* () {
        const lane = new DerpClient(url, nacl.box.keyPair(), {});
        const ok = yield* lane.connectEffect(DERP_LANE_TIMEOUT_MS).pipe(
          Effect.as(lane),
          Effect.catch(() => {
            try {
              lane.close();
            } catch {}
            return Effect.succeed(null);
          }),
        );
        return ok;
      }),
    );

    const startup = Effect.all(
      [Effect.promise(() => session.cipher.initGcm()), Effect.all(laneEffects, { concurrency: "unbounded" })],
      { concurrency: "unbounded" },
    );

    void Effect.runPromise(startup).then(([gcmOk, results]) => {
      const alive = results.filter((c): c is DerpClient => c !== null);
      if (closed || session.stream.closed || session.stream.usingDC) {
        txLanes.state = "idle";
        for (const c of alive) {
          try {
            c.close();
          } catch {}
        }
        return;
      }
      if (!alive.length) {
        txLanes.state = "idle";
        return;
      }
      txLanes.clients.push(...alive);
      txLanes.state = "negotiating";
      txLanes.gcm = false;
      txLanes.offeredGcm = Boolean(gcmOk);
      txLanes.lastOfferAt = performance.now();
      const keys = alive.map((c) => toHex(c.keyPair.publicKey));
      try {
        session.sendCtrl({ type: "derp-lanes", keys, gcm: txLanes.offeredGcm });
      } catch {}
    });
  }

  function registerLaneAliases(primaryHex: string, keys: unknown): void {
    if (!Array.isArray(keys)) return;
    const max = Math.min(keys.length, 12);
    for (let i = 0; i < max; i += 1) {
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

  function removeLaneAliasesFor(primaryHex: string, closingSid: string | null = null): void {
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

  function emitTransport(): void {
    onTransportChange?.(Array.from(peers.values()));
  }

  function getSessionRelay(s: SessionRecord): DerpClient | null {
    if (s.isDialer) {
      if (s.useListenDerp) return listenDerp;
      return s.dialRegionId !== undefined ? dialClients.get(s.dialRegionId) || null : null;
    }
    if (s.isPake) return s.pakeSeq === pakeSeq ? pakeDerp : null;
    return listenDerp;
  }

  function isSessionRelayReady(s: SessionRecord): boolean {
    return Boolean(getSessionRelay(s)?.ready);
  }

  function reconcilePeerState(peerNodeKey: string): void {
    let anyOpen = false;
    let anyDc = false;
    let anyNegotiating = false;
    let anyReady = false;
    for (const s of sessions.values()) {
      if (s.stream.closed || s.stream.peerNodeKey !== peerNodeKey) continue;
      anyOpen = true;
      if (s.stream.usingDC) anyDc = true;
      else if (s.stream.pc || s.stream.dc || s.notifyReady || s.onAnswerDeclined) anyNegotiating = true;
      if (isSessionRelayReady(s)) anyReady = true;
    }
    if (!anyOpen) {
      peers.delete(peerNodeKey);
      emitTransport();
      return;
    }
    if (anyDc) return;
    if (!anyReady) {
      const cur = peers.get(peerNodeKey);
      if (cur?.state !== "connecting" || cur.detail !== "reconnecting relay") {
        setPeerState(peerNodeKey, { state: "connecting", detail: "reconnecting relay" });
      }
      return;
    }
    if (anyNegotiating) {
      const cur = peers.get(peerNodeKey);
      if (cur?.state !== "connecting" || cur.detail) {
        setPeerState(peerNodeKey, { state: "connecting" });
      }
      return;
    }
    if (peers.get(peerNodeKey)?.state !== "derp") {
      setPeerState(peerNodeKey, { state: "derp" });
    }
  }

  function setPeerState(peerNodeKey: string, next: Omit<PeerTransportInfo, "peerNodeKey"> | null): void {
    if (!next) peers.delete(peerNodeKey);
    else peers.set(peerNodeKey, { ...next, peerNodeKey });
    emitTransport();
  }

  function removePeerIfIdle(peerNodeKey: string): void {
    reconcilePeerState(peerNodeKey);
  }

  function startStatsLoop(stream: StreamConn, pc: RTCPeerConnection): void {
    const update = async () => {
      if (stream.closed || !stream.usingDC) return;
      if (pc.connectionState && pc.connectionState !== "connected") return;
      const stats = await readPeerStats(pc, stream.peerNodeKey);
      if (stats && !stream.closed && stream.usingDC && (!pc.connectionState || pc.connectionState === "connected")) {
        setPeerState(stream.peerNodeKey, stats);
      }
    };
    void update();
    stream.statsTimer = setInterval(() => {
      void update();
    }, 2500);
  }

  // Attempt ICE restart on brief WebRTC drops and fall back cleanly to DERP instead of killing the session.
  function watchPeerConnection(
    stream: StreamConn,
    pc: RTCPeerConnection,
    peerNodeKey: string,
    onPreOpenFail?: () => void,
    onRestart?: () => void,
  ): void {
    let graceTimer: ReturnType<typeof setTimeout> | null = null;
    let triedRestart = false;
    const clearGrace = () => {
      if (graceTimer) {
        clearTimeout(graceTimer);
        graceTimer = null;
      }
    };
    const startGrace = () => {
      if (graceTimer) return;
      graceTimer = setTimeout(() => {
        graceTimer = null;
        if (!stream.closed && stream.usingDC && stream.pc === pc && pc.connectionState !== "connected") {
          stream.fallbackToDerp(true);
        }
      }, ICE_RESTART_GRACE_MS);
    };
    pc.onconnectionstatechange = () => {
      if (stream.closed || stream.pc !== pc) {
        clearGrace();
        return;
      }
      const st = pc.connectionState;
      if (!stream.usingDC) {
        if (st === "failed" || st === "closed") onPreOpenFail?.();
        return;
      }
      if (st === "connected") {
        clearGrace();
        triedRestart = false;
        stream.setDcRestarting(false);
        void readPeerStats(pc, peerNodeKey).then((stats) => {
          if (stats && !stream.closed && stream.usingDC && stream.pc === pc) {
            setPeerState(peerNodeKey, stats);
          }
        });
      } else if (st === "disconnected") {
        setPeerState(peerNodeKey, { state: "connecting" });
        onRestart?.();
        startGrace();
      } else if (st === "failed") {
        if (onRestart && !triedRestart) {
          triedRestart = true;
          setPeerState(peerNodeKey, { state: "connecting" });
          onRestart();
          startGrace();
        } else {
          clearGrace();
          stream.fallbackToDerp(true);
        }
      } else if (st === "closed") {
        clearGrace();
        stream.fallbackToDerp(true);
      }
    };
  }

  function triggerIceRestart(session: SessionRecord): void {
    if (!session || session.stream.closed || !session.stream.usingDC || !webRTCEnabled) return;
    const { stream } = session;
    const pc = stream.pc;
    if (!pc || stream.dcRestarting) return;
    stream.setDcRestarting(true);
    setPeerState(stream.peerNodeKey, { state: "connecting" });
    if (session.isDialer) {
      pc.createOffer({ iceRestart: true })
        .then((offer) => pc.setLocalDescription(offer))
        .then(() => {
          if (stream.closed || !stream.usingDC || stream.pc !== pc || !pc.localDescription) return;
          session.sendCtrl({ type: "offer", restart: true, sdp: pc.localDescription.toJSON() });
        })
        .catch(() => {
          stream.setDcRestarting(false);
          stream.fallbackToDerp(true);
        });
    } else {
      try {
        session.sendCtrl({ type: "ice-restart-req" });
      } catch {
        stream.setDcRestarting(false);
      }
    }
  }

  function schedulePeerGoneFail(stream: StreamConn, message: string): void {
    if (stream.closed || stream.remoteFin || stream.peerGoneTimer) return;
    stream.peerGoneTimer = setTimeout(() => {
      stream.peerGoneTimer = null;
      if (!stream.closed && !stream.usingDC && !stream.remoteFin) {
        stream.fail(new Error(message));
      }
    }, PEER_GONE_GRACE_MS);
  }

  function getServerCipherForPeer(senderPub: Uint8Array): PeerCipher {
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

  function sendEncrypted(derp: DerpClient, destPub: Uint8Array, cipher: PeerCipher, plaintext: Uint8Array): void {
    derp.sendPacket(destPub, cipher.seal(plaintext));
  }

  function sendEncryptedData(
    derp: DerpClient,
    destPub: Uint8Array,
    cipher: PeerCipher,
    plaintext: Uint8Array,
    txLanes: TxLanes,
    fallbackDerp: DerpClient | null = null,
  ): void {
    if (txLanes?.state === "active" && txLanes?.gcm && cipher.gcmSendKey) {
      void cipher
        .sealGcm(plaintext)
        .then((sealed) => {
          if (!sealed || closed) return;
          const target = derp?.ready && !derp.closed ? derp : fallbackDerp;
          if (target?.ready && !target.closed) {
            try {
              target.sendPacket(destPub, sealed);
            } catch {}
          }
        })
        .catch(() => {});
      return;
    }
    derp.sendPacket(destPub, cipher.seal(plaintext));
  }

  function makeIceConfig(): RTCConfiguration {
    return { iceServers: DEFAULT_ICE_SERVERS };
  }

  function setupReceiverIce(
    stream: StreamConn,
    pc: RTCPeerConnection,
    sendCtrl: (ctrl: Record<string, unknown>) => void,
    onReady?: () => void,
  ): void {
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
      if (stream.closed || stream.pc !== pc) return;
      stream.attachDataChannel(event.channel, () => {
        startStatsLoop(stream, pc);
        onReady?.();
      });
    };
  }

  async function handleIncomingPacket(
    srcPub: Uint8Array,
    ciphertext: Uint8Array,
    derp: DerpClient | null = listenDerp,
    cipherMap: Map<string, CipherEntry> = peerCiphers,
    isPake = false,
  ): Promise<void> {
    const rawSrcHex = toHex(srcPub);
    const primaryHex = laneAliases.get(rawSrcHex) || rawSrcHex;
    let cipher: PeerCipher | null = null;
    if (isPake) {
      if (
        primaryHex === rawSrcHex &&
        ciphertext.length >= 1 + SID_LEN &&
        (ciphertext[0] === PKT_PAKE_INIT || ciphertext[0] === PKT_PAKE_CONFIRM)
      ) {
        if (derp) await handlePakeServerPacket(derp, srcPub, ciphertext);
        return;
      }
      cipher = cipherMap.get(primaryHex)?.cipher || null;
      if (!cipher) return;
    } else {
      if (
        ciphertext.length >= 1 + SID_LEN &&
        (ciphertext[0] === PKT_PAKE_RESP || ciphertext[0] === PKT_PAKE_OK || ciphertext[0] === PKT_PAKE_ERR)
      ) {
        const waiter = listenDialPakeWaiters.get(toHex(ciphertext.subarray(1, 1 + SID_LEN)));
        if (waiter) {
          waiter(ciphertext);
          return;
        }
      }
      const dialCipher = listenDialCiphers.get(primaryHex);
      if (dialCipher) {
        const dialPlain =
          ciphertext[0] === GCM_PKT_TAG ? await dialCipher.openAsync(ciphertext) : dialCipher.open(ciphertext);
        if (dialPlain && dialPlain.length >= 1 + SID_LEN) {
          const pktSid = toHex(dialPlain.subarray(1, 1 + SID_LEN));
          const ds = sessions.get(pktSid);
          if (ds?.isDialer && ds.useListenDerp) {
            await handleDecryptedDialerPacket(ds, dialPlain);
            return;
          }
        }
      }
      cipher = cipherMap.get(primaryHex)?.cipher || getServerCipherForPeer(srcPub);
    }
    const plain = ciphertext[0] === GCM_PKT_TAG ? await cipher.openAsync(ciphertext) : cipher.open(ciphertext);
    if (!plain || plain.length < 1 + SID_LEN) return;
    const kind = plain[0];
    const sidBytes = plain.slice(1, 1 + SID_LEN);
    const sid = toHex(sidBytes);
    const body = plain.subarray(1 + SID_LEN);
    const peerNodeKey = `js:${primaryHex}`;

    if (kind === PKT_DATA) {
      const session = sessions.get(sid);
      if (session) {
        session.stream.clearPeerGoneTimer();
        const hadPending = Boolean(session.stream.pc || session.stream.dc || session.notifyReady);
        if (!session.stream.usingDC && hadPending) {
          session.stream.fallbackToDerp(false);
        }
        session.notifyReady?.();
        if (!session.stream.usingDC && hadPending) {
          reconcilePeerState(peerNodeKey);
        }
        session.stream.pushDerpData(body);
      }
      return;
    }
    if (kind !== PKT_CTRL) return;

    let msg: Record<string, unknown>;
    try {
      msg = JSON.parse(dec.decode(body)) as Record<string, unknown>;
    } catch {
      return;
    }
    if (!msg || typeof msg !== "object") return;

    if (msg.type === "open") {
      if (sessions.has(sid)) return;
      const peerPub = srcPub.slice();
      const txLanes = makeTxLanes();
      const sessionPakeSeq = isPake ? pakeSeq : undefined;
      const activeRelay = () => (isPake ? (sessionPakeSeq === pakeSeq ? pakeDerp : null) : listenDerp);
      let sessionObj: SessionRecord | null = null;
      const sendCtrl = (ctrl: Record<string, unknown>) => {
        const active = activeRelay();
        if (active?.ready) sendEncrypted(active, peerPub, cipher!, encodeCtrl(sidBytes, ctrl));
      };
      const sendData = (seq: number, chunk: Uint8Array) => {
        const primary = activeRelay();
        const active = pickTxClient(primary, txLanes);
        if (active?.ready) {
          sendEncryptedData(active, peerPub, cipher!, encodeData(sidBytes, seq, chunk), txLanes, primary);
        }
      };
      let readyTimer: ReturnType<typeof setTimeout> | null = null;
      const stream = new StreamConn({
        idBytes: sidBytes,
        peerNodeKey,
        onCtrl: sendCtrl,
        onData: sendData,
        getDerpWindow: () => getTxWindow(txLanes),
        onEnsureDerpLanes: () => {
          if (sessionObj) ensureTxLanes(sessionObj, () => activeRelay()?.url || null);
        },
        onClose: () => {
          if (readyTimer) {
            clearTimeout(readyTimer);
            readyTimer = null;
          }
          closeTxLanes(txLanes);
          sessions.delete(sid);
          removeLaneAliasesFor(primaryHex, sid);
          removePeerIfIdle(peerNodeKey);
        },
      });
      let notified = false;
      const notifyReady = () => {
        if (notified || stream.closed) return;
        notified = true;
        if (readyTimer) {
          clearTimeout(readyTimer);
          readyTimer = null;
        }
        if (sessionObj) sessionObj.notifyReady = null;
        onConnection?.(stream);
      };
      sessionObj = {
        stream,
        cipher,
        peerPub,
        pendingCandidates: [],
        isDialer: false,
        isPake,
        pakeSeq: sessionPakeSeq,
        sendCtrl,
        txLanes,
        notifyReady,
      };
      sessions.set(sid, sessionObj);
      const tryingWebRTC = Boolean(msg.webrtc && webRTCEnabled);
      reconcilePeerState(peerNodeKey);
      // Eagerly initialize AES-256-GCM (15x faster than pure-JS NaCl), and pre-warm
      // DERP TX lanes immediately when WebRTC isn't being attempted.
      void cipher.initGcm();
      if (!tryingWebRTC) {
        ensureTxLanes(sessionObj, () => activeRelay()?.url || null);
        notifyReady();
        reconcilePeerState(peerNodeKey);
      } else {
        readyTimer = setTimeout(() => {
          if (!stream.closed && !stream.usingDC) {
            stream.fallbackToDerp(false);
            if (sessionObj) ensureTxLanes(sessionObj, () => activeRelay()?.url || null);
          }
          notifyReady();
          reconcilePeerState(peerNodeKey);
        }, WEBRTC_WAIT_MS + 1500);
      }
      return;
    }

    const session = sessions.get(sid);
    if (!session) return;
    const { stream } = session;
    stream.clearPeerGoneTimer();

    if (msg.type === "derp-lanes") {
      // Peer locked onto DERP (e.g. WebRTC wait timed out) — sync listener UI & warm our TX lanes too.
      const hadPending = Boolean(stream.pc || stream.dc || session.notifyReady);
      if (!stream.usingDC && hadPending) {
        if (stream.pc || stream.dc) stream.fallbackToDerp(false);
      }
      ensureTxLanes(session, () => getSessionRelay(session)?.url || null);
      session.notifyReady?.();
      if (!stream.usingDC && hadPending) reconcilePeerState(peerNodeKey);
      registerLaneAliases(primaryHex, msg.keys);
      const gcmOk = msg.gcm ? await session.cipher.initGcm() : false;
      try {
        session.sendCtrl({ type: "derp-lanes-ack", gcm: Boolean(gcmOk) });
      } catch {}
      return;
    }
    if (msg.type === "derp-lanes-ack") {
      session.txLanes.gcm = Boolean(msg.gcm && session.cipher.gcmSendKey);
      session.txLanes.state = "active";
      stream.wakeDerpWindowWaiters();
      return;
    }

    if (msg.type === "offer") {
      const sdp = msg.sdp as RTCSessionDescriptionInit;
      if (msg.restart && stream.pc && stream.usingDC) {
        if (!webRTCEnabled) {
          stream.fallbackToDerp(true);
          return;
        }
        try {
          const pc = stream.pc;
          stream.setDcRestarting(true);
          await pc.setRemoteDescription(sdp);
          const answer = await pc.createAnswer();
          await pc.setLocalDescription(answer);
          if (pc.localDescription) {
            session.sendCtrl({
              type: "answer",
              restart: true,
              sdp: pc.localDescription.toJSON(),
            });
          }
        } catch {
          stream.fallbackToDerp(true);
        }
        return;
      }
      if (!webRTCEnabled || typeof RTCPeerConnection !== "function") {
        if (stream.closed || stream.usingDC) return;
        stream.fallbackToDerp(false);
        try {
          session.sendCtrl({ type: "answer-declined" });
        } catch {}
        ensureTxLanes(session, () => getSessionRelay(session)?.url || null);
        session.notifyReady?.();
        reconcilePeerState(peerNodeKey);
        return;
      }
      if (stream.closed || stream.usingDC || stream.pc || !session.notifyReady) return;
      let pc: RTCPeerConnection | null = null;
      try {
        pc = new RTCPeerConnection(makeIceConfig());
        stream.pc = pc;
        const curPc = pc;
        setupReceiverIce(stream, curPc, session.sendCtrl, () => session.notifyReady?.());
        watchPeerConnection(
          stream,
          curPc,
          peerNodeKey,
          () => {
            if (!stream.closed && !stream.usingDC && stream.pc === curPc) {
              stream.fallbackToDerp(false);
              ensureTxLanes(session, () => getSessionRelay(session)?.url || null);
              session.notifyReady?.();
              reconcilePeerState(peerNodeKey);
            }
          },
          () => triggerIceRestart(session),
        );
        await curPc.setRemoteDescription(sdp);
        if (stream.closed || stream.pc !== curPc) return;
        for (const c of session.pendingCandidates) {
          await curPc.addIceCandidate(c).catch(() => {});
        }
        session.pendingCandidates = [];
        const answer = await curPc.createAnswer();
        await curPc.setLocalDescription(answer);
        if (stream.closed || stream.pc !== curPc) return;
        if (curPc.localDescription) {
          session.sendCtrl({
            type: "answer",
            sdp: curPc.localDescription.toJSON(),
          });
        }
      } catch {
        if (stream.closed || (pc && stream.pc !== pc)) return;
        if (!stream.usingDC) {
          stream.fallbackToDerp(false);
          try {
            session.sendCtrl({ type: "answer-declined" });
          } catch {}
          ensureTxLanes(session, () => getSessionRelay(session)?.url || null);
          session.notifyReady?.();
          reconcilePeerState(peerNodeKey);
        }
      }
      return;
    }

    if (msg.type === "ice" && msg.candidate) {
      const candidate = msg.candidate as RTCIceCandidateInit;
      if (stream.pc?.remoteDescription) {
        await stream.pc.addIceCandidate(candidate).catch(() => {});
      } else {
        session.pendingCandidates.push(candidate);
      }
      return;
    }

    stream.handleRemoteCtrl(msg);
  }

  function handlePeerGone(pubKey: Uint8Array): void {
    const rawHex = toHex(pubKey);
    if (laneAliases.has(rawHex)) return;
    const peerNodeKey = `js:${rawHex}`;
    for (const s of sessions.values()) {
      if (s.stream.peerNodeKey !== peerNodeKey || s.stream.remoteFin || s.stream.closed) continue;
      if (!s.stream.usingDC) {
        schedulePeerGoneFail(s.stream, "Connection lost.");
      } else {
        s.stream.markPeerDerpGone();
      }
    }
  }

  function sortedRegionIds(map: DerpMap | null): number[] {
    return Object.keys(map?.Regions || {})
      .map(Number)
      .filter((n) => n > 0)
      .sort((a, b) => a - b);
  }

  async function handlePakeServerPacket(derp: DerpClient, srcPub: Uint8Array, bytes: Uint8Array): Promise<void> {
    const type = bytes[0];
    const sidBytes = bytes.slice(1, 1 + SID_LEN);
    const sidHex = toHex(sidBytes);
    const srcHex = toHex(srcPub);
    const key = `${srcHex}:${sidHex}`;

    if (type === PKT_PAKE_INIT) {
      if (bytes.length !== 1 + SID_LEN + 32) return;
      pakeFailures += 1;
      if (pakeFailures > PAKE_MAX_FAILURES && !closed) {
        try {
          derp.sendPacket(srcPub, concatBytes(new Uint8Array([PKT_PAKE_ERR]), sidBytes));
        } catch {}
        rotatePairingCodeInBackground();
        return;
      }
      const Ya = bytes.subarray(1 + SID_LEN, 1 + SID_LEN + 32);
      const resp = cpaceRespondReceiver(pairingCode, sidBytes, Ya);
      if (!resp) {
        try {
          derp.sendPacket(srcPub, concatBytes(new Uint8Array([PKT_PAKE_ERR]), sidBytes));
        } catch {}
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
        try {
          derp.sendPacket(srcPub, concatBytes(new Uint8Array([PKT_PAKE_ERR]), sidBytes));
        } catch {}
        if (pakeFailures >= PAKE_MAX_FAILURES && !closed) {
          rotatePairingCodeInBackground();
        }
        return;
      }
      pakeFailures = 0;
      if (!pakeKeyPair) return;
      const recvKey = deriveStreamKey(nacl, entry.resp.isk, entry.peerPub, pakeKeyPair.publicKey, "s2r");
      const sendKey = deriveStreamKey(nacl, entry.resp.isk, pakeKeyPair.publicKey, entry.peerPub, "r2s");
      pakeCiphers.set(srcHex, { cipher: new PeerCipher(sendKey, recvKey), peerPub: entry.peerPub });
      try {
        derp.sendPacket(srcPub, concatBytes(new Uint8Array([PKT_PAKE_OK]), sidBytes));
      } catch {}
    }
  }

  function rotatePairingCodeInBackground(attempt = 0, preferredRegionId?: number): Promise<void> {
    if (closed) return Promise.resolve();
    const expectedSeq = pakeSeq + 1;
    return rotatePairingCode(preferredRegionId).then(
      () => {},
      () => {
        if (closed || pakeSeq !== expectedSeq || pakeDerp) return;
        if (attempt >= 4) {
          onPairingCodeChange?.("Unavailable");
          return;
        }
        const delay = Math.min(16_000, 2000 * Math.pow(2, attempt));
        scheduleReconnect("pake", delay, () => rotatePairingCodeInBackground(attempt + 1, preferredRegionId));
      },
    );
  }

  async function ensureDerpMap(url: string): Promise<DerpMap> {
    if (derpMapCache) return derpMapCache;
    let p = sharedDerpMaps.get(url);
    if (!p) {
      p = Effect.runPromise(fetchDerpMapEffect(url));
      p.catch(() => {
        if (sharedDerpMaps.get(url) === p) sharedDerpMaps.delete(url);
      });
      sharedDerpMaps.set(url, p);
    }
    const map = await p;
    derpMapCache = map;
    return map;
  }

  async function rotatePairingCode(preferredRegionId?: number): Promise<string> {
    if (closed || !savedDerpMapURL) return pairingCode;
    const seq = ++pakeSeq;
    const prev = pakeDerp;
    pakeDerp = null;
    pairingCode = "";
    onPairingCodeChange?.("");
    pakePending.clear();
    pakeCiphers.clear();
    pakeFailures = 0;
    cancelReconnect("pake");
    notifyPakeDerpState(false);
    if (prev) {
      try {
        prev.close();
      } catch {}
    }
    const map = await ensureDerpMap(savedDerpMapURL);
    if (closed || seq !== pakeSeq) return pairingCode;
    const ids = sortedRegionIds(map);
    if (!ids.length) throw new Error("DERP map has no regions");
    const nextCode = generatePairingCode(preferredRegionId ?? listenRegion?.RegionID ?? readCachedRegionId(), ids);
    const { regionId, rxKeyPair } = derivePairingRendezvous(nextCode, ids);
    const region = map.Regions?.[String(regionId)];
    if (!region) throw new Error(`Unknown relay region ${regionId}`);
    const client = new DerpClient(derpNodeUrl(region), rxKeyPair, {
      onPacket: (src, pkt) => {
        if (seq !== pakeSeq) return;
        void handleIncomingPacket(src, pkt, client, pakeCiphers, true);
      },
      onPeerGone: handlePeerGone,
      onClose: () => {
        if (!closed && seq === pakeSeq && pakeDerp === client) {
          notifyPakeDerpState(false);
          scheduleReconnect("pake", 1500, () => reconnectPake(seq, region, rxKeyPair));
        }
      },
    });
    await client.connect();
    if (closed || seq !== pakeSeq) {
      client.close();
      return pairingCode;
    }
    if (!client.ready || client.closed) {
      client.close();
      throw new Error("Relay disconnected");
    }
    pairingCode = nextCode;
    pakeKeyPair = rxKeyPair;
    pakeDerp = client;
    onPairingCodeChange?.(pairingCode);
    return pairingCode;
  }

  async function reconnectPake(seq: number, region: DerpRegion, rxKeyPair: KeyPair): Promise<void> {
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
            notifyPakeDerpState(false);
            scheduleReconnect("pake", 2500, () => reconnectPake(seq, region, rxKeyPair));
          }
        },
      });
      await client.connect();
      if (closed || seq !== pakeSeq) {
        client.close();
        return;
      }
      if (!client.ready || client.closed) {
        client.close();
        scheduleReconnect("pake", 2500, () => reconnectPake(seq, region, rxKeyPair));
        return;
      }
      pakeDerp = client;
      notifyPakeDerpState(true);
    } catch {
      if (!closed && seq === pakeSeq) {
        scheduleReconnect("pake", 3000, () => reconnectPake(seq, region, rxKeyPair));
      }
    }
  }

  function notifyPakeDerpState(online: boolean): void {
    for (const s of sessions.values()) {
      if (s.isDialer || !s.isPake || s.stream.closed || s.stream.usingDC) continue;
      if (online && s.pakeSeq === pakeSeq) s.stream.kickDerpRetries();
      reconcilePeerState(s.stream.peerNodeKey);
    }
  }

  function notifyListenerDerpState(online: boolean): void {
    for (const s of sessions.values()) {
      const onListen = (!s.isDialer && !s.isPake) || (s.isDialer && s.useListenDerp);
      if (!onListen || s.stream.closed || s.stream.usingDC) continue;
      if (online) s.stream.kickDerpRetries();
      reconcilePeerState(s.stream.peerNodeKey);
    }
  }

  /** Race all DERP regions using Effect.raceAll — losers are interrupted and closed automatically. */
  async function connectListenDerp(derpMapURL: string): Promise<void> {
    const map = await ensureDerpMap(derpMapURL);
    const regions = Object.values(map?.Regions || {});
    if (!regions.length) throw new Error("DERP map has no regions");

    const candidates = regions.map((region) => {
      const client = new DerpClient(derpNodeUrl(region), listenKeyPair, {
        onPacket: (src, pkt) => {
          void handleIncomingPacket(src, pkt);
        },
        onPeerGone: handlePeerGone,
        onClose: () => {
          if (!closed && listenDerp === client) {
            notifyListenerDerpState(false);
            scheduleReconnect("listener", 400, () => reconnectListener(derpMapURL, region, 0));
          }
        },
      });
      return { region, client };
    });

    const raceEff = Effect.raceAll(
      candidates.map((entry) =>
        entry.client.connectEffect(DERP_CONNECT_TIMEOUT_MS).pipe(
          Effect.flatMap(() => {
            if (closed) {
              entry.client.close();
              return Effect.fail(new EngineError({ message: "Engine closed" }));
            }
            return Effect.succeed(entry);
          }),
        ),
      ),
    );

    let winner: { region: DerpRegion; client: DerpClient };
    try {
      winner = await Effect.runPromise(raceEff);
    } catch {
      for (const entry of candidates) {
        try {
          entry.client.close();
        } catch {}
      }
      throw new Error("Could not connect to any DERP relay");
    }
    for (const entry of candidates) {
      if (entry !== winner) {
        try {
          entry.client.close();
        } catch {}
      }
    }
    if (closed) {
      try {
        winner.client.close();
      } catch {}
      throw new Error("Engine closed");
    }
    cancelReconnect("listener");
    listenRegion = winner.region;
    listenDerp = winner.client;
    saveCachedRegionId(winner.region.RegionID);
    if (!winner.client.ready || winner.client.closed) {
      scheduleReconnect("listener", 400, () => reconnectListener(derpMapURL, winner.region, 0));
    }
  }

  async function reconnectListener(derpMapURL: string, preferredRegion: DerpRegion, attempt = 0): Promise<void> {
    if (closed) return;
    try {
      const client = new DerpClient(derpNodeUrl(preferredRegion), listenKeyPair, {
        onPacket: (src, pkt) => {
          void handleIncomingPacket(src, pkt);
        },
        onPeerGone: handlePeerGone,
        onClose: () => {
          if (!closed && listenDerp === client) {
            notifyListenerDerpState(false);
            scheduleReconnect("listener", 400, () => reconnectListener(derpMapURL, preferredRegion, 0));
          }
        },
      });
      await client.connect();
      if (closed) {
        client.close();
        return;
      }
      if (!client.ready || client.closed) {
        client.close();
        scheduleReconnect("listener", 400, () => reconnectListener(derpMapURL, preferredRegion, 0));
        return;
      }
      listenDerp = client;
      notifyListenerDerpState(true);
    } catch {
      if (!closed) {
        const delay = Math.min(2500, 400 * Math.pow(1.6, attempt + 1));
        scheduleReconnect("listener", delay, () => reconnectListener(derpMapURL, preferredRegion, attempt + 1));
      }
    }
  }

  async function handleDecryptedDialerPacket(session: SessionRecord, plain: Uint8Array): Promise<void> {
    const kind = plain[0];
    const body = plain.subarray(1 + SID_LEN);
    session.stream.clearPeerGoneTimer();
    if (kind === PKT_DATA) {
      const hadPending = Boolean(session.stream.pc || session.stream.dc || session.onAnswerDeclined);
      if (!session.stream.usingDC && hadPending) {
        session.stream.fallbackToDerp(false);
        if (session.dialRegionId !== undefined) {
          ensureTxLanes(session, () => getSessionRelay(session)?.url || null);
        }
        session.onAnswerDeclined?.();
        reconcilePeerState(session.stream.peerNodeKey);
      }
      session.stream.pushDerpData(body);
      return;
    }
    if (kind !== PKT_CTRL) return;
    let msg: Record<string, unknown>;
    try {
      msg = JSON.parse(dec.decode(body)) as Record<string, unknown>;
    } catch {
      return;
    }
    if (!msg || typeof msg !== "object") return;
    if (msg.type === "answer") {
      const sdp = msg.sdp as RTCSessionDescriptionInit;
      if (msg.restart && session.onRestartAnswer) void session.onRestartAnswer(sdp);
      else if (session.onAnswer) void session.onAnswer(sdp);
    } else if (msg.type === "derp-lanes") {
      // Sync dialer UI if listener already committed to DERP.
      const hadPending = Boolean(session.stream.pc || session.stream.dc || session.onAnswerDeclined);
      if (!session.stream.usingDC && hadPending) {
        if (session.stream.pc || session.stream.dc) session.stream.fallbackToDerp(false);
        session.onAnswerDeclined?.();
        reconcilePeerState(session.stream.peerNodeKey);
      }
      if (session.dialRegionId !== undefined) {
        ensureTxLanes(session, () => getSessionRelay(session)?.url || null);
      }
      const peerHex = toHex(session.peerPub);
      registerLaneAliases(peerHex, msg.keys);
      const gcmOk = msg.gcm ? await session.cipher.initGcm() : false;
      try {
        session.sendCtrl({ type: "derp-lanes-ack", gcm: Boolean(gcmOk) });
      } catch {}
    } else if (msg.type === "derp-lanes-ack") {
      session.txLanes.gcm = Boolean(msg.gcm && session.cipher.gcmSendKey);
      session.txLanes.state = "active";
      session.stream.wakeDerpWindowWaiters();
    } else if (msg.type === "ice-restart-req") {
      triggerIceRestart(session);
    } else if (msg.type === "answer-declined" && session.onAnswerDeclined) {
      session.onAnswerDeclined();
    } else if (msg.type === "ice" && msg.candidate && session.onIce) {
      void session.onIce(msg.candidate as RTCIceCandidateInit);
    } else {
      session.stream.handleRemoteCtrl(msg);
    }
  }

  async function handleDialerSessionPacket(activeCipher: PeerCipher, pkt: Uint8Array): Promise<void> {
    const plain = pkt[0] === GCM_PKT_TAG ? await activeCipher.openAsync(pkt) : activeCipher.open(pkt);
    if (!plain || plain.length < 1 + SID_LEN) return;
    const pktSid = toHex(plain.subarray(1, 1 + SID_LEN));
    const session = sessions.get(pktSid);
    if (!session) return;
    await handleDecryptedDialerPacket(session, plain);
  }

  function hasActiveSessionForRegion(regionId: number): boolean {
    for (const s of sessions.values()) {
      if (s.dialRegionId === regionId && !s.stream.closed) return true;
    }
    return false;
  }

  function notifyDialDerpState(regionId: number, online: boolean): void {
    for (const s of sessions.values()) {
      if (s.dialRegionId !== regionId || s.stream.closed || s.stream.usingDC) continue;
      if (online) s.stream.kickDerpRetries();
      reconcilePeerState(s.stream.peerNodeKey);
    }
  }

  async function reconnectDialClient(
    regionId: number,
    region: DerpRegion,
    prevClient: DialDerpClient,
    attempt = 0,
  ): Promise<void> {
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
      if (!next.ready || next.closed) return;
      notifyDialDerpState(regionId, true);
    } catch {
      if (!closed && hasActiveSessionForRegion(regionId)) {
        const delay = Math.min(2500, 400 * Math.pow(1.6, attempt + 1));
        scheduleReconnect(`dial:${regionId}`, delay, () => reconnectDialClient(regionId, region, prevClient, attempt + 1));
      }
    }
  }

  function makeDialClientInstance(
    regionId: number,
    region: DerpRegion,
    kp: KeyPair,
    carry: DialDerpClient | null = null,
  ): DialDerpClient {
    const client = new DerpClient(derpNodeUrl(region), kp, {
      onPacket: (src, pkt) => {
        const rawHex = toHex(src);
        const primaryHex = laneAliases.get(rawHex) || rawHex;
        const handler = client.packetHandlers.get(primaryHex);
        if (handler) handler(pkt);
      },
      onPeerGone: handlePeerGone,
      onClose: () => {
        if (dialClients.get(regionId) === client) {
          if (!closed && hasActiveSessionForRegion(regionId)) {
            notifyDialDerpState(regionId, false);
            scheduleReconnect(`dial:${regionId}`, 400, () => reconnectDialClient(regionId, region, client, 0));
          } else {
            cancelReconnect(`dial:${regionId}`);
            dialClients.delete(regionId);
          }
        }
      },
    }) as DialDerpClient;
    client.packetHandlers = carry ? carry.packetHandlers : new Map();
    client.ciphers = carry ? carry.ciphers : new Map();
    client.pairedCodes = carry ? carry.pairedCodes : new Map();
    client.pakeWaiters = carry ? carry.pakeWaiters : new Map();
    return client;
  }

  async function getDialClient(
    regionId: number,
    derpMapURL: string,
    signal: AbortSignal | null = null,
    targetPubHex?: string,
  ): Promise<DialDerpClient> {
    const existing = dialClients.get(regionId);
    if (existing?.ready && !existing.closed) return existing;
    if (
      listenDerp?.ready &&
      !listenDerp.closed &&
      listenRegion?.RegionID === regionId &&
      targetPubHex !== listenKeyHex
    ) {
      return listenDialClient;
    }
    const map = await ensureDerpMap(derpMapURL);
    const region = map?.Regions?.[String(regionId)];
    if (!region) throw new Error(`Unknown relay region ${regionId}`);
    const carry = existing && hasActiveSessionForRegion(regionId) ? existing : null;
    const kp = carry ? carry.keyPair : nacl.box.keyPair();
    const client = makeDialClientInstance(regionId, region, kp, carry);
    await client.connect(DERP_CONNECT_TIMEOUT_MS, signal);
    if (closed) {
      client.close();
      throw new Error("Engine closed");
    }
    if (!client.ready || client.closed) {
      client.close();
      if (carry && hasActiveSessionForRegion(regionId) && !dialClients.get(regionId)?.ready) {
        scheduleReconnect(`dial:${regionId}`, 400, () => reconnectDialClient(regionId, region, carry, 0));
      }
      throw new Error("Relay disconnected");
    }
    const current = dialClients.get(regionId);
    if (current?.ready && !current.closed && current !== client) {
      client.close();
      return current;
    }
    if (current && current !== client) {
      current.close();
    }
    cancelReconnect(`dial:${regionId}`);
    dialClients.set(regionId, client);
    if (carry) notifyDialDerpState(regionId, true);
    return client;
  }

  function pairWithCodeEffect(
    client: DialDerpClient,
    code: string,
    rxPub: Uint8Array,
    onConfirmed?: (err: PairingError) => void,
  ): Effect.Effect<{ targetPub: Uint8Array; cipher: PeerCipher }, PairingError> {
    const existing = client.pairedCodes.get(code);
    if (existing) return Effect.succeed(existing);

    return Effect.callback<{ targetPub: Uint8Array; cipher: PeerCipher }, PairingError>((resume, signal) => {
      if (signal.aborted) {
        resume(Effect.fail(new PairingError({ message: "Aborted", cause: signal.reason })));
        return;
      }

      const targetKey = toHex(rxPub);
      const pakeSid = nacl.randomBytes(SID_LEN);
      const pakeSidHex = toHex(pakeSid);
      const senderState = cpaceStartSender(code, pakeSid);
      let cipher: PeerCipher | null = null;
      let done = false;
      let okSettled = false;

      const cleanup = () => {
        clearTimeout(timer);
        signal.removeEventListener("abort", onAbort);
        client.pakeWaiters.delete(pakeSidHex);
      };

      const fail = (err: unknown) => {
        const pairingErr =
          err instanceof PairingError
            ? err
            : new PairingError({
                message: err instanceof Error ? err.message : String(err),
                cause: err,
              });
        if (done) {
          if (!okSettled) {
            okSettled = true;
            cleanup();
            if (cipher && client.ciphers.get(targetKey) === cipher) {
              client.ciphers.delete(targetKey);
            }
            client.pairedCodes.delete(code);
            onConfirmed?.(pairingErr);
          }
          return;
        }
        done = true;
        cleanup();
        resume(Effect.fail(pairingErr));
      };

      const onAbort = () => fail(new PairingError({ message: "Aborted", cause: signal.reason }));
      const timer = setTimeout(() => {
        if (!done) {
          fail(new PairingError({ message: "Pairing timed out — check the code and confirm the receiver tab is open." }));
        } else {
          okSettled = true;
          cleanup();
        }
      }, PAKE_TIMEOUT_MS);

      signal.addEventListener("abort", onAbort, { once: true });

      client.pakeWaiters.set(pakeSidHex, (bytes) => {
        const type = bytes[0];
        if (type === PKT_PAKE_RESP) {
          if (bytes.length !== 1 + SID_LEN + 32 + 32) {
            fail(new PairingError({ message: "Invalid pairing response" }));
            return;
          }
          const Yb = bytes.subarray(1 + SID_LEN, 1 + SID_LEN + 32);
          const confirmR = bytes.subarray(1 + SID_LEN + 32, 1 + SID_LEN + 64);
          const finished = senderState.finish(Yb, confirmR);
          if (!finished) {
            fail(new PairingError({ message: "Wrong pairing code — check spelling and try again." }));
            return;
          }
          const sendKey = deriveStreamKey(nacl, finished.isk, client.keyPair.publicKey, rxPub, "s2r");
          const recvKey = deriveStreamKey(nacl, finished.isk, rxPub, client.keyPair.publicKey, "r2s");
          cipher = new PeerCipher(sendKey, recvKey);
          try {
            client.sendPacket(rxPub, concatBytes(new Uint8Array([PKT_PAKE_CONFIRM]), pakeSid, finished.confirmS));
          } catch (err) {
            fail(err);
            return;
          }
          // Pipeline open/offer right behind PKT_PAKE_CONFIRM instead of waiting an extra RTT for PKT_PAKE_OK.
          // Receiver populates pakeCiphers synchronously upon verifying confirmS on the same ordered socket.
          done = true;
          signal.removeEventListener("abort", onAbort);
          client.ciphers.set(targetKey, cipher);
          resume(Effect.succeed({ targetPub: rxPub, cipher }));
        } else if (type === PKT_PAKE_OK) {
          if (okSettled || !cipher) return;
          okSettled = true;
          cleanup();
          const entry = { targetPub: rxPub, cipher };
          client.pairedCodes.set(code, entry);
          if (!done) {
            done = true;
            resume(Effect.succeed(entry));
          }
        } else if (type === PKT_PAKE_ERR) {
          fail(new PairingError({ message: "Pairing rejected — check the code and try again." }));
        }
      });

      client.packetHandlers.set(targetKey, (pkt) => {
        if (
          pkt.length >= 1 + SID_LEN &&
          (pkt[0] === PKT_PAKE_RESP || pkt[0] === PKT_PAKE_OK || pkt[0] === PKT_PAKE_ERR)
        ) {
          const waiter = client.pakeWaiters.get(toHex(pkt.subarray(1, 1 + SID_LEN)));
          if (waiter) waiter(pkt);
          return;
        }
        const activeCipher = client.ciphers.get(targetKey);
        if (!activeCipher) return;
        void handleDialerSessionPacket(activeCipher, pkt);
      });

      try {
        client.sendPacket(rxPub, concatBytes(new Uint8Array([PKT_PAKE_INIT]), pakeSid, senderState.publicMsg));
      } catch (err) {
        fail(err);
      }

      return Effect.sync(() => {
        if (!done) {
          done = true;
          okSettled = true;
          cleanup();
        }
      });
    });
  }

  return {
    engine: "js",

    get pairingCode() {
      return pairingCode;
    },

    rotatePairingCode,

    setWebRTCEnabled(enabled: boolean) {
      webRTCEnabled = Boolean(enabled);
    },

    async listenWithIdentity(derpMapURL: string): Promise<ListenerInfo> {
      savedDerpMapURL = derpMapURL;
      const cachedRegionId = readCachedRegionId();
      if (cachedRegionId) {
        // Warm short-code CPace rendezvous in parallel with listenDerp using cached fastest region.
        void rotatePairingCodeInBackground(0, cachedRegionId);
      }
      await connectListenDerp(derpMapURL);
      listenAddress = encodeAddress(listenRegion!.RegionID, listenKeyPair.publicKey, listenPsk);
      if (!cachedRegionId) {
        void rotatePairingCodeInBackground(0, listenRegion!.RegionID);
      }
      return {
        address: listenAddress,
        nodeKey: `js:${toHex(listenKeyPair.publicKey)}`,
        region: listenRegion,
      };
    },

    async describeAddress(address: string): Promise<AddressDescription> {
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

    async dial(address: string, derpMapURL: string, { signal, onStage } = {}): Promise<StreamConn> {
      if (closed) throw new Error("Engine is closed");
      if (signal?.aborted) throw signal.reason || new Error("Aborted");

      const tryWebRTC = webRTCEnabled && typeof RTCPeerConnection === "function";
      // Start WebRTC SDP/ICE prep in parallel with DERP connect / CPace handshake.
      let earlyPc: RTCPeerConnection | null = null;
      let earlyDc: RTCDataChannel | null = null;
      const earlyLocalCandidates: RTCIceCandidateInit[] = [];
      let earlyOfferPromise: Promise<RTCSessionDescriptionInit | null> | null = null;
      let onEarlyCandidate: ((c: RTCIceCandidateInit) => void) | null = null;
      const cleanupEarlyPc = () => {
        if (!earlyPc) return;
        try {
          earlyPc.onicecandidate = null;
          earlyDc?.close();
          earlyPc.close();
        } catch {}
        earlyPc = null;
        earlyDc = null;
      };
      if (tryWebRTC) {
        try {
          earlyPc = new RTCPeerConnection(makeIceConfig());
          earlyDc = earlyPc.createDataChannel("catdrop", { ordered: true });
          const pcRef = earlyPc;
          pcRef.onicecandidate = (event) => {
            if (!event.candidate) return;
            const json = event.candidate.toJSON();
            if (onEarlyCandidate) onEarlyCandidate(json);
            else earlyLocalCandidates.push(json);
          };
          earlyOfferPromise = pcRef
            .createOffer()
            .then((offer) => pcRef.setLocalDescription(offer))
            .then(() => (pcRef.localDescription ? pcRef.localDescription.toJSON() : null))
            .catch(() => null);
        } catch {
          cleanupEarlyPc();
        }
      }

      let client: DialDerpClient;
      let dialRegionId: number;
      let targetPub: Uint8Array;
      let targetKey: string;
      let cipher: PeerCipher;
      let pairedCode: string | null = null;
      let activeStreamRef: StreamConn | null = null;

      try {
        if (isPairingCode(address)) {
          const code = normalizePairingCode(address);
          pairedCode = code;
          const map = await ensureDerpMap(derpMapURL);
          const ids = sortedRegionIds(map);
          const { regionId, rxKeyPair } = derivePairingRendezvous(code, ids);
          dialRegionId = regionId;
          if (!listenDerp?.ready || listenRegion?.RegionID !== regionId) {
            onStage?.("Connecting to relay…");
          }
          client = await getDialClient(regionId, derpMapURL, signal ?? null, toHex(rxKeyPair.publicKey));
          if (signal?.aborted) throw signal.reason || new Error("Aborted");
          onStage?.("Verifying code…");
          const paired = await Effect.runPromise(
            pairWithCodeEffect(client, code, rxKeyPair.publicKey, (err) => {
              if (activeStreamRef && !activeStreamRef.closed) activeStreamRef.fail(err);
            }),
            signal ? { signal } : undefined,
          );
          targetPub = paired.targetPub;
          targetKey = toHex(targetPub);
          cipher = paired.cipher;
        } else {
          const target = parseAddress(address);
          dialRegionId = target.regionId;
          if (!listenDerp?.ready || listenRegion?.RegionID !== target.regionId) {
            onStage?.("Connecting to relay…");
          }
          client = await getDialClient(target.regionId, derpMapURL, signal ?? null, target.pubKeyHex);
          if (signal?.aborted) throw signal.reason || new Error("Aborted");
          targetPub = target.pubKey;
          targetKey = target.pubKeyHex;
          let existingCipher = client.ciphers.get(targetKey);
          if (!existingCipher) {
            const sendKey = deriveStreamKey(nacl, target.psk, client.keyPair.publicKey, target.pubKey, "s2r");
            const recvKey = deriveStreamKey(nacl, target.psk, target.pubKey, client.keyPair.publicKey, "r2s");
            existingCipher = new PeerCipher(sendKey, recvKey);
            client.ciphers.set(targetKey, existingCipher);
          }
          cipher = existingCipher;
        }
      } catch (err) {
        cleanupEarlyPc();
        throw err;
      }

      const sidBytes = nacl.randomBytes(SID_LEN);
      const sid = toHex(sidBytes);
      const peerNodeKey = `js:${targetKey}`;
      const pendingCandidates: RTCIceCandidateInit[] = [];
      let answerDeclined: (() => void) | null = null;

      const useListenDerp = client === listenDialClient;
      const getActiveRelay = () => (useListenDerp ? listenDerp : dialClients.get(dialRegionId));
      const txLanes = makeTxLanes();
      let session: SessionRecord | null = null;
      const sendCtrl = (ctrl: Record<string, unknown>) => {
        const active = getActiveRelay();
        if (active?.ready) sendEncrypted(active, targetPub, cipher, encodeCtrl(sidBytes, ctrl));
      };
      const sendData = (seq: number, chunk: Uint8Array) => {
        const primary = getActiveRelay();
        const active = pickTxClient(primary, txLanes);
        if (active?.ready) {
          sendEncryptedData(active, targetPub, cipher, encodeData(sidBytes, seq, chunk), txLanes, primary);
        }
      };

      const stream = new StreamConn({
        idBytes: sidBytes,
        peerNodeKey,
        onCtrl: sendCtrl,
        onData: sendData,
        getDerpWindow: () => getTxWindow(txLanes),
        onEnsureDerpLanes: () => {
          if (session) ensureTxLanes(session, () => getActiveRelay()?.url || null);
        },
        onClose: () => {
          closeTxLanes(txLanes);
          sessions.delete(sid);
          removeLaneAliasesFor(targetKey, sid);
          if (pairedCode) {
            const activeClient = useListenDerp ? listenDialClient : dialClients.get(dialRegionId) || client;
            activeClient?.pairedCodes?.delete(pairedCode);
            client?.pairedCodes?.delete(pairedCode);
          }
          removePeerIfIdle(peerNodeKey);
        },
      });
      activeStreamRef = stream;

      session = {
        stream,
        cipher,
        peerPub: targetPub,
        pendingCandidates,
        isDialer: true,
        useListenDerp,
        dialRegionId,
        sendCtrl,
        txLanes,
        onAnswerDeclined: tryWebRTC ? () => answerDeclined?.() : null,
      };
      sessions.set(sid, session);

      if (!client.packetHandlers.has(targetKey)) {
        client.packetHandlers.set(targetKey, (ciphertext) => {
          void handleDialerSessionPacket(cipher, ciphertext);
        });
      }

      reconcilePeerState(peerNodeKey);

      // Eagerly initialize AES-256-GCM so DERP packets avoid pure-JS NaCl right away.
      void cipher.initGcm();
      if (!tryWebRTC) {
        onStage?.("Connecting via relay…");
        ensureTxLanes(session, () => getActiveRelay()?.url || null);
      } else {
        onStage?.("Opening direct P2P…");
      }

      sendCtrl({
        type: "open",
        webrtc: tryWebRTC,
      });

      if (tryWebRTC) {
        await new Promise<void>((resolve) => {
          let settled = false;
          const finish = (state?: "derp") => {
            if (settled) return;
            settled = true;
            clearTimeout(waitTimer);
            if (session) session.onAnswerDeclined = null;
            if (!stream.closed && !stream.usingDC && state) {
              // Lock this stream to DERP and immediately pre-warm TX lanes + AES-GCM.
              onStage?.("Connecting via relay…");
              stream.fallbackToDerp(false);
              reconcilePeerState(peerNodeKey);
              if (session) ensureTxLanes(session, () => getActiveRelay()?.url || null);
            }
            resolve();
          };
          const waitTimer = setTimeout(() => finish("derp"), WEBRTC_WAIT_MS);

          answerDeclined = () => finish("derp");
          if (!sessions.has(sid)) {
            cleanupEarlyPc();
            finish("derp");
            return;
          }

          const pc = earlyPc || new RTCPeerConnection(makeIceConfig());
          const dc = earlyDc || pc.createDataChannel("catdrop", { ordered: true });
          const offerP =
            earlyOfferPromise ||
            pc
              .createOffer()
              .then((offer) => pc.setLocalDescription(offer))
              .then(() => (pc.localDescription ? pc.localDescription.toJSON() : null))
              .catch(() => null);
          earlyPc = null;
          earlyDc = null;
          earlyOfferPromise = null;

          stream.pc = pc;
          stream.attachDataChannel(dc, () => {
            startStatsLoop(stream, pc);
            finish();
          });

          const emitCandidate = (candidate: RTCIceCandidateInit) => {
            if (stream.closed) return;
            try {
              sendCtrl({ type: "ice", candidate });
            } catch {}
          };
          onEarlyCandidate = emitCandidate;
          watchPeerConnection(
            stream,
            pc,
            peerNodeKey,
            () => finish("derp"),
            () => triggerIceRestart(session!),
          );

          session!.onAnswerDeclined = answerDeclined;
          session!.onAnswer = async (sdp) => {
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
          session!.onRestartAnswer = async (sdp) => {
            try {
              if (stream.pc === pc && stream.usingDC) {
                await pc.setRemoteDescription(sdp);
              }
            } catch {
              stream.fallbackToDerp(true);
            }
          };
          session!.onIce = async (candidate) => {
            if (pc.remoteDescription) {
              await pc.addIceCandidate(candidate).catch(() => {});
            } else {
              pendingCandidates.push(candidate);
            }
          };

          void offerP.then((sdp) => {
            if (stream.closed || !sdp) {
              if (!stream.closed && !sdp) finish("derp");
              return;
            }
            sendCtrl({ type: "offer", sdp });
            for (const c of earlyLocalCandidates) emitCandidate(c);
            earlyLocalCandidates.length = 0;
          });
        });
      }

      return stream;
    },

    close() {
      closed = true;
      pakeSeq += 1;
      cancelAllReconnects();
      if (typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", onResumeNudge);
      }
      if (typeof window !== "undefined") {
        window.removeEventListener("online", onResumeNudge);
      }
      for (const s of Array.from(sessions.values())) {
        try {
          void s.stream.close();
        } catch {}
      }
      sessions.clear();
      try {
        listenDerp?.close();
      } catch {}
      listenDerp = null;
      try {
        pakeDerp?.close();
      } catch {}
      pakeDerp = null;
      pakePending.clear();
      pakeCiphers.clear();
      listenDialPacketHandlers.clear();
      listenDialCiphers.clear();
      listenDialPairedCodes.clear();
      listenDialPakeWaiters.clear();
      for (const client of dialClients.values()) {
        try {
          client.close();
        } catch {}
      }
      dialClients.clear();
      peers.clear();
      emitTransport();
    },
  };
}
