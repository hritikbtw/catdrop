import { createJsEngine, isJsAddress, isPairingCode, normalizePairingCode } from "./js-engine.js";

const DERP_MAP_URL = new URL("./derpmap.json", location.href).href;
const derpMapPromise = fetch(DERP_MAP_URL)
  .then((r) => (r.ok ? r.json() : null))
  .catch(() => null);

// CDP2: bidirectional multiplexed framing over any full-duplex stream
// (works identically over Fast JS WebRTC/DERP and Tailcat WASM).
const MAGIC = new Uint8Array([0x43, 0x44, 0x50, 0x32]); // "CDP2"
const F_OFFER = 0x01;
const F_ACCEPT = 0x02;
const F_REJECT = 0x03;
const F_DATA = 0x04;
const F_DONE = 0x05;
const F_CANCEL = 0x06;
const F_BYE = 0x07;
const F_TEXT = 0x08;
const F_HELLO = 0x09;
const F_MSG_ACK = 0x0a;
const F_PING = 0x0b;
const F_PONG = 0x0c;
const F_RESUME = 0x0d;
const F_PAUSE = 0x0e;
const F_PROG = 0x0f;

const CHUNK_SIZE_FAST = 256 * 1024;
const CHUNK_SIZE_DERP = 30 * 1024;
const MAX_FRAME_LEN = 1024 * 1024;
const SMALL_FILE_PRIORITY_BYTES = 256 * 1024;
const WRITE_BATCH_BYTES = 1024 * 1024;
const MAX_INCOMING_PENDING_WRITE = 16 * 1024 * 1024;
const READ_SLAB_BYTES = 1024 * 1024;
const PROG_REPORT_MS = 250;
const MAX_TEXT_LEN = 64 * 1024;
const DIAL_TIMEOUT_MS = 90_000;
const MSG_RETRY_MS = 2500;
const MSG_MAX_RETRIES = 6;
const HEARTBEAT_MS = 3000;
const HEARTBEAT_TIMEOUT_MS = 15_000;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const $ = (id) => document.getElementById(id);

const ICONS = {
  copy: `<svg class="btn-icon" viewBox="0 0 24 24" aria-hidden="true"><rect width="14" height="14" x="8" y="8" rx="2" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>`,
  check: `<svg class="btn-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M20 6 9 17l-5-5" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
  checkSmall: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M20 6 9 17l-5-5" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
  clockSmall: `<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" stroke-width="2.1"/><path d="M12 7v5l3 2" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
  download: `<svg class="btn-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3v12m0 0-4-4m4 4 4-4M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
  arrowOut: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M7 17 17 7M7 7h10v10" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
  arrowIn: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M17 7 7 17M17 17H7V7" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
  file: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/><path d="M14 2v4a2 2 0 0 0 2 2h4" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/></svg>`,
  fileText: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/><path d="M14 2v4a2 2 0 0 0 2 2h4M10 13h4M10 17h4" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
  fileCode: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/><path d="m10 13-2 2 2 2m4-4 2 2-2 2" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
  fileArchive: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/><path d="M14 2v4a2 2 0 0 0 2 2h4M10 10h2M10 14h2M10 18h2" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
  image: `<svg viewBox="0 0 24 24" aria-hidden="true"><rect width="18" height="18" x="3" y="3" rx="2" fill="none" stroke="currentColor" stroke-width="1.7"/><circle cx="9" cy="9" r="2" fill="none" stroke="currentColor" stroke-width="1.7"/><path d="m21 15-3.1-3.1a2 2 0 0 0-2.8 0L6 21" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
  video: `<svg viewBox="0 0 24 24" aria-hidden="true"><rect width="18" height="18" x="3" y="3" rx="2" fill="none" stroke="currentColor" stroke-width="1.7"/><path d="M7 3v18M17 3v18M3 12h18" fill="none" stroke="currentColor" stroke-width="1.7"/></svg>`,
  audio: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M9 18V5l12-2v13" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/><circle cx="6" cy="18" r="3" fill="none" stroke="currentColor" stroke-width="1.7"/><circle cx="18" cy="16" r="3" fill="none" stroke="currentColor" stroke-width="1.7"/></svg>`,
};

const THUMB_DATA_URL_RE = /^data:image\/(webp|jpeg|png);base64,[A-Za-z0-9+/=]+$/;
const MAX_THUMB_LEN = 48_000;
const MAX_THUMB_SOURCE_BYTES = 25 * 1024 * 1024;
const MAX_SEEN_INCOMING_IDS = 2000;
const TID_RE = /^[0-9a-f]{8,32}$/i;

const ui = {
  shell: $("shell"),
  pairView: $("pair-view"),
  sessionView: $("session-view"),
  pathStatus: $("path-status"),
  pathLabel: $("path-label"),
  pathDetail: $("path-detail"),
  settingsBtn: $("settings-btn"),
  settingsDialog: $("settings-dialog"),
  settingsClose: $("settings-close"),
  disconnectBtn: $("disconnect-btn"),
  alert: $("alert"),
  alertText: $("alert-text"),
  alertClose: $("alert-close"),
  engineNotice: $("engine-notice"),
  engineNoticeText: $("engine-notice-text"),
  addressArea: $("address-area"),
  codeBlock: $("code-block"),
  pairingCode: $("pairing-code"),
  copyCode: $("copy-code"),
  rotateCode: $("rotate-code"),
  listenAddr: $("listen-addr"),
  copyAddr: $("copy-addr"),
  copyLink: $("copy-link"),
  copyNote: $("copy-note"),
  qrCode: $("qr-code"),
  peerInput: $("peer-input"),
  connectBtn: $("connect-btn"),
  connectHint: $("connect-hint"),
  scanBtn: $("scan-btn"),
  scanDialog: $("scan-dialog"),
  scanVideo: $("scan-video"),
  scanStatus: $("scan-status"),
  scanClose: $("scan-close"),
  scanCancel: $("scan-cancel"),
  previewDialog: $("preview-dialog"),
  previewTitle: $("preview-title"),
  previewSub: $("preview-sub"),
  previewImg: $("preview-img"),
  previewAction: $("preview-action"),
  previewClose: $("preview-close"),
  chatScroll: $("chat-scroll"),
  chatLog: $("chat-log"),
  dropOverlay: $("drop-overlay"),
  chatComposer: $("chat-composer"),
  attachBtn: $("attach-btn"),
  fileInput: $("file-input"),
  msgInput: $("msg-input"),
  sendBtn: $("send-btn"),
  disconnectedBar: $("disconnected-bar"),
  disconnectedText: $("disconnected-text"),
  reconnectBtn: $("reconnect-btn"),
  newSessionBtn: $("new-session-btn"),
  saveAllBtn: $("save-all-btn"),
  clearTransfers: $("clear-transfers"),
  engineJsBtn: $("engine-js"),
  engineWasmBtn: $("engine-wasm"),
  engineDesc: $("engine-desc"),
  engineFootnote: $("engine-footnote"),
  webrtcToggle: $("webrtc-toggle"),
  webrtcNote: $("webrtc-note"),
  detailPeer: $("detail-peer"),
  detailRegion: $("detail-region"),
  detailNode: $("detail-node"),
  detailTransport: $("detail-transport"),
};

let runtime = null;
let listener = null;
let session = null; // Active bidirectional PairedSession
let sessionEnded = false; // Keep chat visible after disconnect until dismissed
let disconnectedLabel = "Peer disconnected.";
let lastPeerAddress = "";
let lastPeerNodeKey = "";
let lastPeerConnKey = "";
let pendingReconnect = null;
let previewCurrentItem = null;
let engineMode = "js";
let bootSeq = 0;
let fatalError = null;
let closing = false;
let connecting = false;
let connectAbort = null;
let webRTCEnabled = ui.webrtcToggle.checked;
let nextFileId = 1 + (crypto.getRandomValues(new Uint32Array(1))[0] & 0x3fffffff);
let nextMsgId = 1;
let dragDepth = 0;
let pendingAutoConnect = null;

const activePeers = new Map();
const timeline = []; // Chronological list of text messages & file items (oldest first)
const seenIncomingIds = new Set(); // Deduplicate retried F_TEXT frames across reconnects

/* ---------- Helpers ---------- */

function fmtBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes;
  let unit = "B";
  for (const next of units) {
    if (value < 1024) break;
    value /= 1024;
    unit = next;
  }
  const digits = value >= 100 ? 0 : value >= 10 ? 1 : 2;
  return `${value.toFixed(digits)} ${unit}`;
}

function fmtRate(bps) {
  return Number.isFinite(bps) && bps > 0 ? `${fmtBytes(bps)}/s` : "0 B/s";
}

function fmtDuration(ms) {
  if (ms < 1000) return `${Math.max(1, Math.round(ms))} ms`;
  const s = ms / 1000;
  if (s < 60) return `${s.toFixed(1)} s`;
  return `${Math.floor(s / 60)}m ${Math.round(s % 60)}s`;
}

function cleanFilename(name) {
  let v = String(name ?? "file")
    .replace(/[\u0000-\u001f\u007f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, "")
    .replace(/[\\/]+/g, "_")
    .trim()
    .replace(/^\.+/, "");
  if (!v) v = "file";
  if (v.length > 180) {
    const dot = v.lastIndexOf(".");
    const ext = dot > 0 && v.length - dot <= 16 ? v.slice(dot) : "";
    v = v.slice(0, 180 - ext.length) + ext;
  }
  return v;
}

function normalizeAddress(value) {
  let text = String(value ?? "").trim();
  if (/^https?:\/\//i.test(text)) {
    const hash = text.split("#")[1];
    if (hash) {
      try { text = decodeURIComponent(hash); } catch { text = hash; }
    }
  }
  if (text.startsWith("tailcat=")) text = text.slice("tailcat=".length);
  if (isPairingCode(text)) return normalizePairingCode(text);
  return text.replace(/\s+/g, "");
}

function detectAddressEngine(address) {
  if (isPairingCode(address) || isJsAddress(address)) return "js";
  if (address.startsWith("tc")) return "wasm";
  return null;
}

function isMagic(bytes) {
  return bytes && bytes.length === 4 &&
    bytes[0] === MAGIC[0] && bytes[1] === MAGIC[1] &&
    bytes[2] === MAGIC[2] && bytes[3] === MAGIC[3];
}

function packFrame(type, fileId, payload = new Uint8Array(0)) {
  const out = new Uint8Array(9 + payload.length);
  out[0] = type;
  const view = new DataView(out.buffer);
  view.setUint32(1, fileId >>> 0, false);
  view.setUint32(5, payload.length, false);
  if (payload.length) out.set(payload, 9);
  return out;
}

class RateMeter {
  constructor() { this.samples = [{ t: performance.now(), b: 0 }]; }
  sample(bytes) {
    const now = performance.now();
    const last = this.samples[this.samples.length - 1];
    if (bytes < last.b || now < last.t) {
      this.samples = [{ t: now, b: bytes }];
      return 0;
    }
    if (now > last.t) this.samples.push({ t: now, b: bytes });
    while (this.samples.length > 2 && this.samples[1].t < now - 3000) this.samples.shift();
    const first = this.samples[0];
    const dt = (now - first.t) / 1000;
    return dt > 0 ? (bytes - first.b) / dt : 0;
  }
}

class StreamReader {
  constructor(conn) {
    this.conn = conn;
    this.chunk = null;
    this.offset = 0;
  }
  async fill() {
    while (!this.chunk || this.offset >= this.chunk.length) {
      const next = await this.conn.read();
      if (next === null) {
        this.chunk = null;
        this.offset = 0;
        return false;
      }
      if (!next.length) continue;
      this.chunk = next;
      this.offset = 0;
    }
    return true;
  }
  async readExact(count) {
    if (count === 0) return new Uint8Array(0);
    if (!(await this.fill())) return null;
    const avail = this.chunk.length - this.offset;
    if (avail >= count) {
      if (this.offset === 0 && avail === count) {
        const whole = this.chunk;
        this.chunk = null;
        this.offset = 0;
        return whole;
      }
      const view = this.chunk.subarray(this.offset, this.offset + count);
      this.offset += count;
      if (this.offset >= this.chunk.length) {
        this.chunk = null;
        this.offset = 0;
      }
      return view;
    }
    const out = new Uint8Array(count);
    let filled = 0;
    while (filled < count) {
      if (!(await this.fill())) {
        if (filled === 0) return null;
        throw new Error("Stream ended unexpectedly");
      }
      const take = Math.min(count - filled, this.chunk.length - this.offset);
      out.set(this.chunk.subarray(this.offset, this.offset + take), filled);
      this.offset += take;
      filled += take;
    }
    return out;
  }
}

function triggerDownload(blob, name) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.rel = "noopener";
  a.style.display = "none";
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

/* ---------- Alerts & status UI ---------- */

function showAlert(msg) {
  ui.alertText.textContent = msg;
  ui.alert.hidden = false;
}

function clearAlert() {
  ui.alert.hidden = true;
  ui.alertText.textContent = "";
}

function setPath(state, label, detail) {
  ui.pathStatus.dataset.state = state;
  ui.pathLabel.textContent = label;
  ui.pathDetail.textContent = detail || "";
}

function peerDetail(peer) {
  if (!peer) return "";
  const parts = [];
  if (peer.state === "direct" || peer.state === "webrtc-relay") {
    if (peer.candidateProtocol) parts.push(peer.candidateProtocol);
    if (peer.localCandidateType && peer.remoteCandidateType) {
      parts.push(`${peer.localCandidateType} → ${peer.remoteCandidateType}`);
    }
    if (typeof peer.rttMS === "number") parts.push(`${Math.max(1, Math.round(peer.rttMS))} ms`);
  } else if (peer.state === "connecting") {
    parts.push(peer.detail || "negotiating WebRTC");
  } else if (peer.state === "derp") {
    parts.push(webRTCEnabled ? "relay fallback" : "WebRTC off");
  }
  return parts.join(" · ");
}

function currentTransportState() {
  if (!session) return null;
  const peer = activePeers.get(session.peerNodeKey) || Array.from(activePeers.values())[0];
  return peer?.state || "derp";
}

function updateDisconnectButton(state, label) {
  ui.disconnectBtn.dataset.state = state || "idle";
  const tip = label ? `Disconnect · ${label}` : "Disconnect";
  ui.disconnectBtn.title = tip;
  ui.disconnectBtn.setAttribute("aria-label", tip);
}

function renderTransport() {
  if (fatalError) {
    setPath("error", "Stopped", fatalError);
    updateDisconnectButton("error", "Stopped");
    ui.detailTransport.textContent = "Stopped after error";
  } else if (!runtime || !listener) {
    setPath("loading", "Connecting…", engineMode === "wasm" ? "Loading WASM" : "Starting relay");
    updateDisconnectButton("connecting", "Connecting…");
    ui.detailTransport.textContent = "Loading…";
  } else if (connecting) {
    const label = sessionEnded ? "Reconnecting…" : "Connecting…";
    setPath("connecting", label, "Handshaking");
    updateDisconnectButton("connecting", label);
    ui.detailTransport.textContent = sessionEnded ? "Reconnecting…" : "Pairing…";
  } else if (sessionEnded && !session) {
    setPath("idle", "Disconnected", "");
    updateDisconnectButton("idle", "Disconnected");
    ui.detailTransport.textContent = "Disconnected";
  } else if (!session) {
    setPath("idle", "Ready", "Not paired");
    updateDisconnectButton("idle", "");
    ui.detailTransport.textContent = webRTCEnabled ? "WebRTC (STUN, DERP fallback)" : "DERP relay only";
  } else {
    const peer = activePeers.get(session.peerNodeKey) || Array.from(activePeers.values())[0];
    const state = peer?.state || "derp";
    const labels = {
      direct: "Direct P2P",
      connecting: "Reconnecting…",
      "webrtc-relay": "TURN relay",
      derp: "DERP relay",
    };
    const detail = peerDetail(peer);
    setPath(state, labels[state] || "Paired", detail);
    updateDisconnectButton(state, labels[state] || "Paired");
    ui.detailTransport.textContent = `${labels[state] || state}${detail ? ` · ${detail}` : ""}`;
  }
}

function formatPeerShort(key) {
  if (!key) return "";
  const clean = String(key).replace(/^(nodekey:|js:)/, "");
  return clean.length >= 4 ? clean.slice(0, 4) : clean;
}

let lastViewportHeight = 0;
function syncViewportHeight() {
  const root = document.documentElement;
  if (!root.classList.contains("in-session")) {
    root.style.removeProperty("--app-height");
    root.style.removeProperty("--app-offset-top");
    lastViewportHeight = 0;
    return;
  }
  const vv = window.visualViewport;
  const h = Math.round(vv ? vv.height : window.innerHeight);
  const top = Math.max(0, Math.round(vv ? vv.offsetTop : 0));
  const stick = isNearBottom();
  const shrank = lastViewportHeight > 0 && h < lastViewportHeight;
  lastViewportHeight = h;
  root.style.setProperty("--app-height", `${h}px`);
  root.style.setProperty("--app-offset-top", `${top}px`);
  if (shrank && stick) {
    requestAnimationFrame(scrollChatToBottom);
  }
}

function syncView() {
  const paired = Boolean(session);
  const showSession = paired || sessionEnded;
  document.documentElement.classList.toggle("in-session", showSession);
  document.body.classList.toggle("in-session", showSession);
  ui.shell.classList.toggle("in-session", showSession);
  ui.pairView.hidden = showSession;
  ui.sessionView.hidden = !showSession;
  const canQueue = !paired && sessionEnded && Boolean(lastPeerAddress);
  ui.disconnectBtn.hidden = !paired;
  ui.chatComposer.hidden = !paired && !canQueue;
  ui.msgInput.placeholder = paired ? "Message" : "Message (queued)";
  ui.disconnectedBar.hidden = !sessionEnded || paired;
  ui.disconnectedText.textContent = disconnectedLabel;
  ui.reconnectBtn.hidden = !sessionEnded || paired || !lastPeerAddress;
  ui.reconnectBtn.disabled = connecting;
  ui.reconnectBtn.textContent = connecting ? "Reconnecting…" : "Reconnect";
  if (!paired) {
    ui.dropOverlay.hidden = true;
    dragDepth = 0;
  }
  const peerKey = paired ? session.peerNodeKey : lastPeerNodeKey;
  if (ui.detailPeer) ui.detailPeer.textContent = peerKey ? formatPeerShort(peerKey) : "-";
  syncViewportHeight();
  autoGrowComposer();
  updateConnectButton();
  updateEngineUI();
  updateTransferCounts();
  renderTransport();
}

function updateEngineUI() {
  const isWasm = engineMode === "wasm";
  ui.engineJsBtn.setAttribute("aria-pressed", String(!isWasm));
  ui.engineWasmBtn.setAttribute("aria-pressed", String(isWasm));
  ui.engineJsBtn.disabled = connecting || Boolean(session);
  ui.engineWasmBtn.disabled = connecting || Boolean(session);
  ui.engineDesc.textContent = isWasm
    ? "Full WireGuard + tailcat CLI interop (~6.1 MB WASM)"
    : "Pure JS · WebRTC + DERP relay (no WASM download)";
  ui.engineFootnote.textContent = isWasm
    ? "Alpha — experimental tailcat-wasm WebRTC transport, not security-reviewed. Do not send sensitive data."
    : "Pure JS · WebRTC DTLS + NaCl/CPace over public tailcat.dev DERP relays. Ephemeral, no backend.";
}

function updateConnectButton() {
  const hasValue = Boolean(ui.peerInput.value.trim());
  if (connecting) {
    ui.connectBtn.disabled = false;
    ui.connectBtn.textContent = "Cancel";
    ui.connectBtn.classList.remove("btn-primary");
  } else {
    ui.connectBtn.disabled = Boolean(session || !hasValue);
    ui.connectBtn.textContent = "Connect";
    ui.connectBtn.classList.add("btn-primary");
  }
  ui.peerInput.disabled = Boolean(connecting || session);
}

function cancelConnect() {
  const ctrl = connectAbort;
  connectAbort = null;
  connecting = false;
  updateConnectButton();
  updateEngineUI();
  renderTransport();
  if (ctrl) ctrl.abort(new DOMException("Cancelled", "AbortError"));
}

/* ---------- File icons & previews ---------- */

function fileExtension(name) {
  const clean = String(name || "");
  const dot = clean.lastIndexOf(".");
  if (dot <= 0 || dot === clean.length - 1) return "";
  const ext = clean.slice(dot + 1).toLowerCase();
  return ext.length <= 5 ? ext : "";
}

function isImageType(type, name) {
  const t = String(type || "").toLowerCase();
  const ext = fileExtension(name);
  if (t.includes("svg") || ext === "svg" || ext === "svgz") return false;
  if (t.startsWith("image/")) return true;
  return ["jpg", "jpeg", "png", "webp", "gif", "avif", "bmp"].includes(ext);
}

function pickFileIcon(type, name) {
  const t = String(type || "").toLowerCase();
  const ext = fileExtension(name);
  if (t.startsWith("image/") || ["jpg", "jpeg", "png", "webp", "gif", "svg", "avif", "heic"].includes(ext)) return ICONS.image;
  if (t.startsWith("video/") || ["mp4", "mkv", "webm", "mov", "avi"].includes(ext)) return ICONS.video;
  if (t.startsWith("audio/") || ["mp3", "wav", "flac", "ogg", "m4a", "opus"].includes(ext)) return ICONS.audio;
  if (["zip", "tar", "gz", "zst", "7z", "rar", "bz2", "xz"].includes(ext)) return ICONS.fileArchive;
  if (["js", "ts", "mjs", "py", "go", "rs", "c", "h", "cpp", "json", "toml", "yaml", "yml", "html", "css", "sh", "md"].includes(ext)) return ICONS.fileCode;
  if (t === "application/pdf" || t.startsWith("text/") || ["pdf", "doc", "docx", "txt", "rtf", "csv"].includes(ext)) return ICONS.fileText;
  return ICONS.file;
}

function validateThumbDataUrl(value) {
  if (typeof value !== "string" || value.length > MAX_THUMB_LEN) return null;
  return THUMB_DATA_URL_RE.test(value) ? value : null;
}

async function generateThumbnail(file) {
  if (!isImageType(file.type, file.name) || file.size > MAX_THUMB_SOURCE_BYTES) return null;
  let bitmap = null;
  try {
    bitmap = await createImageBitmap(file);
    const canvas = document.createElement("canvas");
    const ctx = canvas.getContext("2d");
    if (!ctx) return null;
    const attempts = [
      { maxSide: 320, quality: 0.78 },
      { maxSide: 240, quality: 0.70 },
      { maxSide: 160, quality: 0.62 },
    ];
    for (const { maxSide, quality } of attempts) {
      const scale = Math.min(1, maxSide / Math.max(bitmap.width, bitmap.height));
      canvas.width = Math.max(1, Math.round(bitmap.width * scale));
      canvas.height = Math.max(1, Math.round(bitmap.height * scale));
      ctx.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
      let dataUrl = canvas.toDataURL("image/webp", quality);
      if (!dataUrl.startsWith("data:image/webp")) dataUrl = canvas.toDataURL("image/jpeg", quality);
      const valid = validateThumbDataUrl(dataUrl);
      if (valid) return valid;
    }
    return null;
  } catch {
    return null;
  } finally {
    try { bitmap?.close(); } catch {}
  }
}

function revokeItemUrls(item) {
  if (item.previewUrl) {
    try { URL.revokeObjectURL(item.previewUrl); } catch {}
    item.previewUrl = null;
  }
}

function makeTransferId() {
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

const opfsLockReleases = new Map();

function opfsHoldLock(name) {
  if (!name || !navigator.locks?.request || opfsLockReleases.has(name)) return;
  let release = null;
  const held = new Promise((res) => { release = res; });
  opfsLockReleases.set(name, release);
  void navigator.locks.request(`catdrop-opfs-${name}`, { mode: "exclusive" }, () => held).catch(() => {});
}

function opfsReleaseLock(name) {
  if (!name) return;
  const release = opfsLockReleases.get(name);
  if (release) {
    opfsLockReleases.delete(name);
    release();
  }
}

async function opfsGetRoot() {
  if (!navigator.storage?.getDirectory) return null;
  try { return await navigator.storage.getDirectory(); } catch { return null; }
}

async function opfsCreatePart(tid) {
  const root = await opfsGetRoot();
  if (!root) return null;
  const name = `catdrop-part-${tid}`;
  try {
    opfsHoldLock(name);
    const handle = await root.getFileHandle(name, { create: true });
    const writable = await handle.createWritable();
    return { name, handle, writable };
  } catch {
    opfsReleaseLock(name);
    return null;
  }
}

async function opfsRemovePart(name) {
  if (!name) return;
  try {
    const root = await opfsGetRoot();
    if (root) await root.removeEntry(name);
  } catch {} finally {
    opfsReleaseLock(name);
  }
}

async function opfsSweepOrphans() {
  const root = await opfsGetRoot();
  if (!root || typeof root.entries !== "function") return;
  try {
    for await (const [name] of root.entries()) {
      if (!name.startsWith("catdrop-part-")) continue;
      if (navigator.locks?.request) {
        await navigator.locks.request(`catdrop-opfs-${name}`, { ifAvailable: true }, async (lock) => {
          if (!lock) return;
          try { await root.removeEntry(name); } catch {}
        }).catch(() => {});
      } else {
        try { await root.removeEntry(name); } catch {}
      }
    }
  } catch {}
}

function cleanupItemStorage(item) {
  if (!item) return;
  if (item.writable) {
    const w = item.writable;
    item.writable = null;
    void w.abort().catch(() => {});
  }
  if (item.opfsName) {
    const n = item.opfsName;
    item.opfsName = null;
    item.opfsHandle = null;
    void opfsRemovePart(n);
  }
  item.saveHandle = null;
  item.writeBatch = null;
  item.writeBatchLen = 0;
  item.chunks = [];
}

function truncateMemoryChunks(item, offset) {
  if (!item.chunks || !item.chunks.length) {
    item.chunks = [];
    item.writtenBytes = 0;
    return;
  }
  let acc = 0;
  const kept = [];
  for (const c of item.chunks) {
    if (acc >= offset) break;
    if (acc + c.length <= offset) {
      kept.push(c);
      acc += c.length;
    } else {
      kept.push(c.subarray(0, offset - acc));
      acc = offset;
      break;
    }
  }
  item.chunks = kept;
  item.writtenBytes = acc;
}

function syncPreviewAction(item) {
  if (!ui.previewAction) return;
  if (!item) {
    ui.previewAction.hidden = true;
    return;
  }
  const canSave = item.dir === "in" && item.state === "waiting" && Boolean(session && !session.closed);
  const canDownload = Boolean(item.previewUrl);
  if (canSave) {
    ui.previewAction.hidden = false;
    ui.previewAction.textContent = "Save";
    ui.previewAction.classList.add("btn-primary");
  } else if (canDownload) {
    ui.previewAction.hidden = false;
    ui.previewAction.textContent = "Download";
    ui.previewAction.classList.remove("btn-primary");
  } else {
    ui.previewAction.hidden = true;
  }
}

function openPreview(item) {
  const src = item.previewUrl || item.thumb;
  if (!src) return;
  previewCurrentItem = item;
  ui.previewTitle.textContent = item.name;
  ui.previewTitle.title = item.name;
  const isThumbOnly = !item.previewUrl && Boolean(item.thumb) && item.dir === "in";
  ui.previewSub.textContent = isThumbOnly
    ? `${fmtBytes(item.size)} · Preview thumbnail · Save to view full quality`
    : fmtBytes(item.size);
  ui.previewImg.src = src;
  ui.previewImg.alt = item.name;
  syncPreviewAction(item);
  if (!ui.previewDialog.open) ui.previewDialog.showModal();
}

function demoteBrokenPhoto(item) {
  item.previewFailed = true;
  const refs = item.refs;
  if (!refs) return;
  if (refs.card) refs.card.classList.remove("is-photo");
  if (refs.photo) {
    refs.photo.remove();
    refs.photo = null;
  }
  if (refs.thumb) {
    const next = renderThumbElement(item);
    refs.thumb.replaceWith(next);
    refs.thumb = next;
  }
}

function renderThumbElement(item) {
  const src = item.previewFailed ? null : (item.previewUrl || item.thumb);
  const isClickable = Boolean(src);
  const el = document.createElement(isClickable ? "button" : "div");
  el.className = "file-thumb";
  if (isClickable) {
    el.type = "button";
    el.title = "Preview image";
    el.setAttribute("aria-label", `Preview ${item.name}`);
    el.addEventListener("click", () => openPreview(item));
    const img = document.createElement("img");
    img.src = src;
    img.alt = "";
    img.decoding = "async";
    img.addEventListener("error", () => { demoteBrokenPhoto(item); });
    el.append(img);
  } else {
    el.innerHTML = pickFileIcon(item.type || item.file?.type, item.name);
    const ext = fileExtension(item.name);
    if (ext) {
      const tag = document.createElement("span");
      tag.className = "ext-tag";
      tag.textContent = ext;
      el.append(tag);
    }
  }
  return el;
}

function renderPhotoWrap(item) {
  const src = item.previewFailed ? null : (item.previewUrl || item.thumb);
  if (!src) return null;
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "photo-wrap";
  btn.title = "Preview image";
  btn.setAttribute("aria-label", `Preview ${item.name}`);
  btn.addEventListener("click", () => openPreview(item));
  const img = document.createElement("img");
  img.src = src;
  img.alt = item.name;
  img.decoding = "async";
  img.addEventListener("error", () => { demoteBrokenPhoto(item); });
  btn.append(img);
  return btn;
}

function refreshThumb(item) {
  item.previewFailed = false;
  const refs = item.refs;
  if (!refs) return;
  if (refs.thumb) {
    const next = renderThumbElement(item);
    refs.thumb.replaceWith(next);
    refs.thumb = next;
  }
  const src = item.previewUrl || item.thumb;
  if (refs.card && src) {
    refs.card.classList.add("is-photo");
    const nextPhoto = renderPhotoWrap(item);
    if (refs.photo) {
      refs.photo.replaceWith(nextPhoto);
    } else if (nextPhoto) {
      refs.card.prepend(nextPhoto);
    }
    refs.photo = nextPhoto;
  }
  if (previewCurrentItem === item && ui.previewDialog.open && src) {
    ui.previewImg.src = src;
    const isThumbOnly = !item.previewUrl && Boolean(item.thumb) && item.dir === "in";
    ui.previewSub.textContent = isThumbOnly
      ? `${fmtBytes(item.size)} · Preview thumbnail · Save to view full quality`
      : fmtBytes(item.size);
    syncPreviewAction(item);
  }
}

/* ---------- Chat timeline UI ---------- */

function fmtClock(ts) {
  const d = new Date(ts || Date.now());
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
}

function dayKey(ts) {
  const d = new Date(ts || Date.now());
  return `${d.getFullYear()}-${d.getMonth() + 1}-${d.getDate()}`;
}

function fmtDayLabel(ts) {
  const d = new Date(ts || Date.now());
  const now = new Date();
  const today = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
  const target = new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
  const diffDays = Math.round((today - target) / 86_400_000);
  if (diffDays === 0) return "Today";
  if (diffDays === 1) return "Yesterday";
  return d.toLocaleDateString([], { month: "short", day: "numeric", year: d.getFullYear() === now.getFullYear() ? undefined : "numeric" });
}

function appendLinkifiedText(parent, text) {
  const re = /(https?:\/\/[^\s<>"']+)/g;
  let last = 0;
  let match;
  while ((match = re.exec(text)) !== null) {
    let url = match[1];
    while (url.length > 0 && /[.,);:!?]$/.test(url)) {
      if (url.endsWith(")")) {
        const opens = (url.match(/\(/g) || []).length;
        const closes = (url.match(/\)/g) || []).length;
        if (closes <= opens) break;
      }
      url = url.slice(0, -1);
    }
    if (match.index > last) parent.append(document.createTextNode(text.slice(last, match.index)));
    const a = document.createElement("a");
    a.href = url;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    a.textContent = url;
    parent.append(a);
    last = match.index + url.length;
  }
  if (last < text.length) parent.append(document.createTextNode(text.slice(last)));
}

function fmtEta(bytesLeft, rate) {
  if (!Number.isFinite(bytesLeft) || bytesLeft <= 0 || !Number.isFinite(rate) || rate <= 1024) return "";
  const sec = Math.ceil(bytesLeft / rate);
  if (sec < 60) return `~${sec}s left`;
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  if (m < 60) return s ? `~${m}m ${s}s left` : `~${m}m left`;
  const h = Math.floor(m / 60);
  return `~${h}h ${m % 60}m left`;
}

function transferStatusText(item) {
  const rawPct = item.size > 0 ? Math.floor((item.transferred / item.size) * 100) : 100;
  const pct = item.state === "done" ? 100 : Math.min(99, Math.max(0, rawPct));
  const rem = Math.max(0, item.size - item.transferred);
  const eta = fmtEta(rem, item.rate);
  if (item.dir === "out") {
    switch (item.state) {
      case "waiting": return "Waiting for peer to save";
      case "sending":
        if (item.size > 0 && item.transferred >= item.size) return `Finishing… · ${fmtBytes(item.size)}`;
        return `${pct}% · ${fmtBytes(item.transferred)} / ${fmtBytes(item.size)} · ${fmtRate(item.rate)}${eta ? ` · ${eta}` : ""}`;
      case "paused": return `Paused · ${fmtBytes(item.transferred)} / ${fmtBytes(item.size)}${item.pauseReason ? ` · ${item.pauseReason}` : ""}`;
      case "done": return `Sent${item.elapsedMs ? ` in ${fmtDuration(item.elapsedMs)}` : ""}`;
      case "rejected": return "Declined by peer";
      case "error": return `Failed: ${item.error || "Unknown error"}`;
      default: return item.state;
    }
  } else {
    switch (item.state) {
      case "waiting": return "Ready to save";
      case "choosing": return "Choose save location…";
      case "receiving": return `${pct}% · ${fmtBytes(item.transferred)} / ${fmtBytes(item.size)} · ${fmtRate(item.rate)}${eta ? ` · ${eta}` : ""}${item.storage === "memory" ? " · memory" : ""}`;
      case "finishing": return `Finishing… · ${fmtBytes(item.size)}`;
      case "paused": return `Paused · ${fmtBytes(item.transferred)} / ${fmtBytes(item.size)}${item.pauseReason ? ` · ${item.pauseReason}` : ""}`;
      case "done": return `Saved${item.elapsedMs ? ` in ${fmtDuration(item.elapsedMs)}` : ""}`;
      case "error": return `Failed: ${item.error || "Unknown error"}`;
      default: return item.state;
    }
  }
}

function isNearBottom() {
  const el = ui.chatScroll || ui.chatLog;
  return el.scrollHeight - el.scrollTop - el.clientHeight < 96;
}

function scrollChatToBottom() {
  const el = ui.chatScroll || ui.chatLog;
  el.scrollTop = el.scrollHeight;
}

function ensureChatEmptyState() {
  const existing = ui.chatLog.querySelector(".chat-empty");
  if (timeline.length === 0) {
    if (!existing) {
      const empty = document.createElement("div");
      empty.className = "chat-empty";
      empty.textContent = session
        ? "Connected. Send a message or drop a file."
        : "No messages in this session.";
      ui.chatLog.append(empty);
    } else {
      existing.textContent = session
        ? "Connected. Send a message or drop a file."
        : "No messages in this session.";
    }
  } else if (existing) {
    existing.remove();
  }
}

function updateTransferCounts() {
  const clearable = timeline.some((t) => {
    if (t.kind === "text") return true;
    return t.state === "done" || t.state === "error" || t.state === "rejected";
  });
  ui.clearTransfers.hidden = !clearable;
  const waitingIn = timeline.filter((t) => t.kind === "file" && t.dir === "in" && t.state === "waiting").length;
  ui.saveAllBtn.hidden = waitingIn < 2 || !session;
  if (waitingIn >= 2) ui.saveAllBtn.querySelector("span").textContent = `Save all (${waitingIn})`;
  ensureChatEmptyState();
}

function appendTimelineRow(item, rowEl, shouldStick) {
  const prev = timeline[timeline.length - 1];
  const itemDay = dayKey(item.ts);
  const prevDay = prev ? dayKey(prev.ts) : null;

  if (itemDay !== prevDay) {
    const dayEl = document.createElement("div");
    dayEl.className = "chat-day";
    dayEl.dataset.day = itemDay;
    dayEl.textContent = fmtDayLabel(item.ts);
    ui.chatLog.append(dayEl);
  } else if (prev && prev.dir === item.dir) {
    rowEl.classList.add("grouped");
    prev.refs?.root?.classList.add("has-next-same");
    if (prev.kind === "file" && prev.refs?.time && prev.state !== "error") prev.refs.time.hidden = true;
  }

  timeline.push(item);
  ui.chatLog.append(rowEl);
  updateTransferCounts();
  if (shouldStick || item.dir === "out") {
    scrollChatToBottom();
  }
}

function renderMsgStatusIcon(item) {
  if (item.dir !== "out") return "";
  if (item.state === "sent") return ICONS.checkSmall;
  if (item.state === "sending" || item.state === "queued") return ICONS.clockSmall;
  return "";
}

function copyMessageText(text, btn) {
  if (!navigator.clipboard?.writeText) return;
  navigator.clipboard.writeText(text).then(() => {
    btn.dataset.copied = "true";
    btn.innerHTML = ICONS.check;
    setTimeout(() => {
      delete btn.dataset.copied;
      btn.innerHTML = ICONS.copy;
    }, 1400);
  }).catch(() => {});
}

function addTextMessage(item) {
  item.kind = "text";
  item.ts = item.ts || Date.now();
  const stick = isNearBottom();

  const row = document.createElement("div");
  row.className = "chat-row";
  row.dataset.dir = item.dir;
  row.dataset.kind = "text";
  row.dataset.state = item.state || "sent";

  const wrap = document.createElement("div");
  wrap.className = "msg-wrap";

  const bubble = document.createElement("div");
  bubble.className = "chat-bubble";

  const body = document.createElement("span");
  body.className = "bubble-text";
  appendLinkifiedText(body, item.text);

  const meta = document.createElement("span");
  meta.className = "bubble-meta";
  const time = document.createElement("span");
  time.textContent = fmtClock(item.ts);
  const statusIcon = document.createElement("span");
  statusIcon.className = "msg-status-icon";
  statusIcon.innerHTML = renderMsgStatusIcon(item);
  statusIcon.hidden = !statusIcon.innerHTML;
  meta.append(time, statusIcon);

  bubble.append(body, meta);
  bubble.addEventListener("click", (e) => {
    if (e.target.closest("a")) return;
    if (window.getSelection?.()?.toString()) return;
    for (const el of ui.chatLog.querySelectorAll(".msg-wrap.show-actions")) {
      if (el !== wrap) el.classList.remove("show-actions");
    }
    wrap.classList.toggle("show-actions");
  });

  const copyBtn = document.createElement("button");
  copyBtn.type = "button";
  copyBtn.className = "msg-copy-btn";
  copyBtn.title = "Copy message";
  copyBtn.setAttribute("aria-label", "Copy message");
  copyBtn.innerHTML = ICONS.copy;
  copyBtn.addEventListener("click", () => {
    copyMessageText(item.text, copyBtn);
    setTimeout(() => wrap.classList.remove("show-actions"), 1450);
  });

  wrap.append(bubble, copyBtn);

  const queuedRow = document.createElement("div");
  queuedRow.className = "msg-queued-row";
  queuedRow.textContent = "Queued · sends on reconnect";
  queuedRow.hidden = item.state !== "queued";

  const errRow = document.createElement("div");
  errRow.className = "msg-error-row";
  errRow.hidden = item.state !== "error";
  const errLabel = document.createElement("span");
  errLabel.textContent = "Not sent";
  const retryBtn = document.createElement("button");
  retryBtn.type = "button";
  retryBtn.className = "text-btn";
  retryBtn.textContent = "Retry";
  retryBtn.addEventListener("click", () => {
    if (session && !session.closed) {
      void session.retryText(item);
    } else if (lastPeerAddress && !connecting) {
      void connectToPeer(lastPeerAddress);
    }
  });
  errRow.append(errLabel, retryBtn);

  row.append(wrap, queuedRow, errRow);
  item.refs = { root: row, bubble, time, statusIcon, queuedRow, errRow, errLabel, retryBtn };
  appendTimelineRow(item, row, stick);
}

function updateTextMessage(item) {
  const refs = item.refs;
  if (!refs) return;
  refs.root.dataset.state = item.state || "sent";
  if (refs.time) refs.time.textContent = fmtClock(item.ts);
  if (refs.statusIcon) {
    const html = renderMsgStatusIcon(item);
    refs.statusIcon.innerHTML = html;
    refs.statusIcon.hidden = !html;
  }
  if (refs.queuedRow) {
    refs.queuedRow.hidden = item.state !== "queued";
  }
  if (refs.errRow) {
    refs.errRow.hidden = item.state !== "error";
    if (refs.errLabel) refs.errLabel.textContent = item.error ? `Not sent · ${item.error}` : "Not sent";
  }
  updateTransferCounts();
}

function addTransferRow(item) {
  item.kind = "file";
  item.ts = item.ts || Date.now();
  const stick = isNearBottom();

  const row = document.createElement("div");
  row.className = "chat-row";
  row.dataset.dir = item.dir;
  row.dataset.kind = "file";
  row.dataset.state = item.state;

  const card = document.createElement("div");
  card.className = "file-item";
  card.dataset.dir = item.dir;
  card.dataset.state = item.state;

  let photo = null;
  if (item.previewUrl || item.thumb) {
    card.classList.add("is-photo");
    photo = renderPhotoWrap(item);
    if (photo) card.append(photo);
  }

  const inner = document.createElement("div");
  inner.className = "file-row";

  const thumb = renderThumbElement(item);

  const main = document.createElement("div");
  main.className = "file-main";

  const name = document.createElement("div");
  name.className = "file-name";
  name.textContent = item.name;
  name.title = item.name;

  const meta = document.createElement("div");
  meta.className = "file-meta";
  const dirPill = document.createElement("span");
  dirPill.className = "dir-pill";
  dirPill.innerHTML = `${item.dir === "in" ? ICONS.arrowIn : ICONS.arrowOut}<span>${item.dir === "in" ? "Received" : "Sent"}</span>`;
  const dot = document.createElement("span");
  dot.textContent = "·";
  const size = document.createElement("span");
  size.textContent = fmtBytes(item.size);
  meta.append(dirPill, dot, size);

  const progress = document.createElement("div");
  progress.className = "progress";
  const bar = document.createElement("div");
  bar.className = "bar";
  progress.append(bar);

  const status = document.createElement("div");
  status.className = "file-status";

  main.append(name, meta, progress, status);

  const actions = document.createElement("div");
  actions.className = "file-actions";

  let saveBtn = null;
  let discardBtn = null;
  if (item.dir === "in") {
    saveBtn = document.createElement("button");
    saveBtn.type = "button";
    saveBtn.className = "btn btn-sm btn-primary";
    saveBtn.innerHTML = `${ICONS.download}<span>Save</span>`;
    saveBtn.addEventListener("click", () => { void acceptIncomingFile(item); });

    discardBtn = document.createElement("button");
    discardBtn.type = "button";
    discardBtn.className = "text-btn subtle";
    discardBtn.textContent = "Discard";
    discardBtn.addEventListener("click", () => { void rejectIncomingFile(item); });
    actions.append(saveBtn, discardBtn);
  }

  const pauseBtn = document.createElement("button");
  pauseBtn.type = "button";
  pauseBtn.className = "text-btn subtle";
  pauseBtn.textContent = "Pause";
  pauseBtn.hidden = true;
  pauseBtn.addEventListener("click", () => { void session?.pauseTransfer(item); });

  const resumeBtn = document.createElement("button");
  resumeBtn.type = "button";
  resumeBtn.className = "btn btn-sm btn-primary";
  resumeBtn.textContent = "Resume";
  resumeBtn.hidden = true;
  resumeBtn.addEventListener("click", () => { void session?.resumeTransfer(item); });

  const cancelBtn = document.createElement("button");
  cancelBtn.type = "button";
  cancelBtn.className = "text-btn subtle";
  cancelBtn.textContent = "Cancel";
  cancelBtn.hidden = true;
  cancelBtn.addEventListener("click", () => {
    if (session && !session.closed) {
      void session.cancelTransfer(item);
    } else {
      cleanupItemStorage(item);
      item.state = "error";
      item.error = "Cancelled";
      updateTransferItem(item);
    }
  });
  actions.append(pauseBtn, resumeBtn, cancelBtn);

  const doneIcon = document.createElement("span");
  doneIcon.className = "status-icon";
  doneIcon.innerHTML = ICONS.check;
  doneIcon.hidden = true;
  doneIcon.setAttribute("aria-hidden", "true");
  actions.append(doneIcon);

  inner.append(thumb, main, actions);
  card.append(inner);

  const time = document.createElement("span");
  time.className = "chat-time";
  time.textContent = fmtClock(item.ts);

  row.append(card, time);
  item.refs = { root: row, card, photo, thumb, bar, status, saveBtn, discardBtn, pauseBtn, resumeBtn, cancelBtn, doneIcon, dirPill, time };
  appendTimelineRow(item, row, stick);
  updateTransferItem(item);
}

function updateTransferItem(item) {
  const refs = item.refs;
  if (!refs) return;
  refs.root.dataset.state = item.state;
  if (refs.card) refs.card.dataset.state = item.state;
  const connected = Boolean(session && !session.closed);
  let statusText = transferStatusText(item);
  if (!connected && item.state === "waiting") {
    statusText = item.dir === "out" ? "Waiting for reconnect" : "Reconnect to save";
  }
  refs.status.textContent = statusText;
  if (refs.saveBtn) refs.saveBtn.hidden = !connected || item.state !== "waiting";
  if (refs.discardBtn) refs.discardBtn.hidden = !connected || item.state !== "waiting";
  if (refs.pauseBtn) refs.pauseBtn.hidden = !connected || (item.state !== "sending" && item.state !== "receiving");
  if (refs.resumeBtn) refs.resumeBtn.hidden = !connected || item.state !== "paused";
  if (refs.cancelBtn) {
    const showCancel = item.state === "sending" || item.state === "receiving" || item.state === "paused" || (item.dir === "out" && item.state === "waiting");
    refs.cancelBtn.hidden = !showCancel;
  }
  if (refs.doneIcon) refs.doneIcon.hidden = item.state !== "done";
  if (refs.dirPill) {
    const label = refs.dirPill.querySelector("span");
    if (label) {
      if (item.dir === "in") {
        const map = {
          done: "Received",
          paused: "Paused",
          error: item.error === "Cancelled" ? "Cancelled" : "Failed",
          rejected: "Declined",
          finishing: "Saving",
        };
        label.textContent = map[item.state] || "Incoming";
      } else {
        const map = {
          done: "Sent",
          paused: "Paused",
          error: item.error === "Cancelled" ? "Cancelled" : "Failed",
          rejected: "Declined",
          waiting: connected ? "Pending" : "Paused",
        };
        label.textContent = map[item.state] || "Sending";
      }
    }
  }
  let pct = 0;
  if (item.state === "done") pct = 100;
  else if (item.size > 0) pct = Math.min(100, (item.transferred / item.size) * 100);
  else if (item.state === "sending" || item.state === "receiving") pct = 100;
  refs.bar.style.width = `${pct}%`;
  if (previewCurrentItem === item && ui.previewDialog.open) syncPreviewAction(item);
  updateTransferCounts();
}

function syncTimelineGrouping() {
  for (const el of ui.chatLog.querySelectorAll(".chat-day")) el.remove();
  let prev = null;
  for (const item of timeline) {
    const row = item.refs?.root;
    if (!row) continue;
    const itemDay = dayKey(item.ts);
    const prevDay = prev ? dayKey(prev.ts) : null;
    if (itemDay !== prevDay) {
      const dayEl = document.createElement("div");
      dayEl.className = "chat-day";
      dayEl.dataset.day = itemDay;
      dayEl.textContent = fmtDayLabel(item.ts);
      ui.chatLog.insertBefore(dayEl, row);
      row.classList.remove("grouped");
    } else if (prev && prev.dir === item.dir) {
      row.classList.add("grouped");
      prev.refs?.root?.classList.add("has-next-same");
      if (prev.kind === "file" && prev.refs?.time && prev.state !== "error") prev.refs.time.hidden = true;
    } else {
      row.classList.remove("grouped");
    }
    row.classList.remove("has-next-same");
    if (item.refs?.time) item.refs.time.hidden = false;
    prev = item;
  }
}

function resetTimeline() {
  discardPendingReconnect();
  for (const t of timeline) {
    if (t.kind === "file") {
      cleanupItemStorage(t);
      revokeItemUrls(t);
    }
  }
  timeline.length = 0;
  seenIncomingIds.clear();
  ui.chatLog.replaceChildren();
  updateTransferCounts();
}

function clearFinishedTransfers() {
  for (let i = timeline.length - 1; i >= 0; i -= 1) {
    const t = timeline[i];
    const removable = t.kind === "text" || t.state === "done" || t.state === "error" || t.state === "rejected";
    if (removable) {
      if (t.kind === "text" && session?.unackedTexts) {
        session.unackedTexts.delete(t.msgId);
      }
      if (t.kind === "file") {
        cleanupItemStorage(t);
        revokeItemUrls(t);
      }
      t.refs?.root?.remove();
      timeline.splice(i, 1);
    }
  }
  syncTimelineGrouping();
  updateTransferCounts();
}

/* ---------- Bidirectional paired session ---------- */

class PairedSession {
  constructor(conn, reader) {
    this.conn = conn;
    this.reader = reader;
    this.peerNodeKey = conn.peerNodeKey;
    this.canonicalPeerKey = "";
    this.closed = false;
    this.outgoing = new Map(); // fileId -> item
    this.incoming = new Map(); // fileId -> item
    this.unackedTexts = new Map(); // msgId -> { item, sentAt, retries }
    this.priorityQueue = []; // [{ packet, resolve, reject }]
    this.activeOutgoing = []; // items currently streaming F_DATA
    this.rrCursor = 0;
    this.pumpRunning = false;
    this.pumpQueued = false;
    this._sendBuf = new Uint8Array(9 + CHUNK_SIZE_FAST);
    this._sendView = new DataView(this._sendBuf.buffer);
    this.lastRecvAt = performance.now();
    this.heartbeatTimer = null;
    this.livenessTimer = null;
    this.retryTimer = null;
    this.conn.onDerpReconnect = () => {
      if (!this.closed) {
        void this.sendFrame(F_PING, 0).catch(() => {});
        const now = performance.now();
        for (const entry of this.unackedTexts.values()) {
          entry.sentAt = now;
          entry.retries = 0;
          this.writeTextFrame(entry.item);
        }
      }
    };
  }

  startTimers() {
    this.lastRecvAt = performance.now();
    this.sendHello();
    this.flushPendingTexts();
    void this.flushPendingTransfers();
    this.heartbeatTimer = setInterval(() => {
      if (this.closed) return;
      void this.sendFrame(F_PING, 0).catch(() => {});
    }, HEARTBEAT_MS);
    this.livenessTimer = setInterval(() => {
      if (this.closed) return;
      if (performance.now() - this.lastRecvAt >= HEARTBEAT_TIMEOUT_MS) {
        this.destroy(null, "Connection lost.");
      }
    }, 1000);
    this.retryTimer = setInterval(() => {
      if (this.closed) return;
      const now = performance.now();
      for (const [msgId, entry] of this.unackedTexts) {
        if (now - entry.sentAt < MSG_RETRY_MS) continue;
        if (entry.retries >= MSG_MAX_RETRIES) {
          this.unackedTexts.delete(msgId);
          if (currentTransportState() === "connecting") {
            entry.item.state = "queued";
            entry.item.error = null;
          } else {
            entry.item.state = "error";
            entry.item.error = "No reply";
          }
          updateTextMessage(entry.item);
          continue;
        }
        entry.retries += 1;
        entry.sentAt = now;
        this.writeTextFrame(entry.item);
      }
    }, 600);
  }

  sendHello() {
    if (this.closed || !listener?.address) return;
    const payload = encoder.encode(JSON.stringify({
      addr: listener.address,
      nodeKey: listener.nodeKey || "",
    }));
    void this.sendFrame(F_HELLO, 0, payload).catch(() => {});
  }

  writeTextFrame(item) {
    const payload = encoder.encode(JSON.stringify({
      id: item.msgId,
      text: item.text,
      ts: item.ts,
    }));
    void this.sendFrame(F_TEXT, item.msgId, payload).catch((err) => {
      if (this.closed) {
        item.state = "queued";
        item.error = null;
        updateTextMessage(item);
      } else if (!this.unackedTexts.has(item.msgId)) {
        item.state = "error";
        item.error = err?.message || "Send failed";
        updateTextMessage(item);
      }
    });
  }

  retryText(item) {
    if (this.closed || !item || item.kind !== "text" || item.dir !== "out") return;
    item.state = "sending";
    item.error = null;
    updateTextMessage(item);
    this.unackedTexts.set(item.msgId, { item, sentAt: performance.now(), retries: 0 });
    this.writeTextFrame(item);
  }

  flushPendingTexts() {
    // Re-send any unacked or failed outgoing text messages from earlier in the same-peer chat.
    const now = performance.now();
    for (const item of timeline) {
      if (item.kind === "text" && item.dir === "out" && item.state !== "sent") {
        item.state = "sending";
        item.error = null;
        updateTextMessage(item);
        this.unackedTexts.set(item.msgId, { item, sentAt: now, retries: 0 });
        this.writeTextFrame(item);
      }
    }
  }

  findOutgoingByTid(tid, fileId = null) {
    if (tid) {
      for (const it of this.outgoing.values()) {
        if (it.tid === tid) return it;
      }
      for (const it of timeline) {
        if (it.kind === "file" && it.dir === "out" && it.tid === tid) return it;
      }
    }
    if (fileId !== null) return this.outgoing.get(fileId) || null;
    return null;
  }

  findIncomingByTid(tid, fileId = null) {
    if (tid) {
      for (const it of this.incoming.values()) {
        if (it.tid === tid) return it;
      }
      for (const it of timeline) {
        if (it.kind === "file" && it.dir === "in" && it.tid === tid) return it;
      }
    }
    if (fileId !== null) return this.incoming.get(fileId) || null;
    return null;
  }

  async flushPendingTransfers() {
    for (const item of timeline) {
      if (this.closed || item.kind !== "file") continue;
      if (item.dir === "out") {
        if (item.state === "waiting" && item.file) {
          this.outgoing.set(item.fileId, item);
          const meta = { name: item.name, size: item.size, type: item.type, ts: item.ts, tid: item.tid };
          if (item.thumb) meta.thumb = item.thumb;
          void this.sendFrame(F_OFFER, item.fileId, encoder.encode(JSON.stringify(meta))).catch(() => {});
        } else if (item.state === "paused" && item.file) {
          // Wait for receiver's F_RESUME offset; show Resume/Cancel buttons cleanly.
          this.outgoing.set(item.fileId, item);
          updateTransferItem(item);
        }
      } else if (item.dir === "in") {
        if (item.state === "waiting") {
          this.incoming.set(item.fileId, item);
          updateTransferItem(item);
        } else if (item.state === "paused") {
          this.incoming.set(item.fileId, item);
          if (item.flushPromise) {
            await item.flushPromise.catch(() => {});
            if (this.closed) return;
          }
          if (item.writtenBytes >= item.size && (item.size === 0 || item.writable || item.opfsHandle || item.chunks?.length)) {
            item.transferred = item.writtenBytes;
            item.state = "finishing";
            void this.finishIncomingFile(item);
            continue;
          }
          if (item.autoResume) {
            await this.resumeTransfer(item);
          } else {
            updateTransferItem(item);
          }
        }
      }
    }
  }

  flushWriteBatch(item) {
    if (!item || !item.writable || !item.writeBatch || !item.writeBatch.length) return;
    const batch = item.writeBatch;
    const batchLen = item.writeBatchLen;
    item.writeBatch = [];
    item.writeBatchLen = 0;
    let chunk;
    if (batch.length === 1) {
      chunk = batch[0];
    } else {
      chunk = new Uint8Array(batchLen);
      let off = 0;
      for (const b of batch) {
        chunk.set(b, off);
        off += b.length;
      }
    }
    item.pendingWriteBytes += batchLen;
    item.writeChain = item.writeChain
      .then(async () => {
        if (!item.writable || item.writeAborted) return;
        await item.writable.write(chunk);
        item.writtenBytes += batchLen;
      })
      .catch((err) => {
        if (!item.writeError) item.writeError = err?.message || String(err);
      })
      .finally(() => {
        item.pendingWriteBytes = Math.max(0, item.pendingWriteBytes - batchLen);
      });
  }

  reportProgress(item, force = false) {
    if (this.closed || item.dir !== "in" || item.state !== "receiving") return;
    const now = performance.now();
    if (!force && now - (item.lastProgAt || 0) < PROG_REPORT_MS) return;
    item.lastProgAt = now;
    const payload = encoder.encode(JSON.stringify({ tid: item.tid, bytes: item.writtenBytes }));
    void this.sendFrame(F_PROG, item.fileId, payload).catch(() => {});
  }

  async pauseTransfer(item, { fromRemote = false } = {}) {
    if (!item || item.kind !== "file") return;
    if (item.dir === "out") {
      if (item.state !== "sending") return;
      item.gen = (item.gen || 0) + 1;
      item.state = "paused";
      item.manualPause = true;
      item.autoResume = false;
      item.pauseReason = fromRemote ? "Paused by peer" : "";
      item.slab = null;
      item.prefetch = null;
      const idx = this.activeOutgoing.indexOf(item);
      if (idx >= 0) this.activeOutgoing.splice(idx, 1);
      updateTransferItem(item);
      if (!fromRemote && !this.closed) {
        void this.sendFrame(F_PAUSE, item.fileId, encoder.encode(JSON.stringify({ tid: item.tid }))).catch(() => {});
      }
      return;
    }
    if (item.state !== "receiving") return;
    item.gen = (item.gen || 0) + 1;
    item.state = "paused";
    item.manualPause = true;
    item.autoResume = false;
    item.pauseReason = fromRemote ? "Paused by peer" : "";
    if (!fromRemote && !this.closed) {
      void this.sendFrame(F_PAUSE, item.fileId, encoder.encode(JSON.stringify({ tid: item.tid }))).catch(() => {});
    }
    if (item.writable) {
      this.flushWriteBatch(item);
      item.flushPromise = item.writeChain.finally(() => {
        item.transferred = item.writtenBytes;
        item.stagedBytes = item.writtenBytes;
        updateTransferItem(item);
      });
      await item.flushPromise.catch(() => {});
    } else {
      item.transferred = item.writtenBytes;
      item.stagedBytes = item.writtenBytes;
    }
    updateTransferItem(item);
  }

  async resumeTransfer(item) {
    if (this.closed || !item || item.kind !== "file" || item.state !== "paused") return;
    if (item.dir === "out") {
      if (!item.file) return;
      item.manualPause = false;
      item.autoResume = true;
      item.pauseReason = "";
      this.outgoing.set(item.fileId, item);
      // Ask receiver for its exact flushed byte offset before restarting stream.
      void this.sendFrame(F_RESUME, item.fileId, encoder.encode(JSON.stringify({ tid: item.tid, offset: -1 }))).catch(() => {});
      updateTransferItem(item);
      return;
    }
    // Receiver side: ensure previous writes are flushed and seek to exact offset.
    if (item.flushPromise) {
      await item.flushPromise.catch(() => {});
      if (this.closed || item.state !== "paused") return;
    }
    if (item.writtenBytes >= item.size && (item.size === 0 || item.writable || item.opfsHandle || item.chunks?.length)) {
      item.transferred = item.writtenBytes;
      item.state = "finishing";
      void this.finishIncomingFile(item);
      return;
    }
    const offset = item.writtenBytes || 0;
    try {
      if (item.writable && !item.writeAborted) {
        if (typeof item.writable.seek === "function") await item.writable.seek(offset);
      } else if (item.opfsHandle) {
        item.writable = await item.opfsHandle.createWritable({ keepExistingData: true });
        if (typeof item.writable.seek === "function") await item.writable.seek(offset);
      } else if (item.saveHandle) {
        item.writable = await item.saveHandle.createWritable({ keepExistingData: true });
        if (typeof item.writable.seek === "function") await item.writable.seek(offset);
      } else {
        truncateMemoryChunks(item, offset);
      }
    } catch (err) {
      await this.failIncomingFile(item, err?.message || String(err));
      return;
    }
    if (this.closed || item.state !== "paused") return;
    // Rotate fileId on resume so any stale in-flight F_DATA from before pause is dropped cleanly.
    const oldFileId = item.fileId;
    this.incoming.delete(oldFileId);
    let freshFileId = nextFileId++;
    while (freshFileId === oldFileId || this.incoming.has(freshFileId)) {
      freshFileId = nextFileId++;
    }
    item.fileId = freshFileId;
    item.gen = (item.gen || 0) + 1;
    item.writeAborted = false;
    item.writeError = null;
    item.writeBatch = [];
    item.writeBatchLen = 0;
    item.stagedBytes = offset;
    item.transferred = offset;
    item.manualPause = false;
    item.autoResume = true;
    item.pauseReason = "";
    item.startedAt = performance.now();
    item.meter = new RateMeter();
    item.meter.sample(offset);
    item.state = "receiving";
    this.incoming.set(item.fileId, item);
    updateTransferItem(item);
    try {
      await this.sendFrame(F_RESUME, item.fileId, encoder.encode(JSON.stringify({ tid: item.tid, offset })));
    } catch (err) {
      item.state = "paused";
      item.pauseReason = "Connection lost";
      updateTransferItem(item);
    }
  }

  async cancelTransfer(item) {
    if (!item || item.kind !== "file") return;
    item.gen = (item.gen || 0) + 1;
    if (item.dir === "out") {
      item.sendDone = true;
      item.slab = null;
      item.prefetch = null;
      item.state = "error";
      item.error = "Cancelled";
      const idx = this.activeOutgoing.indexOf(item);
      if (idx >= 0) this.activeOutgoing.splice(idx, 1);
      this.outgoing.delete(item.fileId);
      updateTransferItem(item);
      if (!this.closed) {
        void this.sendFrame(F_CANCEL, item.fileId, encoder.encode(JSON.stringify({ tid: item.tid, error: "Cancelled by sender" }))).catch(() => {});
      }
      return;
    }
    const cancelFileId = item.fileId;
    item.writeAborted = true;
    item.state = "error";
    item.error = "Cancelled";
    this.incoming.delete(cancelFileId);
    updateTransferItem(item);
    // Notify sender immediately before waiting for disk writes to unwind.
    if (!this.closed) {
      void this.sendFrame(F_CANCEL, cancelFileId, encoder.encode(JSON.stringify({ tid: item.tid, error: "Cancelled by peer" }))).catch(() => {});
    }
    if (item.writeChain) await item.writeChain.catch(() => {});
    cleanupItemStorage(item);
  }

  schedulePump() {
    if (this.closed || this.pumpRunning || this.pumpQueued) return;
    this.pumpQueued = true;
    queueMicrotask(() => {
      this.pumpQueued = false;
      if (!this.closed && !this.pumpRunning) {
        void this.pump();
      }
    });
  }

  startPrefetch(item) {
    if (!item || item.prefetch || item.sendDone || item.state !== "sending") return;
    const off = item.slab ? item.slabOff + item.slab.length : item.sendOff;
    if (off >= item.size) return;
    const end = Math.min(off + READ_SLAB_BYTES, item.size);
    item.prefetchOff = off;
    item.prefetch = item.file.slice(off, end).arrayBuffer();
  }

  pickNextOutgoing() {
    // Drop completed/cancelled items.
    for (let i = this.activeOutgoing.length - 1; i >= 0; i--) {
      const it = this.activeOutgoing[i];
      if (it.state !== "sending" || it.sendDone) {
        it.slab = null;
        it.prefetch = null;
        this.activeOutgoing.splice(i, 1);
      }
    }
    if (!this.activeOutgoing.length) return null;

    // Small-file fast lane: shortest remaining <= 256 KB jumps ahead of large transfers.
    let bestSmall = null;
    let bestRem = Infinity;
    for (const it of this.activeOutgoing) {
      const rem = it.size - it.sendOff;
      if (rem <= SMALL_FILE_PRIORITY_BYTES && rem < bestRem) {
        bestRem = rem;
        bestSmall = it;
      }
    }
    if (bestSmall) return bestSmall;

    // Large files share the wire round-robin by chunk quantum.
    const idx = this.rrCursor % this.activeOutgoing.length;
    this.rrCursor = (idx + 1) % this.activeOutgoing.length;
    return this.activeOutgoing[idx];
  }

  async drainPriority() {
    while (this.priorityQueue.length && !this.closed) {
      const entry = this.priorityQueue.shift();
      try {
        await this.conn.write(entry.packet, { priority: entry.priority !== false });
        entry.resolve();
      } catch (err) {
        entry.reject(err);
      }
    }
  }

  async readSlabChunk(item, chunkSize) {
    // Fast path: serve directly from the in-memory 1 MB slab (zero Blob IPC).
    if (item.slab && item.sendOff >= item.slabOff && item.sendOff < item.slabOff + item.slab.length) {
      const rel = item.sendOff - item.slabOff;
      const take = Math.min(chunkSize, item.slab.length - rel);
      return item.slab.subarray(rel, rel + take);
    }
    // Refill slab using prefetched 1 MB read when aligned.
    let buf;
    if (item.prefetch && item.prefetchOff === item.sendOff) {
      const p = item.prefetch;
      item.prefetch = null;
      buf = await p;
    } else {
      const end = Math.min(item.sendOff + READ_SLAB_BYTES, item.size);
      item.prefetch = null;
      buf = await item.file.slice(item.sendOff, end).arrayBuffer();
    }
    item.slabOff = item.sendOff;
    item.slab = new Uint8Array(buf);
    this.startPrefetch(item);
    const take = Math.min(chunkSize, item.slab.length);
    return item.slab.subarray(0, take);
  }

  async pump() {
    if (this.pumpRunning) return;
    this.pumpRunning = true;
    try {
      while (!this.closed) {
        if (this.priorityQueue.length) {
          await this.drainPriority();
          continue;
        }
        const item = this.pickNextOutgoing();
        if (!item) break;
        const gen = item.gen || 0;
        const chunkSize = currentTransportState() === "derp" ? CHUNK_SIZE_DERP : CHUNK_SIZE_FAST;
        try {
          if (item.size === 0) {
            item.sendDone = true;
            await this.conn.write(packFrame(F_DATA, item.fileId, new Uint8Array(0)));
            continue;
          }
          const bytes = await this.readSlabChunk(item, chunkSize);
          if (this.closed || item.state !== "sending" || (item.gen || 0) !== gen) continue;

          // If a control frame arrived while reading from disk, flush it first.
          if (this.priorityQueue.length) {
            await this.drainPriority();
            if (this.closed || item.state !== "sending" || (item.gen || 0) !== gen) continue;
          }

          const sendFileId = item.fileId;
          const nextOff = item.sendOff + bytes.length;
          const savedOff = item.sendOff;
          item.sendOff = nextOff;
          if (item.slab && nextOff >= item.slabOff + item.slab.length) {
            item.slab = null;
          }

          // Reuse contiguous scratch buffer to avoid per-chunk frame allocations.
          const frameLen = 9 + bytes.length;
          if (this._sendBuf.length < frameLen) {
            this._sendBuf = new Uint8Array(frameLen);
            this._sendView = new DataView(this._sendBuf.buffer);
          }
          this._sendBuf[0] = F_DATA;
          this._sendView.setUint32(1, sendFileId >>> 0, false);
          this._sendView.setUint32(5, bytes.length, false);
          this._sendBuf.set(bytes, 9);
          const frame = this._sendBuf.subarray(0, frameLen);

          try {
            await this.conn.write(frame);
          } catch (writeErr) {
            if ((item.gen || 0) === gen) item.sendOff = savedOff;
            throw writeErr;
          }

          if ((item.gen || 0) !== gen || item.state !== "sending") continue;
          item.transferred = nextOff;
          item.rate = item.meter.sample(nextOff);
          const now = performance.now();
          if (now - item.lastUi > 80 || nextOff >= item.size) {
            item.lastUi = now;
            updateTransferItem(item);
          }
          if (nextOff >= item.size) {
            item.sendDone = true;
          }
        } catch (err) {
          if ((item.gen || 0) !== gen || item.state !== "sending") continue;
          item.sendDone = true;
          item.prefetch = null;
          item.state = "error";
          item.error = err?.message || String(err);
          updateTransferItem(item);
          this.outgoing.delete(item.fileId);
          if (!this.closed) {
            this.priorityQueue.push({
              packet: packFrame(F_CANCEL, item.fileId, encoder.encode(JSON.stringify({ tid: item.tid, error: item.error }))),
              resolve: () => {},
              reject: () => {},
            });
          }
        }
      }
    } finally {
      this.pumpRunning = false;
      if (!this.closed && (this.priorityQueue.length || this.activeOutgoing.length)) {
        this.schedulePump();
      }
    }
  }

  sendFrame(type, fileId, payload, { priority = type !== F_DATA } = {}) {
    if (this.closed) return Promise.reject(new Error("Disconnected"));
    const packet = packFrame(type, fileId, payload);
    return new Promise((resolve, reject) => {
      this.priorityQueue.push({ packet, priority, resolve, reject });
      this.schedulePump();
    });
  }

  async startReadLoop() {
    let intentionalBye = false;
    let disconnectMsg = "Connection lost.";
    this.startTimers();
    try {
      while (!this.closed) {
        const hdr = await this.reader.readExact(9);
        if (hdr === null) break;
        this.lastRecvAt = performance.now();
        const type = hdr[0];
        const view = new DataView(hdr.buffer, hdr.byteOffset, 9);
        const fileId = view.getUint32(1, false);
        const len = view.getUint32(5, false);
        if (len > MAX_FRAME_LEN) throw new Error("Received oversized frame");
        const payload = len > 0 ? await this.reader.readExact(len) : new Uint8Array(0);
        if (payload === null) throw new Error("Stream ended mid-frame");

        if (type === F_BYE) {
          intentionalBye = true;
          disconnectMsg = "Peer disconnected.";
          break;
        }
        await this.dispatch(type, fileId, payload);
      }
    } catch (err) {
      const msg = String(err?.message || err || "");
      const isNormalDrop = /Peer disconnected|Connection lost|Connection closed|Receiver is offline|stopped responding|WebRTC connection/i.test(msg);
      if (isNormalDrop) {
        disconnectMsg = "Connection lost.";
      } else if (!this.closed && !intentionalBye) {
        showAlert(`Connection lost: ${msg}`);
      }
    } finally {
      if (session === this) {
        if (this.localBye) {
          this.destroy(null, "Session ended.", "bye");
        } else {
          const cleanBye = intentionalBye || Boolean(this.conn.peerClosedBye);
          this.destroy(null, cleanBye ? "Peer disconnected." : disconnectMsg);
        }
      }
    }
  }

  async dispatch(type, fileId, payload) {
    if (type === F_PING) {
      void this.sendFrame(F_PONG, fileId).catch(() => {});
      return;
    }

    if (type === F_PONG) {
      return;
    }

    if (type === F_HELLO) {
      let info;
      try { info = JSON.parse(decoder.decode(payload)); } catch { return; }
      const incomingNodeKey = typeof info?.nodeKey === "string" && info.nodeKey && info.nodeKey.length < 128 ? info.nodeKey : "";
      if (pendingReconnect && pendingReconnect.session === this) {
        if (incomingNodeKey && incomingNodeKey === pendingReconnect.peerNodeKey) {
          restorePendingReconnect(this);
        } else {
          discardPendingReconnect();
        }
      }
      if (info && typeof info.addr === "string" && info.addr.length < 512 && !/\s/.test(info.addr) && (isJsAddress(info.addr) || info.addr.startsWith("tc"))) {
        lastPeerAddress = info.addr;
      }
      if (incomingNodeKey) {
        this.canonicalPeerKey = incomingNodeKey;
        lastPeerNodeKey = incomingNodeKey;
      }
      syncView();
      return;
    }

    if (type === F_MSG_ACK) {
      let info;
      try { info = JSON.parse(decoder.decode(payload)); } catch { return; }
      const id = info?.id ?? fileId;
      const entry = this.unackedTexts.get(id);
      if (entry) {
        this.unackedTexts.delete(id);
        entry.item.state = "sent";
        entry.item.error = null;
        updateTextMessage(entry.item);
      }
      return;
    }

    if (type === F_TEXT) {
      let msg;
      try { msg = JSON.parse(decoder.decode(payload)); } catch { return; }
      if (!msg || typeof msg.text !== "string") return;
      const text = msg.text.replace(/\r\n?/g, "\n").trim();
      if (!text || text.length > MAX_TEXT_LEN) return;
      const msgId = msg.id ?? fileId;
      const dedupKey = `${this.canonicalPeerKey || lastPeerNodeKey || this.peerNodeKey || ""}:${msgId}`;
      if (!seenIncomingIds.has(dedupKey)) {
        seenIncomingIds.add(dedupKey);
        while (seenIncomingIds.size > MAX_SEEN_INCOMING_IDS) {
          const oldest = seenIncomingIds.values().next().value;
          if (oldest === undefined) break;
          seenIncomingIds.delete(oldest);
        }
        const ts = typeof msg.ts === "number" && Number.isFinite(msg.ts) ? msg.ts : Date.now();
        addTextMessage({
          kind: "text",
          dir: "in",
          msgId,
          text,
          ts,
          state: "sent",
          error: null,
          refs: null,
        });
      }
      // Always acknowledge (even for duplicates) so the sender's retry loop stops cleanly.
      void this.sendFrame(F_MSG_ACK, msgId, encoder.encode(JSON.stringify({ id: msgId }))).catch(() => {});
      return;
    }

    if (type === F_OFFER) {
      let meta;
      try { meta = JSON.parse(decoder.decode(payload)); } catch { return; }
      if (!meta || typeof meta.name !== "string" || !Number.isSafeInteger(meta.size) || meta.size < 0) return;
      const tid = typeof meta.tid === "string" && TID_RE.test(meta.tid) ? meta.tid.toLowerCase() : makeTransferId();
      const existing = this.findIncomingByTid(tid);
      if (existing) {
        if (existing.state === "waiting" || existing.state === "paused") {
          const clash = this.incoming.get(fileId);
          if (clash && clash !== existing) return;
          if (existing.fileId !== fileId) this.incoming.delete(existing.fileId);
          existing.fileId = fileId;
          this.incoming.set(fileId, existing);
          updateTransferItem(existing);
        }
        return;
      }
      const clash = this.incoming.get(fileId);
      if (clash) return;
      const ts = typeof meta.ts === "number" && Number.isFinite(meta.ts) ? meta.ts : Date.now();
      const item = {
        kind: "file",
        dir: "in",
        fileId,
        tid,
        gen: 0,
        name: cleanFilename(meta.name),
        size: meta.size,
        type: typeof meta.type === "string" ? meta.type : "application/octet-stream",
        thumb: validateThumbDataUrl(meta.thumb),
        previewUrl: null,
        previewFailed: false,
        ts,
        state: "waiting",
        transferred: 0,
        writtenBytes: 0,
        stagedBytes: 0,
        rate: 0,
        elapsedMs: 0,
        error: null,
        pauseReason: "",
        manualPause: false,
        autoResume: true,
        storage: null,
        saveHandle: null,
        opfsName: null,
        opfsHandle: null,
        writable: null,
        writeAborted: false,
        writeChain: Promise.resolve(),
        flushPromise: null,
        writeBatch: [],
        writeBatchLen: 0,
        pendingWriteBytes: 0,
        writeError: null,
        lastProgAt: 0,
        chunks: [],
        meter: null,
        startedAt: 0,
        lastUi: 0,
        refs: null,
      };
      this.incoming.set(fileId, item);
      addTransferRow(item);
      return;
    }

    if (type === F_ACCEPT) {
      let info = null;
      if (payload.length) {
        try { info = JSON.parse(decoder.decode(payload)); } catch {}
      }
      const item = this.findOutgoingByTid(info?.tid, fileId);
      if (!item || (item.state !== "waiting" && item.state !== "paused")) return;
      const offset = Number.isSafeInteger(info?.offset) && info.offset >= 0 && info.offset <= item.size ? info.offset : 0;
      if (item.fileId !== fileId) this.outgoing.delete(item.fileId);
      item.fileId = fileId;
      item.gen = (item.gen || 0) + 1;
      this.outgoing.set(fileId, item);
      item.state = "sending";
      item.manualPause = false;
      item.autoResume = true;
      item.pauseReason = "";
      item.startedAt = performance.now();
      item.meter = new RateMeter();
      item.meter.sample(offset);
      item.sendOff = offset;
      item.transferred = offset;
      item.ackBytes = offset;
      item.sendDone = false;
      item.prefetch = null;
      item.prefetchOff = -1;
      item.slab = null;
      item.slabOff = -1;
      updateTransferItem(item);
      if (!this.activeOutgoing.includes(item)) this.activeOutgoing.push(item);
      this.startPrefetch(item);
      this.schedulePump();
      return;
    }

    if (type === F_RESUME) {
      let info = null;
      try { info = JSON.parse(decoder.decode(payload)); } catch { return; }
      const tid = typeof info?.tid === "string" ? info.tid : null;
      const offset = info?.offset;
      if (offset === -1) {
        // Sender is ready to resume — reply with receiver's exact flushed offset.
        const inc = this.findIncomingByTid(tid, fileId);
        if (!inc || inc.state === "error" || inc.state === "rejected" || inc.state === "done") {
          void this.sendFrame(F_CANCEL, fileId, encoder.encode(JSON.stringify({ tid, error: "Transfer no longer available" }))).catch(() => {});
          return;
        }
        if (inc.state === "paused") {
          inc.autoResume = true;
          inc.manualPause = false;
          void this.resumeTransfer(inc);
        } else if (inc.state === "receiving") {
          void this.sendFrame(F_RESUME, inc.fileId, encoder.encode(JSON.stringify({ tid: inc.tid, offset: inc.writtenBytes }))).catch(() => {});
        }
        return;
      }
      const item = this.findOutgoingByTid(tid, fileId);
      if (!item || !item.file || !Number.isSafeInteger(offset) || offset < 0 || offset > item.size) return;
      if (item.state !== "paused" && item.state !== "waiting" && item.state !== "sending") return;
      if (item.fileId !== fileId) this.outgoing.delete(item.fileId);
      item.fileId = fileId;
      item.gen = (item.gen || 0) + 1;
      this.outgoing.set(fileId, item);
      item.state = "sending";
      item.manualPause = false;
      item.autoResume = true;
      item.pauseReason = "";
      item.startedAt = performance.now();
      item.meter = new RateMeter();
      item.meter.sample(offset);
      item.sendOff = offset;
      item.transferred = offset;
      item.ackBytes = offset;
      item.sendDone = false;
      item.prefetch = null;
      item.prefetchOff = -1;
      item.slab = null;
      item.slabOff = -1;
      updateTransferItem(item);
      if (!this.activeOutgoing.includes(item)) this.activeOutgoing.push(item);
      this.startPrefetch(item);
      this.schedulePump();
      return;
    }

    if (type === F_PAUSE) {
      let info = null;
      try { info = JSON.parse(decoder.decode(payload)); } catch {}
      const tid = typeof info?.tid === "string" ? info.tid : null;
      const outItem = this.findOutgoingByTid(tid, fileId);
      if (outItem && outItem.state === "sending") {
        await this.pauseTransfer(outItem, { fromRemote: true });
        return;
      }
      const inItem = this.findIncomingByTid(tid, fileId);
      if (inItem && inItem.state === "receiving") {
        await this.pauseTransfer(inItem, { fromRemote: true });
      }
      return;
    }

    if (type === F_PROG) {
      let info = null;
      try { info = JSON.parse(decoder.decode(payload)); } catch { return; }
      const item = this.findOutgoingByTid(info?.tid, fileId);
      if (!item || item.state !== "sending") return;
      if (Number.isSafeInteger(info?.bytes) && info.bytes >= 0 && info.bytes <= item.size) {
        item.ackBytes = Math.max(item.ackBytes || 0, info.bytes);
      }
      return;
    }

    if (type === F_REJECT) {
      let info = null;
      if (payload.length) {
        try { info = JSON.parse(decoder.decode(payload)); } catch {}
      }
      const item = this.findOutgoingByTid(info?.tid, fileId);
      if (!item || item.state === "done" || item.state === "error") return;
      item.gen = (item.gen || 0) + 1;
      item.sendDone = true;
      item.slab = null;
      item.prefetch = null;
      const idx = this.activeOutgoing.indexOf(item);
      if (idx >= 0) this.activeOutgoing.splice(idx, 1);
      item.state = "rejected";
      updateTransferItem(item);
      this.outgoing.delete(item.fileId);
      return;
    }

    if (type === F_DATA) {
      const item = this.incoming.get(fileId);
      if (!item || item.state !== "receiving") return;
      if (item.writeError) {
        await this.failIncomingFile(item, item.writeError);
        return;
      }
      try {
        const n = payload.length;
        if (item.writable) {
          if (item.pendingWriteBytes >= MAX_INCOMING_PENDING_WRITE) {
            await item.writeChain;
            if (item.writeError) {
              await this.failIncomingFile(item, item.writeError);
              return;
            }
            if (item.state !== "receiving" || !item.writable) return;
          }
          // Copy only when payload is a tiny view into a much larger backing buffer.
          const view = payload.buffer.byteLength > payload.byteLength * 2 ? payload.slice() : payload;
          item.writeBatch.push(view);
          item.writeBatchLen += n;
          item.stagedBytes += n;
          if (item.writeBatchLen >= WRITE_BATCH_BYTES || item.stagedBytes >= item.size) {
            this.flushWriteBatch(item);
          }
        } else {
          item.chunks.push(payload.buffer.byteLength > payload.byteLength * 2 ? payload.slice() : payload);
          item.writtenBytes += n;
          item.stagedBytes += n;
        }
        item.transferred = item.stagedBytes;
        item.rate = item.meter.sample(item.transferred);
        const now = performance.now();
        if (now - item.lastUi > 80 || item.transferred >= item.size) {
          item.lastUi = now;
          updateTransferItem(item);
        }
        this.reportProgress(item, item.stagedBytes >= item.size);
        if (item.stagedBytes >= item.size) {
          item.state = "finishing";
          void this.finishIncomingFile(item);
        }
      } catch (err) {
        await this.failIncomingFile(item, err?.message || String(err));
      }
      return;
    }

    if (type === F_DONE) {
      let info = null;
      try { info = JSON.parse(decoder.decode(payload)); } catch {}
      const item = this.findOutgoingByTid(info?.tid, fileId);
      if (!item || item.state === "done" || item.state === "rejected") return;
      if (info?.ok && info.bytes === item.size) {
        item.state = "done";
        item.transferred = item.size;
        item.ackBytes = item.size;
        item.elapsedMs = item.startedAt ? performance.now() - item.startedAt : 0;
      } else {
        item.state = "error";
        item.error = info?.error || "Peer failed to save file";
      }
      item.gen = (item.gen || 0) + 1;
      item.sendDone = true;
      item.slab = null;
      item.prefetch = null;
      updateTransferItem(item);
      this.outgoing.delete(item.fileId);
      return;
    }

    if (type === F_CANCEL) {
      let info = null;
      try { info = JSON.parse(decoder.decode(payload)); } catch {}
      const tid = typeof info?.tid === "string" ? info.tid : null;
      const inItem = this.findIncomingByTid(tid, fileId);
      if (inItem) {
        inItem.writeAborted = true;
        inItem.state = "error";
        if (inItem.writeChain) await inItem.writeChain.catch(() => {});
        cleanupItemStorage(inItem);
        inItem.error = info?.error || "Cancelled by sender";
        updateTransferItem(inItem);
        this.incoming.delete(inItem.fileId);
        return;
      }
      const outItem = this.findOutgoingByTid(tid, fileId);
      if (outItem) {
        outItem.gen = (outItem.gen || 0) + 1;
        outItem.sendDone = true;
        outItem.slab = null;
        outItem.prefetch = null;
        const idx = this.activeOutgoing.indexOf(outItem);
        if (idx >= 0) this.activeOutgoing.splice(idx, 1);
        outItem.state = "error";
        outItem.error = info?.error || "Cancelled by peer";
        updateTransferItem(outItem);
        this.outgoing.delete(outItem.fileId);
      }
    }
  }

  async sendText(rawText) {
    if (this.closed) return;
    const text = String(rawText ?? "").replace(/\r\n?/g, "\n").trim();
    if (!text) return;
    if (text.length > MAX_TEXT_LEN) {
      showAlert(`Message is too long (max ${Math.round(MAX_TEXT_LEN / 1024)} KB).`);
      return;
    }
    const msgId = nextMsgId++;
    const ts = Date.now();
    const item = {
      kind: "text",
      dir: "out",
      msgId,
      text,
      ts,
      state: "sending",
      error: null,
      refs: null,
    };
    addTextMessage(item);
    this.unackedTexts.set(msgId, { item, sentAt: performance.now(), retries: 0 });
    this.writeTextFrame(item);
  }

  async offerFile(file) {
    if (this.closed) return;
    const fileId = nextFileId++;
    const tid = makeTransferId();
    const ts = Date.now();
    const previewUrl = isImageType(file.type, file.name) ? URL.createObjectURL(file) : null;
    const item = {
      kind: "file",
      dir: "out",
      fileId,
      tid,
      gen: 0,
      file,
      name: file.name || "file",
      size: file.size,
      type: file.type || "application/octet-stream",
      thumb: null,
      previewUrl,
      previewFailed: false,
      ts,
      state: "waiting",
      transferred: 0,
      ackBytes: 0,
      rate: 0,
      elapsedMs: 0,
      error: null,
      pauseReason: "",
      manualPause: false,
      autoResume: true,
      startedAt: 0,
      lastUi: 0,
      refs: null,
    };
    this.outgoing.set(fileId, item);
    addTransferRow(item);
    try {
      const thumb = await generateThumbnail(file);
      if (this.closed || item.state !== "waiting") return;
      item.thumb = thumb || null;
      const meta = { name: item.name, size: item.size, type: item.type, ts, tid };
      if (thumb) meta.thumb = thumb;
      await this.sendFrame(F_OFFER, fileId, encoder.encode(JSON.stringify(meta)));
    } catch (err) {
      if (this.closed || item.state !== "waiting") return;
      item.state = "error";
      item.error = err?.message || String(err);
      updateTransferItem(item);
      this.outgoing.delete(fileId);
    }
  }

  async finishIncomingFile(item) {
    if (item.stagedBytes !== item.size) {
      await this.failIncomingFile(item, `Received ${item.stagedBytes} of ${item.size} bytes`);
      return;
    }
    try {
      if (item.writable) {
        this.flushWriteBatch(item);
        if (item.writeChain) await item.writeChain;
        if (item.writeError) {
          await this.failIncomingFile(item, item.writeError);
          return;
        }
        if (item.writeAborted || item.state !== "finishing" || !item.writable) return;
        await item.writable.close();
        item.writable = null;
        item.transferred = item.writtenBytes;
        if (item.storage === "picker" && item.saveHandle) {
          if (isImageType(item.type, item.name) && typeof item.saveHandle.getFile === "function") {
            try {
              const savedFile = await item.saveHandle.getFile();
              if (item.writeAborted || item.state !== "finishing") return;
              item.previewUrl = URL.createObjectURL(savedFile);
              refreshThumb(item);
            } catch {}
          }
        } else if (item.storage === "opfs" && item.opfsHandle) {
          const file = await item.opfsHandle.getFile();
          if (item.writeAborted || item.state !== "finishing") return;
          const isImg = isImageType(item.type, item.name);
          if (isImg) {
            item.previewUrl = URL.createObjectURL(file);
            refreshThumb(item);
          }
          triggerDownload(file, item.name);
          // Keep OPFS backing file alive for image previews until cleanupItemStorage() runs.
          if (!isImg) {
            const partName = item.opfsName;
            item.opfsName = null;
            item.opfsHandle = null;
            if (partName) setTimeout(() => { void opfsRemovePart(partName); }, 60_000);
          }
        }
        item.saveHandle = null;
      } else {
        if (item.writeAborted || item.state !== "finishing") return;
        const blob = new Blob(item.chunks, { type: item.type });
        item.chunks = [];
        if (isImageType(item.type, item.name)) {
          item.previewUrl = URL.createObjectURL(blob);
          refreshThumb(item);
        }
        triggerDownload(blob, item.name);
      }
    } catch (err) {
      if (item.writeAborted) return;
      await this.failIncomingFile(item, err?.message || String(err));
      return;
    }
    item.elapsedMs = performance.now() - item.startedAt;
    item.rate = item.meter.sample(item.transferred);
    item.state = "done";
    updateTransferItem(item);
    this.incoming.delete(item.fileId);
    try {
      await this.sendFrame(F_DONE, item.fileId, encoder.encode(JSON.stringify({ tid: item.tid, ok: true, bytes: item.transferred })));
    } catch {}
  }

  async failIncomingFile(item, message) {
    item.writeAborted = true;
    item.state = "error";
    if (item.writeChain) await item.writeChain.catch(() => {});
    cleanupItemStorage(item);
    item.error = message;
    updateTransferItem(item);
    this.incoming.delete(item.fileId);
    try {
      await this.sendFrame(F_DONE, item.fileId, encoder.encode(JSON.stringify({ tid: item.tid, ok: false, error: message })));
    } catch {}
  }

  async disconnect() {
    if (this.closed) return;
    this.localBye = true;
    try {
      await this.sendFrame(F_BYE, 0);
      await this.conn.flushPendingDerp?.(350);
    } catch {}
    this.destroy(null, "Session ended.", "bye");
  }

  destroy(notice, endedText = null, closeReason = null) {
    if (this.closed) return;
    this.closed = true;
    this.conn.onDerpReconnect = null;
    if (this.heartbeatTimer) { clearInterval(this.heartbeatTimer); this.heartbeatTimer = null; }
    if (this.livenessTimer) { clearInterval(this.livenessTimer); this.livenessTimer = null; }
    if (this.retryTimer) { clearInterval(this.retryTimer); this.retryTimer = null; }
    for (const entry of this.priorityQueue) {
      entry.reject(new Error("Disconnected"));
    }
    this.priorityQueue.length = 0;
    this.activeOutgoing.length = 0;
    for (const entry of this.unackedTexts.values()) {
      if (entry.item.state === "sending") {
        entry.item.state = "queued";
        entry.item.error = null;
        updateTextMessage(entry.item);
      }
    }
    this.unackedTexts.clear();
    // Preserve partial transfers so reconnecting resumes seamlessly from exact flushed byte offset.
    for (const item of this.outgoing.values()) {
      item.slab = null;
      item.prefetch = null;
      item.gen = (item.gen || 0) + 1;
      if (item.state === "sending") {
        item.state = "paused";
        item.autoResume = !item.manualPause;
        if (!item.manualPause) item.pauseReason = "Waiting for reconnect";
        item.transferred = Math.min(item.transferred, item.ackBytes || item.transferred);
        updateTransferItem(item);
      }
    }
    for (const item of this.incoming.values()) {
      if (item.state === "receiving" || item.state === "finishing") {
        item.state = "paused";
        item.autoResume = !item.manualPause;
        if (!item.manualPause) item.pauseReason = "Waiting for reconnect";
        if (item.writable) {
          this.flushWriteBatch(item);
          item.flushPromise = item.writeChain.finally(() => {
            item.transferred = item.writtenBytes;
            item.stagedBytes = item.writtenBytes;
            updateTransferItem(item);
          });
        } else {
          item.transferred = item.writtenBytes;
          item.stagedBytes = item.writtenBytes;
        }
        updateTransferItem(item);
      } else if (item.state === "choosing") {
        item.state = "waiting";
        updateTransferItem(item);
      }
    }
    this.outgoing.clear();
    this.incoming.clear();
    void this.conn.close(closeReason).catch(() => {});
    if (session === this) {
      session = null;
      if (timeline.length > 0 && !closing) {
        sessionEnded = true;
        disconnectedLabel = endedText || "Connection lost.";
      } else {
        sessionEnded = false;
      }
    }
    for (const item of timeline) {
      if (item.kind === "file" && item.state === "waiting") {
        updateTransferItem(item);
      }
    }
    if (notice) showAlert(notice);
    syncView();
  }
}

async function acceptIncomingFile(item) {
  if (!session || item.state !== "waiting") return "skipped";
  clearAlert();
  item.state = "choosing";
  updateTransferItem(item);

  let writable = null;
  let saveHandle = null;
  let opfsName = null;
  let opfsHandle = null;
  let storage = "memory";

  if (typeof globalThis.showSaveFilePicker === "function") {
    try {
      saveHandle = await globalThis.showSaveFilePicker({ suggestedName: item.name });
      writable = await saveHandle.createWritable();
      storage = "picker";
    } catch (err) {
      if (err?.name === "AbortError") {
        item.state = "waiting";
        updateTransferItem(item);
        return "aborted";
      }
      saveHandle = null;
      writable = null;
    }
  }
  // Fallback to Origin Private File System on Android/Firefox/Safari so huge files stay off RAM.
  if (!writable && item.size > 0) {
    const part = await opfsCreatePart(item.tid || makeTransferId());
    if (part) {
      opfsName = part.name;
      opfsHandle = part.handle;
      writable = part.writable;
      storage = "opfs";
    }
  }
  if (!session || session.closed || item.state !== "choosing") {
    if (writable) await writable.abort().catch(() => {});
    if (opfsName) void opfsRemovePart(opfsName);
    return "aborted";
  }

  item.storage = storage;
  item.saveHandle = saveHandle;
  item.opfsName = opfsName;
  item.opfsHandle = opfsHandle;
  item.writable = writable;
  item.writeAborted = false;
  item.writeChain = Promise.resolve();
  item.flushPromise = null;
  item.writeBatch = [];
  item.writeBatchLen = 0;
  item.pendingWriteBytes = 0;
  item.writeError = null;
  item.writtenBytes = 0;
  item.stagedBytes = 0;
  item.transferred = 0;
  item.manualPause = false;
  item.autoResume = true;
  item.pauseReason = "";
  item.lastProgAt = 0;
  item.chunks = [];
  item.startedAt = performance.now();
  item.meter = new RateMeter();
  item.state = "receiving";
  updateTransferItem(item);

  try {
    await session.sendFrame(F_ACCEPT, item.fileId, encoder.encode(JSON.stringify({ tid: item.tid, offset: 0 })));
    if (item.size === 0) {
      item.state = "finishing";
      await session.finishIncomingFile(item);
    }
    return "ok";
  } catch (err) {
    await session.failIncomingFile(item, err?.message || String(err));
    return "error";
  }
}

async function rejectIncomingFile(item) {
  if (!session || item.state !== "waiting") return;
  session.incoming.delete(item.fileId);
  revokeItemUrls(item);
  item.refs?.root?.remove();
  const idx = timeline.indexOf(item);
  if (idx >= 0) timeline.splice(idx, 1);
  syncTimelineGrouping();
  updateTransferCounts();
  try { await session.sendFrame(F_REJECT, item.fileId, encoder.encode(JSON.stringify({ tid: item.tid }))); } catch {}
}

function discardPendingReconnect() {
  const snap = pendingReconnect;
  if (!snap) return;
  pendingReconnect = null;
  if (snap.timer) clearTimeout(snap.timer);
  for (const t of snap.timeline) {
    if (t.kind === "file") {
      cleanupItemStorage(t);
      revokeItemUrls(t);
    }
  }
}

function restorePendingReconnect(sess) {
  const snap = pendingReconnect;
  if (!snap || snap.session !== sess) return;
  pendingReconnect = null;
  if (snap.timer) clearTimeout(snap.timer);
  const current = timeline.splice(0, timeline.length);
  timeline.push(...snap.timeline, ...current);
  for (const id of snap.seenIds) seenIncomingIds.add(id);
  const firstCurrentNode = ui.chatLog.firstChild;
  if (firstCurrentNode) ui.chatLog.insertBefore(snap.frag, firstCurrentNode);
  else ui.chatLog.append(snap.frag);
  if (!lastPeerAddress && snap.peerAddress) lastPeerAddress = snap.peerAddress;
  if (!lastPeerNodeKey && snap.peerNodeKey) lastPeerNodeKey = snap.peerNodeKey;
  if (!ui.msgInput.value && snap.draft) {
    ui.msgInput.value = snap.draft;
    autoGrowComposer();
  }
  syncTimelineGrouping();
  updateTransferCounts();
  for (const item of snap.timeline) {
    if (item.kind === "file") updateTransferItem(item);
  }
  if (!sess.closed) {
    sess.flushPendingTexts();
    void sess.flushPendingTransfers();
  }
}

function attachSession(conn, reader, { isReconnect = false } = {}) {
  if (session && !session.closed) {
    void conn.close().catch(() => {});
    return;
  }
  clearAlert();
  discardPendingReconnect();
  const peerKey = conn.peerNodeKey || "";
  const matchesKnownPeer = Boolean(peerKey && (peerKey === lastPeerNodeKey || peerKey === lastPeerConnKey));
  const samePeerReconnect = Boolean((isReconnect || sessionEnded) && matchesKnownPeer);
  const wasEndedWithHistory = Boolean(sessionEnded && lastPeerNodeKey && timeline.length > 0 && !samePeerReconnect);
  sessionEnded = false;

  let stagedSnap = null;
  if (wasEndedWithHistory) {
    // Park prior peer's chat out of timeline & DOM until F_HELLO proves this is the same peer.
    const savedFrag = document.createDocumentFragment();
    while (ui.chatLog.firstChild) savedFrag.append(ui.chatLog.firstChild);
    stagedSnap = {
      timeline: timeline.splice(0, timeline.length),
      seenIds: Array.from(seenIncomingIds),
      frag: savedFrag,
      peerAddress: lastPeerAddress,
      peerNodeKey: lastPeerNodeKey,
      draft: ui.msgInput.value,
      session: null,
      timer: null,
    };
    seenIncomingIds.clear();
    lastPeerAddress = "";
    lastPeerNodeKey = "";
    lastPeerConnKey = "";
    ui.msgInput.value = "";
  } else if (!samePeerReconnect) {
    resetTimeline();
    lastPeerAddress = "";
    lastPeerNodeKey = "";
    lastPeerConnKey = "";
    ui.msgInput.value = "";
  }
  if (peerKey) lastPeerConnKey = peerKey;
  if (!lastPeerNodeKey && peerKey) lastPeerNodeKey = peerKey;

  session = new PairedSession(conn, reader);
  if (stagedSnap) {
    stagedSnap.session = session;
    stagedSnap.timer = setTimeout(() => {
      if (pendingReconnect === stagedSnap) discardPendingReconnect();
    }, 5000);
    pendingReconnect = stagedSnap;
  }
  syncView();
  autoGrowComposer();
  void session.startReadLoop();
}

async function handleIncomingConnection(conn) {
  if (session && !session.closed) {
    await conn.close().catch(() => {});
    return;
  }
  const reader = new StreamReader(conn);
  let magic;
  try {
    magic = await reader.readExact(4);
  } catch {
    await conn.close().catch(() => {});
    return;
  }
  if (!isMagic(magic)) {
    await conn.close().catch(() => {});
    return;
  }
  try {
    await conn.write(MAGIC);
  } catch {
    await conn.close().catch(() => {});
    return;
  }
  attachSession(conn, reader);
}

async function connectToPeer(rawValue) {
  if (connecting || session) return;
  clearAlert();
  const address = normalizeAddress(rawValue ?? ui.peerInput.value);
  if (!address) {
    showAlert("Enter a pairing code, address, or invite link first.");
    return;
  }
  const targetEngine = detectAddressEngine(address);
  if (!targetEngine) {
    showAlert("That doesn't look like a valid pairing code or address.");
    return;
  }
  ui.peerInput.value = address;
  const controller = new AbortController();
  connectAbort = controller;
  connecting = true;
  syncView();

  let conn = null;
  try {
    if (targetEngine !== engineMode || !runtime || !listener) {
      await boot(targetEngine);
    }
    if (controller.signal.aborted) throw controller.signal.reason;
    if (!runtime) throw new Error("Transport engine failed to start.");
    await runtime.describeAddress(address);

    const timer = setTimeout(() => controller.abort(new Error("Connection timed out")), DIAL_TIMEOUT_MS);
    try {
      conn = await runtime.dial(address, DERP_MAP_URL, { port: 1, signal: controller.signal });
    } finally {
      clearTimeout(timer);
    }
    if (controller.signal.aborted) throw controller.signal.reason;

    await conn.write(MAGIC);
    const reader = new StreamReader(conn);
    const reply = await reader.readExact(4);
    if (controller.signal.aborted) throw controller.signal.reason;
    if (!isMagic(reply)) throw new Error("Peer did not accept the paired session.");
    const wasReconnect = Boolean(sessionEnded && lastPeerAddress && address === lastPeerAddress);
    connecting = false;
    connectAbort = null;
    attachSession(conn, reader, { isReconnect: wasReconnect });
    lastPeerAddress = address;
    syncView();
  } catch (err) {
    if (conn) await conn.close().catch(() => {});
    if (err?.name !== "AbortError") {
      showAlert(err?.message || String(err));
    }
  } finally {
    if (connectAbort === controller) {
      connectAbort = null;
      connecting = false;
      syncView();
    }
  }
}

/* ---------- Engine boot & switching ---------- */

function renderAddressDetails(desc, map) {
  if (listener?.nodeKey) ui.detailNode.textContent = listener.nodeKey;
  let hostName = "";
  let regionEntry = null;
  if (Array.isArray(desc?.Region)) {
    for (const region of desc.Region) {
      if (region?.RegionID != null || region?.RegionCode) regionEntry = region;
      const node = Array.isArray(region?.Nodes) ? region.Nodes[0] : null;
      if (node?.HostName) hostName = node.HostName;
    }
  }
  if (map?.Regions) {
    const entries = Object.values(map.Regions);
    const match = hostName && entries.find((r) =>
      (r.Nodes || []).some((n) => n.HostName?.toLowerCase() === hostName.toLowerCase())
    );
    if (match) regionEntry = match;
    else if (desc?.RegionID != null) regionEntry = map.Regions[String(desc.RegionID)] || regionEntry;
  }
  const parts = [];
  if (regionEntry?.RegionCode) parts.push(regionEntry.RegionCode);
  if (regionEntry?.RegionID != null) parts.push(`(${regionEntry.RegionID})`);
  if (regionEntry?.RegionName) parts.push(`- ${regionEntry.RegionName}`);
  const label = parts.join(" ");
  let text = label && hostName ? `${label} · ${hostName}` : label || hostName;
  if (!text && desc?.RegionID != null) text = String(desc.RegionID);
  ui.detailRegion.textContent = text || "unknown";
}

function handleRuntimeError(err, seq = bootSeq) {
  if (closing || seq !== bootSeq) return;
  const msg = err?.message || String(err);
  fatalError = msg;
  runtime = null;
  showAlert(`Engine stopped: ${msg}`);
  ui.engineNotice.hidden = false;
  ui.engineNoticeText.textContent = `Engine stopped: ${msg}`;
  ui.engineNotice.querySelector(".spinner")?.remove();
  renderTransport();
}

function ensureNoticeSpinner() {
  if (!ui.engineNotice.querySelector(".spinner")) {
    const s = document.createElement("span");
    s.className = "spinner";
    s.setAttribute("aria-hidden", "true");
    ui.engineNotice.prepend(s);
  }
}

function inviteLink() {
  if (!listener?.address) return "";
  return `${location.origin}${location.pathname}${location.search}#${listener.address}`;
}

function renderQrCode() {
  const container = ui.qrCode;
  container.replaceChildren();
  const link = inviteLink();
  if (!link || typeof globalThis.qrcode !== "function") return;
  try {
    const f = globalThis.qrcode;
    if (f.stringToBytesFuncs?.["UTF-8"]) f.stringToBytes = f.stringToBytesFuncs["UTF-8"];
    const qr = f(0, "M");
    qr.addData(link);
    qr.make();
    container.innerHTML = qr.createSvgTag({
      cellSize: 4,
      margin: 6,
      scalable: true,
      alt: "QR code to pair with CatDrop",
    });
  } catch {
    container.textContent = "QR unavailable";
  }
}

async function boot(mode = engineMode) {
  const seq = ++bootSeq;
  if (runtime) {
    try { runtime.close(); } catch {}
    runtime = null;
  }
  engineMode = mode;
  fatalError = null;
  listener = null;
  activePeers.clear();
  updateEngineUI();

  if (!globalThis.isSecureContext || !globalThis.crypto?.subtle) {
    handleRuntimeError(new Error("Open this page over HTTPS or localhost"), seq);
    return;
  }

  ui.addressArea.hidden = true;
  ui.codeBlock.hidden = true;
  ui.pairingCode.textContent = "…";
  ui.qrCode.replaceChildren();
  ui.detailRegion.textContent = "-";
  ui.detailNode.textContent = "-";
  ui.engineNotice.hidden = false;
  ensureNoticeSpinner();
  ui.engineNoticeText.textContent = mode === "wasm" ? "Loading tailcat WASM (~6 MB)…" : "Connecting to DERP relay…";

  webRTCEnabled = ui.webrtcToggle.checked;
  ui.webrtcNote.textContent = webRTCEnabled
    ? "Uses STUN inside the encrypted tunnel, with DERP fallback."
    : "Disabled. All traffic relays through DERP.";
  renderTransport();

  let instance = null;
  try {
    const callbacks = {
      onConnection: (conn) => {
        if (seq !== bootSeq) { void conn.close().catch(() => {}); return; }
        void handleIncomingConnection(conn);
      },
      onTransportChange: (peers) => {
        if (seq !== bootSeq) return;
        activePeers.clear();
        for (const p of peers) activePeers.set(p.peerNodeKey, p);
        renderTransport();
      },
      onPairingCodeChange: (code) => {
        if (seq !== bootSeq) return;
        ui.pairingCode.textContent = code || "…";
        ui.codeBlock.hidden = !code;
      },
      onError: (err) => handleRuntimeError(err, seq),
    };

    if (mode === "wasm") {
      const { createTailcat } = await import("./dist/index.js");
      if (seq !== bootSeq) return;
      instance = await createTailcat({ webRTC: {}, ...callbacks });
    } else {
      instance = await createJsEngine(callbacks);
    }

    if (seq !== bootSeq) {
      try { instance.close(); } catch {}
      return;
    }

    runtime = instance;
    runtime.setWebRTCEnabled(webRTCEnabled);

    const nextListener = await runtime.listenWithIdentity(DERP_MAP_URL);
    if (seq !== bootSeq) {
      try { runtime.close(); } catch {}
      return;
    }

    listener = nextListener;
    ui.listenAddr.textContent = listener.address;
    ui.addressArea.hidden = false;
    if (mode === "js") {
      ui.codeBlock.hidden = false;
      ui.pairingCode.textContent = runtime.pairingCode || "…";
    }
    renderQrCode();
    ui.engineNotice.hidden = true;
    ui.detailNode.textContent = listener.nodeKey || "-";
    renderTransport();

    runtime.describeAddress(listener.address)
      .then(async (desc) => {
        if (seq !== bootSeq) return;
        renderAddressDetails(desc, await derpMapPromise);
      })
      .catch(() => {});

    // Auto-pair when opened via an invite link (#cd1... or #tc...).
    if (pendingAutoConnect && !session && !connecting) {
      const addr = pendingAutoConnect;
      pendingAutoConnect = null;
      void connectToPeer(addr);
    }
  } catch (err) {
    if (seq !== bootSeq) return;
    if (instance) try { instance.close(); } catch {}
    runtime = null;
    handleRuntimeError(err, seq);
  }
}

/* ---------- Events ---------- */

const copyTimers = new WeakMap();
function flashButton(btn, label, ok = true) {
  const span = btn.querySelector("span");
  const svg = btn.querySelector("svg");
  if (!span) return;
  if (!btn.dataset.origLabel) btn.dataset.origLabel = span.textContent;
  if (svg && !btn.dataset.origIcon) btn.dataset.origIcon = svg.outerHTML;
  const prev = copyTimers.get(btn);
  if (prev) clearTimeout(prev);
  span.textContent = label;
  if (svg && ok) svg.outerHTML = ICONS.check;
  btn.dataset.copied = ok ? "true" : "false";
  ui.copyNote.textContent = label;
  copyTimers.set(btn, setTimeout(() => {
    span.textContent = btn.dataset.origLabel;
    const curSvg = btn.querySelector("svg");
    if (curSvg && btn.dataset.origIcon) curSvg.outerHTML = btn.dataset.origIcon;
    delete btn.dataset.copied;
    ui.copyNote.textContent = "";
    copyTimers.delete(btn);
  }, 1800));
}

async function copyPairingCode(flashTarget) {
  const code = runtime?.pairingCode;
  if (!code) return;
  try {
    await navigator.clipboard.writeText(code);
    flashButton(ui.copyCode, "Copied");
    if (flashTarget === ui.pairingCode) {
      ui.pairingCode.dataset.copied = "true";
      setTimeout(() => { delete ui.pairingCode.dataset.copied; }, 1200);
    }
  } catch {
    flashButton(ui.copyCode, "Failed", false);
  }
}

ui.alertClose.addEventListener("click", clearAlert);

ui.copyCode.addEventListener("click", () => { void copyPairingCode(ui.copyCode); });
ui.pairingCode.addEventListener("click", () => { void copyPairingCode(ui.pairingCode); });

ui.rotateCode.addEventListener("click", async () => {
  if (!runtime?.rotatePairingCode) return;
  ui.rotateCode.disabled = true;
  ui.rotateCode.classList.add("spinning");
  ui.pairingCode.textContent = "…";
  try {
    await runtime.rotatePairingCode();
  } catch (err) {
    showAlert(`Could not rotate code: ${err?.message || err}`);
  } finally {
    ui.rotateCode.classList.remove("spinning");
    ui.rotateCode.disabled = false;
  }
});

ui.copyLink.addEventListener("click", async () => {
  const link = inviteLink();
  if (!link) return;
  try {
    await navigator.clipboard.writeText(link);
    flashButton(ui.copyLink, "Copied");
  } catch {
    flashButton(ui.copyLink, "Failed", false);
  }
});

ui.copyAddr.addEventListener("click", async () => {
  if (!listener?.address) return;
  try {
    await navigator.clipboard.writeText(listener.address);
    flashButton(ui.copyAddr, "Copied");
  } catch {
    flashButton(ui.copyAddr, "Failed", false);
  }
});

let peerInputJustFocused = false;
ui.peerInput.addEventListener("focus", () => {
  if (!ui.peerInput.value) return;
  peerInputJustFocused = true;
  ui.peerInput.select();
});
ui.peerInput.addEventListener("mouseup", (e) => {
  if (!peerInputJustFocused) return;
  peerInputJustFocused = false;
  e.preventDefault();
});
ui.listenAddr.addEventListener("click", () => {
  const selection = window.getSelection();
  if (!selection) return;
  const range = document.createRange();
  range.selectNodeContents(ui.listenAddr);
  selection.removeAllRanges();
  selection.addRange(range);
});
ui.peerInput.addEventListener("input", updateConnectButton);
ui.peerInput.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !ui.connectBtn.disabled) ui.connectBtn.click();
});
ui.connectBtn.addEventListener("click", () => {
  if (connecting) cancelConnect();
  else void connectToPeer();
});
ui.disconnectBtn.addEventListener("click", () => {
  if (session) void session.disconnect();
});

function canQueueOffline() {
  return Boolean(!session && sessionEnded && lastPeerAddress);
}

function queueOfflineText(rawText) {
  const text = String(rawText ?? "").replace(/\r\n?/g, "\n").trim();
  if (!text) return;
  if (text.length > MAX_TEXT_LEN) {
    showAlert(`Message is too long (max ${Math.round(MAX_TEXT_LEN / 1024)} KB).`);
    return;
  }
  const item = {
    kind: "text",
    dir: "out",
    msgId: nextMsgId++,
    text,
    ts: Date.now(),
    state: "queued",
    error: null,
    refs: null,
  };
  addTextMessage(item);
}

async function queueOfflineFile(file) {
  if (!canQueueOffline()) return;
  const fileId = nextFileId++;
  const tid = makeTransferId();
  const ts = Date.now();
  const previewUrl = isImageType(file.type, file.name) ? URL.createObjectURL(file) : null;
  const item = {
    kind: "file",
    dir: "out",
    fileId,
    tid,
    gen: 0,
    file,
    name: file.name || "file",
    size: file.size,
    type: file.type || "application/octet-stream",
    thumb: null,
    previewUrl,
    previewFailed: false,
    ts,
    state: "waiting",
    transferred: 0,
    ackBytes: 0,
    rate: 0,
    elapsedMs: 0,
    error: null,
    pauseReason: "",
    manualPause: false,
    autoResume: true,
    startedAt: 0,
    lastUi: 0,
    refs: null,
  };
  addTransferRow(item);
  try {
    const thumb = await generateThumbnail(file);
    if (thumb && item.state === "waiting") {
      item.thumb = thumb;
    }
  } catch {}
}

function autoGrowComposer() {
  if (!ui.msgInput.value) {
    ui.msgInput.style.height = "";
  } else {
    ui.msgInput.style.height = "auto";
    ui.msgInput.style.height = `${Math.max(34, Math.min(128, ui.msgInput.scrollHeight))}px`;
  }
  ui.sendBtn.disabled = (!session && !canQueueOffline()) || !ui.msgInput.value.trim();
}

function submitChatMessage() {
  const text = ui.msgInput.value;
  if (!text.trim()) return;
  if (session && !session.closed) {
    void session.sendText(text);
  } else if (canQueueOffline()) {
    queueOfflineText(text);
  } else {
    return;
  }
  ui.msgInput.value = "";
  autoGrowComposer();
  ui.msgInput.focus();
}

ui.chatComposer.addEventListener("submit", (e) => {
  e.preventDefault();
  submitChatMessage();
});
ui.msgInput.addEventListener("input", autoGrowComposer);
ui.msgInput.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
    e.preventDefault();
    submitChatMessage();
  }
});
ui.msgInput.addEventListener("focus", () => {
  syncViewportHeight();
  setTimeout(syncViewportHeight, 120);
  setTimeout(syncViewportHeight, 320);
});
ui.msgInput.addEventListener("blur", () => {
  setTimeout(syncViewportHeight, 120);
});
window.addEventListener("resize", syncViewportHeight);
if (window.visualViewport) {
  window.visualViewport.addEventListener("resize", syncViewportHeight);
  window.visualViewport.addEventListener("scroll", syncViewportHeight);
}

ui.attachBtn.addEventListener("click", () => ui.fileInput.click());

ui.fileInput.addEventListener("change", () => {
  if (ui.fileInput.files?.length) {
    for (const file of ui.fileInput.files) {
      if (session && !session.closed) void session.offerFile(file);
      else if (canQueueOffline()) void queueOfflineFile(file);
    }
  }
  ui.fileInput.value = "";
});

ui.reconnectBtn.addEventListener("click", () => {
  if (lastPeerAddress && !connecting && !session) {
    void connectToPeer(lastPeerAddress);
  }
});

ui.newSessionBtn.addEventListener("click", () => {
  if (connecting) cancelConnect();
  sessionEnded = false;
  lastPeerAddress = "";
  lastPeerNodeKey = "";
  lastPeerConnKey = "";
  resetTimeline();
  clearAlert();
  syncView();
});

function setDropDragging(active) {
  ui.dropOverlay.hidden = !(active && (session || canQueueOffline()));
}
window.addEventListener("dragenter", (e) => {
  if ((!session && !canQueueOffline()) || !e.dataTransfer?.types?.includes("Files")) return;
  e.preventDefault();
  dragDepth += 1;
  setDropDragging(true);
});
window.addEventListener("dragover", (e) => {
  if ((!session && !canQueueOffline()) || !e.dataTransfer?.types?.includes("Files")) return;
  e.preventDefault();
});
window.addEventListener("dragleave", () => {
  if (!dragDepth) return;
  dragDepth = Math.max(0, dragDepth - 1);
  if (dragDepth === 0) setDropDragging(false);
});
ui.sessionView.addEventListener("drop", (e) => {
  e.preventDefault();
  dragDepth = 0;
  setDropDragging(false);
  if (e.dataTransfer?.files?.length) {
    for (const file of e.dataTransfer.files) {
      if (session && !session.closed) void session.offerFile(file);
      else if (canQueueOffline()) void queueOfflineFile(file);
    }
  }
});
window.addEventListener("drop", (e) => {
  e.preventDefault();
  dragDepth = 0;
  setDropDragging(false);
});

// Paste screenshots/files directly when paired or queued in session (including inside the chat box).
window.addEventListener("paste", (e) => {
  if (!session && !canQueueOffline()) return;
  const target = e.target;
  if (target?.tagName === "INPUT" || (target?.tagName === "TEXTAREA" && target !== ui.msgInput)) return;
  const files = Array.from(e.clipboardData?.files || []);
  if (!files.length) return;
  e.preventDefault();
  for (const file of files) {
    if (session && !session.closed) void session.offerFile(file);
    else if (canQueueOffline()) void queueOfflineFile(file);
  }
});

ui.saveAllBtn.addEventListener("click", async () => {
  if (!session) return;
  const waiting = timeline.filter((t) => t.kind === "file" && t.dir === "in" && t.state === "waiting");
  for (const item of waiting) {
    const res = await acceptIncomingFile(item);
    if (res === "aborted") break;
  }
});

ui.settingsBtn.addEventListener("click", () => {
  if (!ui.settingsDialog.open) ui.settingsDialog.showModal();
});
ui.settingsClose.addEventListener("click", () => ui.settingsDialog.close());
ui.settingsDialog.addEventListener("click", (e) => {
  if (e.target === ui.settingsDialog) ui.settingsDialog.close();
});

ui.previewAction?.addEventListener("click", () => {
  const item = previewCurrentItem;
  if (!item) return;
  if (item.dir === "in" && item.state === "waiting" && session && !session.closed) {
    void acceptIncomingFile(item);
  } else if (item.previewUrl) {
    const a = document.createElement("a");
    a.href = item.previewUrl;
    a.download = item.name;
    a.rel = "noopener";
    a.style.display = "none";
    document.body.append(a);
    a.click();
    a.remove();
  }
});
ui.previewClose.addEventListener("click", () => ui.previewDialog.close());
ui.previewDialog.addEventListener("click", (e) => {
  if (e.target === ui.previewDialog) ui.previewDialog.close();
});
ui.previewDialog.addEventListener("close", () => {
  previewCurrentItem = null;
  ui.previewImg.removeAttribute("src");
  if (ui.previewAction) ui.previewAction.hidden = true;
});

ui.clearTransfers.addEventListener("click", clearFinishedTransfers);

ui.engineJsBtn.addEventListener("click", () => {
  if (!connecting && !session && engineMode !== "js") {
    clearAlert();
    void boot("js");
  }
});
ui.engineWasmBtn.addEventListener("click", () => {
  if (!connecting && !session && engineMode !== "wasm") {
    clearAlert();
    void boot("wasm");
  }
});

ui.webrtcToggle.addEventListener("change", () => {
  webRTCEnabled = ui.webrtcToggle.checked;
  ui.webrtcNote.textContent = webRTCEnabled
    ? "Uses STUN inside the encrypted tunnel, with DERP fallback."
    : "Disabled. All traffic relays through DERP.";
  runtime?.setWebRTCEnabled(webRTCEnabled);
  renderTransport();
});

/* ---------- QR scanner ---------- */

let scanner = null;
let rejectedScanText = "";
let rejectedScanAt = 0;

function stopScanTracks(state) {
  if (!state?.stream) return;
  for (const track of state.stream.getTracks()) {
    try { track.stop(); } catch {}
  }
  state.stream = null;
}

function stopScanner() {
  const state = scanner;
  scanner = null;
  if (state) {
    state.active = false;
    if (state.timer) clearInterval(state.timer);
    stopScanTracks(state);
    state.detector = null;
  }
  try { ui.scanVideo.pause(); } catch {}
  ui.scanVideo.srcObject = null;
}

function decodeWithJsQr(state, video) {
  const w0 = video.videoWidth;
  const h0 = video.videoHeight;
  if (!w0 || !h0) return null;
  const scale = Math.min(1, 800 / Math.max(w0, h0));
  const w = Math.max(1, Math.round(w0 * scale));
  const h = Math.max(1, Math.round(h0 * scale));
  if (state.canvas.width !== w || state.canvas.height !== h) {
    state.canvas.width = w;
    state.canvas.height = h;
  }
  const ctx = state.canvas.getContext("2d", { willReadFrequently: true });
  if (!ctx) return null;
  ctx.drawImage(video, 0, 0, w, h);
  const img = ctx.getImageData(0, 0, w, h);
  return globalThis.jsQR(img.data, w, h, { inversionAttempts: "dontInvert" })?.data || null;
}

async function scanFrame(state) {
  if (scanner !== state || state.busy) return;
  const video = ui.scanVideo;
  if (video.readyState < 2 || !video.videoWidth) return;
  state.busy = true;
  try {
    let value = null;
    if (state.detector) {
      const codes = await state.detector.detect(video);
      value = codes.find((c) => c?.rawValue)?.rawValue || null;
    } else {
      value = decodeWithJsQr(state, video);
    }
    if (value && scanner === state) {
      const now = performance.now();
      if (value === rejectedScanText && now - rejectedScanAt < 2500) return;
      const address = normalizeAddress(value);
      if (!detectAddressEngine(address)) {
        rejectedScanText = value;
        rejectedScanAt = now;
        ui.scanStatus.textContent = "That QR code is not a CatDrop address. Keep scanning…";
        return;
      }
      ui.peerInput.value = address;
      updateConnectButton();
      stopScanner();
      if (ui.scanDialog.open) ui.scanDialog.close();
      void connectToPeer(address);
    }
  } catch {
    if (state.detector && typeof globalThis.jsQR === "function") state.detector = null;
  } finally {
    state.busy = false;
  }
}

async function openScanner() {
  clearAlert();
  if (!globalThis.isSecureContext) {
    showAlert("Camera scanning requires HTTPS or localhost.");
    return;
  }
  if (!navigator.mediaDevices?.getUserMedia) {
    showAlert("Camera access is not available in this browser.");
    return;
  }
  if (typeof globalThis.BarcodeDetector !== "function" && typeof globalThis.jsQR !== "function") {
    showAlert("QR scanning is not supported in this browser.");
    return;
  }
  if (!ui.scanDialog.open) ui.scanDialog.showModal();
  stopScanner();
  const state = { active: true, stream: null, timer: null, busy: false, detector: null, canvas: document.createElement("canvas") };
  scanner = state;
  ui.scanStatus.textContent = "Starting camera…";
  try {
    state.stream = await navigator.mediaDevices.getUserMedia({
      audio: false,
      video: { facingMode: { ideal: "environment" }, width: { ideal: 1280 }, height: { ideal: 720 } },
    });
    if (scanner !== state || !state.active) { stopScanTracks(state); return; }
    ui.scanVideo.srcObject = state.stream;
    await ui.scanVideo.play();
    if (typeof globalThis.BarcodeDetector === "function") {
      try {
        const fmts = await globalThis.BarcodeDetector.getSupportedFormats?.() ?? ["qr_code"];
        if (fmts.includes("qr_code")) state.detector = new globalThis.BarcodeDetector({ formats: ["qr_code"] });
      } catch { state.detector = null; }
    }
    ui.scanStatus.textContent = "Point your camera at the peer's QR code.";
    state.timer = setInterval(() => { void scanFrame(state); }, 180);
  } catch (err) {
    stopScanTracks(state);
    if (scanner === state) scanner = null;
    ui.scanStatus.textContent = err?.name === "NotAllowedError"
      ? "Camera permission denied."
      : `Could not start camera: ${err?.message || err}`;
  }
}

ui.scanBtn.addEventListener("click", () => {
  if (connecting) cancelConnect();
  void openScanner();
});
ui.scanClose.addEventListener("click", () => ui.scanDialog.close());
ui.scanCancel.addEventListener("click", () => ui.scanDialog.close());
ui.scanDialog.addEventListener("click", (e) => { if (e.target === ui.scanDialog) ui.scanDialog.close(); });
ui.scanDialog.addEventListener("close", () => stopScanner());

/* ---------- Hash auto-pair ---------- */

function consumeUrlHash() {
  if (location.hash) {
    history.replaceState(null, "", `${location.pathname}${location.search}`);
  }
}

function applyHashAddress() {
  const raw = location.hash.slice(1);
  if (!raw) {
    ui.pairView.classList.remove("has-invite");
    return null;
  }
  const address = normalizeAddress(raw);
  const targetEngine = detectAddressEngine(address);
  if (!targetEngine) {
    ui.pairView.classList.remove("has-invite");
    return null;
  }
  consumeUrlHash();
  ui.peerInput.value = address;
  ui.pairView.classList.add("has-invite");
  updateConnectButton();
  return { address, targetEngine };
}

window.addEventListener("hashchange", () => {
  const hash = applyHashAddress();
  if (hash && !session && !connecting) {
    void connectToPeer(hash.address);
  }
});

window.addEventListener("pagehide", (event) => {
  if (event?.persisted) return;
  closing = true;
  stopScanner();
  for (const t of timeline) {
    if (t.kind === "file") cleanupItemStorage(t);
  }
  if (session) session.destroy(null);
  try { runtime?.close(); } catch {}
});

void opfsSweepOrphans();
const initialHash = applyHashAddress();
if (initialHash) pendingAutoConnect = initialHash.address;
syncView();
void boot(initialHash?.targetEngine || "js");

// Read-only debug/test hook.
window.__catdrop = {
  timeline,
  get transfers() { return timeline.filter((t) => t.kind === "file"); },
  get engineMode() { return engineMode; },
  get runtime() { return runtime; },
  get listener() { return listener; },
  get session() { return session; },
  get paired() { return Boolean(session); },
  get sessionEnded() { return sessionEnded; },
  get activePeers() { return activePeers; },
  get webRTCEnabled() { return webRTCEnabled; },
  get inviteLink() { return inviteLink(); },
  connectToPeer,
  switchEngine: (m) => boot(m),
  normalizeAddress,
};
