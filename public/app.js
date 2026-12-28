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

const CHUNK_SIZE_FAST = 64 * 1024;
const CHUNK_SIZE_DERP = 16 * 1024;
const MAX_FRAME_LEN = 1024 * 1024;
const DIAL_TIMEOUT_MS = 90_000;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const $ = (id) => document.getElementById(id);

const ICONS = {
  copy: `<svg class="btn-icon" viewBox="0 0 24 24" aria-hidden="true"><rect width="14" height="14" x="8" y="8" rx="2" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>`,
  check: `<svg class="btn-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M20 6 9 17l-5-5" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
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
const MAX_THUMB_LEN = 16_384;
const MAX_THUMB_SOURCE_BYTES = 25 * 1024 * 1024;

const ui = {
  pairView: $("pair-view"),
  sessionView: $("session-view"),
  pathStatus: $("path-status"),
  pathLabel: $("path-label"),
  pathDetail: $("path-detail"),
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
  previewClose: $("preview-close"),
  dropzone: $("dropzone"),
  dropTitle: $("drop-title"),
  fileInput: $("file-input"),
  transfersList: $("transfers-list"),
  transfersEmpty: $("transfers-empty"),
  transfersCount: $("transfers-count"),
  saveAllBtn: $("save-all-btn"),
  clearTransfers: $("clear-transfers"),
  engineJsBtn: $("engine-js"),
  engineWasmBtn: $("engine-wasm"),
  engineDesc: $("engine-desc"),
  engineFootnote: $("engine-footnote"),
  webrtcToggle: $("webrtc-toggle"),
  webrtcNote: $("webrtc-note"),
  detailRegion: $("detail-region"),
  detailNode: $("detail-node"),
  detailTransport: $("detail-transport"),
};

let runtime = null;
let listener = null;
let session = null; // Active bidirectional PairedSession
let engineMode = "js";
let bootSeq = 0;
let fatalError = null;
let closing = false;
let connecting = false;
let connectAbort = null;
let webRTCEnabled = ui.webrtcToggle.checked;
let nextFileId = 1;
let pendingAutoConnect = null;

const activePeers = new Map();
const transfers = []; // Unified list of sent & received items (newest first)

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
    .replace(/[\u0000-\u001f\u007f]/g, "")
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
    parts.push("negotiating WebRTC");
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

function renderTransport() {
  if (fatalError) {
    setPath("error", "Stopped", fatalError);
    ui.detailTransport.textContent = "Stopped after error";
  } else if (!runtime || !listener) {
    setPath("loading", "Connecting…", engineMode === "wasm" ? "Loading WASM" : "Starting relay");
    ui.detailTransport.textContent = "Loading…";
  } else if (connecting) {
    setPath("connecting", "Pairing…", "Handshaking");
    ui.detailTransport.textContent = "Pairing…";
  } else if (!session) {
    setPath("idle", "Ready", "Not paired");
    ui.detailTransport.textContent = webRTCEnabled ? "WebRTC (STUN, DERP fallback)" : "DERP relay only";
  } else {
    const peer = activePeers.get(session.peerNodeKey) || Array.from(activePeers.values())[0];
    const state = peer?.state || "derp";
    const labels = {
      direct: "Direct P2P",
      connecting: "Upgrading…",
      "webrtc-relay": "TURN relay",
      derp: "DERP relay",
    };
    const detail = peerDetail(peer);
    setPath(state, labels[state] || "Paired", detail);
    ui.detailTransport.textContent = `${labels[state] || state}${detail ? ` · ${detail}` : ""}`;
  }
}

function syncView() {
  const paired = Boolean(session);
  ui.pairView.hidden = paired;
  ui.sessionView.hidden = !paired;
  ui.disconnectBtn.hidden = !paired;
  updateConnectButton();
  updateEngineUI();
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
  if (typeof type === "string" && type.startsWith("image/") && !type.includes("svg")) return true;
  const ext = fileExtension(name);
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
    const maxSide = 96;
    const scale = Math.min(1, maxSide / Math.max(bitmap.width, bitmap.height));
    const w = Math.max(1, Math.round(bitmap.width * scale));
    const h = Math.max(1, Math.round(bitmap.height * scale));
    const canvas = document.createElement("canvas");
    canvas.width = w;
    canvas.height = h;
    const ctx = canvas.getContext("2d");
    if (!ctx) return null;
    ctx.drawImage(bitmap, 0, 0, w, h);
    let dataUrl = canvas.toDataURL("image/webp", 0.65);
    if (!dataUrl.startsWith("data:image/webp")) dataUrl = canvas.toDataURL("image/jpeg", 0.65);
    return validateThumbDataUrl(dataUrl);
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

function openPreview(item) {
  const src = item.previewUrl || item.thumb;
  if (!src) return;
  ui.previewTitle.textContent = item.name;
  ui.previewSub.textContent = fmtBytes(item.size);
  ui.previewImg.src = src;
  ui.previewImg.alt = item.name;
  if (!ui.previewDialog.open) ui.previewDialog.showModal();
}

function renderThumbElement(item) {
  const src = item.previewUrl || item.thumb;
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

function refreshThumb(item) {
  const refs = item.refs;
  if (!refs?.thumb) return;
  const next = renderThumbElement(item);
  refs.thumb.replaceWith(next);
  refs.thumb = next;
}

/* ---------- Transfer list UI ---------- */

function transferStatusText(item) {
  const pct = item.size > 0 ? Math.min(100, Math.floor((item.transferred / item.size) * 100)) : 100;
  if (item.dir === "out") {
    switch (item.state) {
      case "waiting": return "Waiting for peer to save";
      case "sending": return `${pct}% · ${fmtBytes(item.transferred)} / ${fmtBytes(item.size)} · ${fmtRate(item.rate)}`;
      case "done": return `Sent${item.elapsedMs ? ` in ${fmtDuration(item.elapsedMs)}` : ""}`;
      case "rejected": return "Declined by peer";
      case "error": return `Failed: ${item.error || "Unknown error"}`;
      default: return item.state;
    }
  } else {
    switch (item.state) {
      case "waiting": return "Ready to save";
      case "choosing": return "Choose save location…";
      case "receiving": return `${pct}% · ${fmtBytes(item.transferred)} / ${fmtBytes(item.size)} · ${fmtRate(item.rate)}${item.memory ? " · memory" : ""}`;
      case "done": return `Saved${item.elapsedMs ? ` in ${fmtDuration(item.elapsedMs)}` : ""}`;
      case "error": return `Failed: ${item.error || "Unknown error"}`;
      default: return item.state;
    }
  }
}

function updateTransferCounts() {
  ui.transfersCount.textContent = String(transfers.length);
  ui.transfersEmpty.hidden = transfers.length > 0;
  ui.transfersList.hidden = transfers.length === 0;
  const finished = transfers.some((t) => t.state === "done" || t.state === "error" || t.state === "rejected");
  ui.clearTransfers.hidden = !finished;
  const waitingIn = transfers.filter((t) => t.dir === "in" && t.state === "waiting").length;
  ui.saveAllBtn.hidden = waitingIn < 2;
  if (waitingIn >= 2) ui.saveAllBtn.querySelector("span").textContent = `Save all (${waitingIn})`;
}

function addTransferRow(item) {
  transfers.unshift(item);
  const li = document.createElement("li");
  li.className = "file-item";
  li.dataset.dir = item.dir;
  li.dataset.state = item.state;

  const row = document.createElement("div");
  row.className = "file-row";

  const thumb = renderThumbElement(item);

  const main = document.createElement("div");
  main.className = "file-main";

  const name = document.createElement("div");
  name.className = "file-name";
  name.textContent = item.name;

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

  const doneIcon = document.createElement("span");
  doneIcon.className = "status-icon";
  doneIcon.innerHTML = ICONS.check;
  doneIcon.hidden = true;
  doneIcon.setAttribute("aria-hidden", "true");
  actions.append(doneIcon);

  row.append(thumb, main, actions);
  li.append(row);
  item.refs = { root: li, thumb, bar, status, saveBtn, discardBtn, doneIcon, dirPill };
  ui.transfersList.prepend(li);
  updateTransferItem(item);
  updateTransferCounts();
}

function updateTransferItem(item) {
  const refs = item.refs;
  if (!refs) return;
  refs.root.dataset.state = item.state;
  refs.status.textContent = transferStatusText(item);
  if (refs.saveBtn) refs.saveBtn.hidden = item.state !== "waiting";
  if (refs.discardBtn) refs.discardBtn.hidden = item.state !== "waiting";
  if (refs.doneIcon) refs.doneIcon.hidden = item.state !== "done";
  if (refs.dirPill) {
    const label = refs.dirPill.querySelector("span");
    if (label) {
      if (item.dir === "in") label.textContent = item.state === "done" ? "Received" : "Incoming";
      else label.textContent = item.state === "done" ? "Sent" : "Sending";
    }
  }
  let pct = 0;
  if (item.state === "done") pct = 100;
  else if (item.size > 0) pct = Math.min(100, (item.transferred / item.size) * 100);
  else if (item.state === "sending" || item.state === "receiving") pct = 100;
  refs.bar.style.width = `${pct}%`;
  updateTransferCounts();
}

function clearFinishedTransfers() {
  for (let i = transfers.length - 1; i >= 0; i -= 1) {
    const t = transfers[i];
    if (t.state === "done" || t.state === "error" || t.state === "rejected") {
      revokeItemUrls(t);
      t.refs?.root?.remove();
      transfers.splice(i, 1);
    }
  }
  updateTransferCounts();
}

/* ---------- Bidirectional paired session ---------- */

class PairedSession {
  constructor(conn, reader) {
    this.conn = conn;
    this.reader = reader;
    this.peerNodeKey = conn.peerNodeKey;
    this.closed = false;
    this.writeChain = Promise.resolve();
    this.outgoing = new Map(); // fileId -> item
    this.incoming = new Map(); // fileId -> item
    this.sendQueue = Promise.resolve();
  }

  sendFrame(type, fileId, payload) {
    if (this.closed) return Promise.reject(new Error("Disconnected"));
    const packet = packFrame(type, fileId, payload);
    const task = this.writeChain.then(() => {
      if (this.closed) throw new Error("Disconnected");
      return this.conn.write(packet);
    });
    this.writeChain = task.catch(() => {});
    return task;
  }

  async startReadLoop() {
    let intentionalBye = false;
    try {
      while (!this.closed) {
        const hdr = await this.reader.readExact(9);
        if (hdr === null) break;
        const type = hdr[0];
        const view = new DataView(hdr.buffer, hdr.byteOffset, 9);
        const fileId = view.getUint32(1, false);
        const len = view.getUint32(5, false);
        if (len > MAX_FRAME_LEN) throw new Error("Received oversized frame");
        const payload = len > 0 ? await this.reader.readExact(len) : new Uint8Array(0);
        if (payload === null) throw new Error("Stream ended mid-frame");

        if (type === F_BYE) {
          intentionalBye = true;
          break;
        }
        await this.dispatch(type, fileId, payload);
      }
    } catch (err) {
      if (!this.closed && !intentionalBye) {
        showAlert(`Connection lost: ${err?.message || err}`);
      }
    } finally {
      if (session === this) {
        this.destroy(intentionalBye ? "Peer disconnected." : null);
      }
    }
  }

  async dispatch(type, fileId, payload) {
    if (type === F_OFFER) {
      let meta;
      try { meta = JSON.parse(decoder.decode(payload)); } catch { return; }
      if (!meta || typeof meta.name !== "string" || !Number.isSafeInteger(meta.size) || meta.size < 0) return;
      const item = {
        dir: "in",
        fileId,
        name: cleanFilename(meta.name),
        size: meta.size,
        type: typeof meta.type === "string" ? meta.type : "application/octet-stream",
        thumb: validateThumbDataUrl(meta.thumb),
        previewUrl: null,
        state: "waiting",
        transferred: 0,
        rate: 0,
        elapsedMs: 0,
        error: null,
        memory: false,
        writable: null,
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
      const item = this.outgoing.get(fileId);
      if (!item || item.state !== "waiting") return;
      item.state = "sending";
      item.startedAt = performance.now();
      item.meter = new RateMeter();
      updateTransferItem(item);
      // Queue sending so two large files don't fight over the same socket buffer.
      this.sendQueue = this.sendQueue.then(() => this.streamOutgoingFile(item)).catch(() => {});
      return;
    }

    if (type === F_REJECT) {
      const item = this.outgoing.get(fileId);
      if (!item) return;
      item.state = "rejected";
      updateTransferItem(item);
      this.outgoing.delete(fileId);
      return;
    }

    if (type === F_DATA) {
      const item = this.incoming.get(fileId);
      if (!item || item.state !== "receiving") return;
      try {
        if (item.writable) await item.writable.write(payload);
        else item.chunks.push(payload);
        item.transferred += payload.length;
        item.rate = item.meter.sample(item.transferred);
        const now = performance.now();
        if (now - item.lastUi > 80 || item.transferred >= item.size) {
          item.lastUi = now;
          updateTransferItem(item);
        }
        if (item.transferred >= item.size) {
          await this.finishIncomingFile(item);
        }
      } catch (err) {
        await this.failIncomingFile(item, err?.message || String(err));
      }
      return;
    }

    if (type === F_DONE) {
      const item = this.outgoing.get(fileId);
      if (!item) return;
      let info = null;
      try { info = JSON.parse(decoder.decode(payload)); } catch {}
      if (info?.ok && info.bytes === item.size) {
        item.state = "done";
        item.transferred = item.size;
        item.elapsedMs = item.startedAt ? performance.now() - item.startedAt : 0;
      } else {
        item.state = "error";
        item.error = info?.error || "Peer failed to save file";
      }
      updateTransferItem(item);
      this.outgoing.delete(fileId);
      return;
    }

    if (type === F_CANCEL) {
      const item = this.incoming.get(fileId);
      if (!item) return;
      let info = null;
      try { info = JSON.parse(decoder.decode(payload)); } catch {}
      if (item.writable) {
        await item.writable.abort().catch(() => {});
        item.writable = null;
      }
      item.chunks = [];
      item.state = "error";
      item.error = info?.error || "Cancelled by sender";
      updateTransferItem(item);
      this.incoming.delete(fileId);
    }
  }

  async offerFile(file) {
    if (this.closed) return;
    const fileId = nextFileId++;
    const previewUrl = isImageType(file.type, file.name) ? URL.createObjectURL(file) : null;
    const item = {
      dir: "out",
      fileId,
      file,
      name: file.name || "file",
      size: file.size,
      type: file.type || "application/octet-stream",
      thumb: null,
      previewUrl,
      state: "waiting",
      transferred: 0,
      rate: 0,
      elapsedMs: 0,
      error: null,
      startedAt: 0,
      lastUi: 0,
      refs: null,
    };
    this.outgoing.set(fileId, item);
    addTransferRow(item);
    try {
      const thumb = await generateThumbnail(file);
      if (this.closed) return;
      const meta = { name: item.name, size: item.size, type: item.type };
      if (thumb) meta.thumb = thumb;
      await this.sendFrame(F_OFFER, fileId, encoder.encode(JSON.stringify(meta)));
    } catch (err) {
      item.state = "error";
      item.error = err?.message || String(err);
      updateTransferItem(item);
      this.outgoing.delete(fileId);
    }
  }

  async streamOutgoingFile(item) {
    if (this.closed || item.state !== "sending") return;
    const chunkSize = currentTransportState() === "derp" ? CHUNK_SIZE_DERP : CHUNK_SIZE_FAST;
    try {
      let off = 0;
      while (off < item.size) {
        if (this.closed || item.state !== "sending") return;
        const end = Math.min(off + chunkSize, item.size);
        const buf = await item.file.slice(off, end).arrayBuffer();
        const bytes = new Uint8Array(buf);
        await this.sendFrame(F_DATA, item.fileId, bytes);
        off += bytes.length;
        item.transferred = off;
        item.rate = item.meter.sample(off);
        const now = performance.now();
        if (now - item.lastUi > 80 || off === item.size) {
          item.lastUi = now;
          updateTransferItem(item);
        }
      }
      if (item.size === 0) {
        await this.sendFrame(F_DATA, item.fileId, new Uint8Array(0));
      }
    } catch (err) {
      item.state = "error";
      item.error = err?.message || String(err);
      updateTransferItem(item);
      this.outgoing.delete(item.fileId);
      try {
        await this.sendFrame(F_CANCEL, item.fileId, encoder.encode(JSON.stringify({ error: item.error })));
      } catch {}
    }
  }

  async finishIncomingFile(item) {
    if (item.transferred !== item.size) {
      await this.failIncomingFile(item, `Received ${item.transferred} of ${item.size} bytes`);
      return;
    }
    if (item.writable) {
      await item.writable.close();
      item.writable = null;
    } else {
      const blob = new Blob(item.chunks, { type: item.type });
      item.chunks = [];
      if (isImageType(item.type, item.name)) {
        item.previewUrl = URL.createObjectURL(blob);
        refreshThumb(item);
      }
      triggerDownload(blob, item.name);
    }
    item.elapsedMs = performance.now() - item.startedAt;
    item.rate = item.meter.sample(item.transferred);
    item.state = "done";
    updateTransferItem(item);
    this.incoming.delete(item.fileId);
    try {
      await this.sendFrame(F_DONE, item.fileId, encoder.encode(JSON.stringify({ ok: true, bytes: item.transferred })));
    } catch {}
  }

  async failIncomingFile(item, message) {
    if (item.writable) {
      await item.writable.abort().catch(() => {});
      item.writable = null;
    }
    item.chunks = [];
    item.state = "error";
    item.error = message;
    updateTransferItem(item);
    this.incoming.delete(item.fileId);
    try {
      await this.sendFrame(F_DONE, item.fileId, encoder.encode(JSON.stringify({ ok: false, error: message })));
    } catch {}
  }

  async disconnect() {
    if (this.closed) return;
    try { await this.sendFrame(F_BYE, 0); } catch {}
    this.destroy(null);
  }

  destroy(notice) {
    if (this.closed) return;
    this.closed = true;
    for (const item of this.outgoing.values()) {
      if (item.state === "waiting" || item.state === "sending") {
        item.state = "error";
        item.error = "Disconnected";
        updateTransferItem(item);
      }
    }
    for (const item of this.incoming.values()) {
      if (item.writable) void item.writable.abort().catch(() => {});
      item.writable = null;
      item.chunks = [];
      if (item.state === "waiting" || item.state === "receiving" || item.state === "choosing") {
        item.state = "error";
        item.error = "Disconnected";
        updateTransferItem(item);
      }
    }
    this.outgoing.clear();
    this.incoming.clear();
    void this.conn.close().catch(() => {});
    if (session === this) session = null;
    if (notice) showAlert(notice);
    syncView();
  }
}

async function acceptIncomingFile(item) {
  if (!session || item.state !== "waiting") return;
  clearAlert();
  item.state = "choosing";
  updateTransferItem(item);

  let writable = null;
  if (typeof globalThis.showSaveFilePicker === "function") {
    try {
      const handle = await globalThis.showSaveFilePicker({ suggestedName: item.name });
      writable = await handle.createWritable();
    } catch (err) {
      if (err?.name === "AbortError") {
        item.state = "waiting";
        updateTransferItem(item);
        return;
      }
      writable = null;
    }
  }
  if (!session || session.closed || item.state !== "choosing") {
    if (writable) await writable.abort().catch(() => {});
    return;
  }

  item.writable = writable;
  item.memory = !writable;
  item.chunks = [];
  item.startedAt = performance.now();
  item.meter = new RateMeter();
  item.state = "receiving";
  updateTransferItem(item);

  try {
    await session.sendFrame(F_ACCEPT, item.fileId);
    if (item.size === 0) {
      await session.finishIncomingFile(item);
    }
  } catch (err) {
    await session.failIncomingFile(item, err?.message || String(err));
  }
}

async function rejectIncomingFile(item) {
  if (!session || item.state !== "waiting") return;
  session.incoming.delete(item.fileId);
  revokeItemUrls(item);
  item.refs?.root?.remove();
  const idx = transfers.indexOf(item);
  if (idx >= 0) transfers.splice(idx, 1);
  updateTransferCounts();
  try { await session.sendFrame(F_REJECT, item.fileId); } catch {}
}

function attachSession(conn, reader) {
  if (session && !session.closed) {
    void conn.close().catch(() => {});
    return;
  }
  clearAlert();
  // Clear finished items from any prior session; keep fresh room clean.
  for (const t of transfers) {
    revokeItemUrls(t);
    t.refs?.root?.remove();
  }
  transfers.length = 0;
  updateTransferCounts();

  session = new PairedSession(conn, reader);
  syncView();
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
  updateConnectButton();
  updateEngineUI();
  renderTransport();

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
    connecting = false;
    connectAbort = null;
    attachSession(conn, reader);
  } catch (err) {
    if (conn) await conn.close().catch(() => {});
    if (err?.name !== "AbortError") {
      showAlert(err?.message || String(err));
    }
  } finally {
    if (connectAbort === controller) {
      connectAbort = null;
      connecting = false;
      updateConnectButton();
      updateEngineUI();
      renderTransport();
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

ui.fileInput.addEventListener("change", () => {
  if (session && ui.fileInput.files?.length) {
    for (const file of ui.fileInput.files) void session.offerFile(file);
  }
  ui.fileInput.value = "";
});

ui.dropzone.addEventListener("click", () => ui.fileInput.click());
ui.dropzone.addEventListener("keydown", (e) => {
  if (e.key === "Enter" || e.key === " ") {
    e.preventDefault();
    ui.fileInput.click();
  }
});

let dragDepth = 0;
const DEFAULT_DROP_HTML = ui.dropTitle.innerHTML;
function setDropDragging(active) {
  ui.dropzone.classList.toggle("dragging", active);
  ui.dropTitle.innerHTML = active ? "Release to send" : DEFAULT_DROP_HTML;
}
window.addEventListener("dragenter", (e) => {
  if (!e.dataTransfer?.types?.includes("Files")) return;
  e.preventDefault();
  dragDepth += 1;
  setDropDragging(true);
});
window.addEventListener("dragover", (e) => {
  if (!e.dataTransfer?.types?.includes("Files")) return;
  e.preventDefault();
});
window.addEventListener("dragleave", () => {
  dragDepth = Math.max(0, dragDepth - 1);
  if (dragDepth === 0) setDropDragging(false);
});
ui.dropzone.addEventListener("drop", (e) => {
  e.preventDefault();
  dragDepth = 0;
  setDropDragging(false);
  if (session && e.dataTransfer?.files?.length) {
    for (const file of e.dataTransfer.files) void session.offerFile(file);
  }
});
window.addEventListener("drop", (e) => {
  e.preventDefault();
  dragDepth = 0;
  setDropDragging(false);
});

// Paste screenshots/files directly when paired.
window.addEventListener("paste", (e) => {
  if (!session || e.target?.tagName === "INPUT" || e.target?.tagName === "TEXTAREA") return;
  const files = Array.from(e.clipboardData?.files || []);
  if (!files.length) return;
  e.preventDefault();
  for (const file of files) void session.offerFile(file);
});

ui.saveAllBtn.addEventListener("click", async () => {
  if (!session) return;
  const waiting = transfers.filter((t) => t.dir === "in" && t.state === "waiting");
  for (const item of waiting) {
    await acceptIncomingFile(item);
  }
});

ui.previewClose.addEventListener("click", () => ui.previewDialog.close());
ui.previewDialog.addEventListener("click", (e) => {
  if (e.target === ui.previewDialog) ui.previewDialog.close();
});
ui.previewDialog.addEventListener("close", () => {
  ui.previewImg.removeAttribute("src");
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

window.addEventListener("pagehide", () => {
  closing = true;
  stopScanner();
  if (session) session.destroy(null);
  try { runtime?.close(); } catch {}
});

const initialHash = applyHashAddress();
if (initialHash) pendingAutoConnect = initialHash.address;
syncView();
void boot(initialHash?.targetEngine || "js");

// Read-only debug/test hook.
window.__catdrop = {
  transfers,
  get engineMode() { return engineMode; },
  get runtime() { return runtime; },
  get listener() { return listener; },
  get session() { return session; },
  get paired() { return Boolean(session); },
  get activePeers() { return activePeers; },
  get webRTCEnabled() { return webRTCEnabled; },
  get inviteLink() { return inviteLink(); },
  connectToPeer,
  switchEngine: (m) => boot(m),
  normalizeAddress,
};
