import { createJsEngine, isJsAddress, isPairingCode, normalizePairingCode } from "./js-engine.js";

const DERP_MAP_URL = new URL("./derpmap.json", location.href).href;
const derpMapPromise = fetch(DERP_MAP_URL)
  .then((response) => (response.ok ? response.json() : null))
  .catch(() => null);
const MAGIC = new Uint8Array([0x43, 0x44, 0x46, 0x31]); // "CDF1"
const CHUNK_SIZE = 256 * 1024;
const MAX_META_SIZE = 64 * 1024;
const MAX_ACK_SIZE = 64 * 1024;
const DIAL_TIMEOUT_MS = 90_000;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const REMOVE_ICON = `<svg viewBox="0 0 16 16" width="13" height="13" aria-hidden="true"><path d="m4 4 8 8m0-8-8 8" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>`;

const $ = (id) => document.getElementById(id);

const ui = {
  workspace: $("workspace"),
  pathStatus: $("path-status"),
  pathLabel: $("path-label"),
  pathDetail: $("path-detail"),
  alert: $("alert"),
  alertText: $("alert-text"),
  alertClose: $("alert-close"),
  engineNotice: $("engine-notice"),
  engineNoticeText: $("engine-notice-text"),
  engineJsBtn: $("engine-js"),
  engineWasmBtn: $("engine-wasm"),
  engineDesc: $("engine-desc"),
  engineFootnote: $("engine-footnote"),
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
  scanBtn: $("scan-btn"),
  scanDialog: $("scan-dialog"),
  scanVideo: $("scan-video"),
  scanStatus: $("scan-status"),
  scanClose: $("scan-close"),
  scanCancel: $("scan-cancel"),
  incomingList: $("incoming-list"),
  incomingEmpty: $("incoming-empty"),
  incomingCount: $("incoming-count"),
  clearIncoming: $("clear-incoming"),
  sendAddr: $("send-addr"),
  fileInput: $("file-input"),
  dropzone: $("dropzone"),
  outgoingHead: $("outgoing-head"),
  outgoingCount: $("outgoing-count"),
  clearOutgoing: $("clear-outgoing"),
  outgoingList: $("outgoing-list"),
  outgoingEmpty: $("outgoing-empty"),
  sendBtn: $("send-btn"),
  webrtcToggle: $("webrtc-toggle"),
  webrtcNote: $("webrtc-note"),
  detailRegion: $("detail-region"),
  detailNode: $("detail-node"),
  detailTransport: $("detail-transport"),
};

let runtime = null;
let listener = null;
let fatalError = null;
let closing = false;
let engineMode = "js";
let bootSeq = 0;
let webRTCEnabled = ui.webrtcToggle.checked;
let sending = false;
let incomingSeq = 0;
let outgoingSeq = 0;

const activePeers = new Map();
const incomingItems = [];
const outgoingItems = [];

const PATH_LABELS = {
  direct: "Direct P2P",
  connecting: "Connecting P2P...",
  "webrtc-relay": "TURN relay",
  derp: "DERP relay",
};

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

function fmtRate(bytesPerSecond) {
  if (!Number.isFinite(bytesPerSecond) || bytesPerSecond <= 0) return "0 B/s";
  return `${fmtBytes(bytesPerSecond)}/s`;
}

function fmtDuration(ms) {
  if (ms < 1000) return `${Math.max(1, Math.round(ms))} ms`;
  const seconds = ms / 1000;
  if (seconds < 60) return `${seconds.toFixed(1)} s`;
  const mins = Math.floor(seconds / 60);
  return `${mins} min ${Math.round(seconds % 60)} s`;
}

function cleanFilename(name) {
  let value = String(name ?? "file")
    .replace(/[\u0000-\u001f\u007f]/g, "")
    .replace(/[\\/]+/g, "_")
    .trim()
    .replace(/^\.+/, "");
  if (!value) value = "file";
  if (value.length > 180) {
    const dot = value.lastIndexOf(".");
    const ext = dot > 0 && value.length - dot <= 16 ? value.slice(dot) : "";
    value = value.slice(0, 180 - ext.length) + ext;
  }
  return value;
}

function shortPeerKey(key) {
  if (!key) return "";
  const tail = key.includes(":") ? key.slice(key.lastIndexOf(":") + 1) : key;
  return tail.length > 8 ? `${tail.slice(0, 8)}...` : tail;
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

class RateMeter {
  constructor() {
    this.samples = [{ time: performance.now(), bytes: 0 }];
  }

  sample(bytes) {
    const now = performance.now();
    const last = this.samples[this.samples.length - 1];
    if (bytes < last.bytes || now < last.time) {
      this.samples = [{ time: now, bytes }];
      return 0;
    }
    if (now > last.time) this.samples.push({ time: now, bytes });
    while (this.samples.length > 2 && this.samples[1].time < now - 3000) {
      this.samples.shift();
    }
    const first = this.samples[0];
    const elapsed = (now - first.time) / 1000;
    return elapsed > 0 ? (bytes - first.bytes) / elapsed : 0;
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
      if (next.length === 0) continue;
      this.chunk = next;
      this.offset = 0;
    }
    return true;
  }

  async readUpTo(count) {
    const out = new Uint8Array(count);
    let filled = 0;
    while (filled < count) {
      const ok = await this.fill();
      if (!ok) break;
      const take = Math.min(count - filled, this.chunk.length - this.offset);
      out.set(this.chunk.subarray(this.offset, this.offset + take), filled);
      this.offset += take;
      filled += take;
    }
    return out.subarray(0, filled);
  }

  async readExact(count) {
    if (count === 0) return new Uint8Array(0);
    const out = new Uint8Array(count);
    let filled = 0;
    while (filled < count) {
      const ok = await this.fill();
      if (!ok) {
        if (filled === 0) return null;
        throw new Error("Stream ended in the middle of a message");
      }
      const take = Math.min(count - filled, this.chunk.length - this.offset);
      out.set(this.chunk.subarray(this.offset, this.offset + take), filled);
      this.offset += take;
      filled += take;
    }
    return out;
  }

  async drain(onChunk) {
    if (this.chunk && this.offset < this.chunk.length) {
      const rest = this.chunk.subarray(this.offset);
      this.offset = this.chunk.length;
      await onChunk(rest);
    }
    for (;;) {
      const next = await this.conn.read();
      if (next === null) break;
      if (next.length) await onChunk(next);
    }
  }
}

function showAlert(message) {
  ui.alertText.textContent = message;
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

function badgeText(state) {
  return PATH_LABELS[state] || "Connecting...";
}

function peerDetail(peer, peerCount) {
  if (!peer) return "";
  const parts = [];
  if (peer.state === "direct" || peer.state === "webrtc-relay") {
    if (peer.candidateProtocol) parts.push(peer.candidateProtocol);
    if (peer.localCandidateType && peer.remoteCandidateType) {
      parts.push(`${peer.localCandidateType} to ${peer.remoteCandidateType}`);
    }
    if (typeof peer.rttMS === "number") parts.push(`RTT ${Math.max(1, Math.round(peer.rttMS))} ms`);
  } else if (peer.state === "connecting") {
    parts.push("negotiating WebRTC DataChannel");
  } else if (peer.state === "derp") {
    parts.push(webRTCEnabled ? "WebRTC not established yet" : "WebRTC disabled");
  }
  if (peerCount > 1) parts.push(`${peerCount} active peers`);
  return parts.join(" · ");
}

function renderTransport() {
  if (fatalError) {
    setPath("error", "Stopped", fatalError);
    ui.detailTransport.textContent = "Stopped after error";
  } else if (!runtime) {
    setPath("loading", "Connecting…", engineMode === "wasm" ? "Loading WASM" : "Connecting relay");
    ui.detailTransport.textContent = "Loading…";
  } else {
    const peers = Array.from(activePeers.values());
    if (!peers.length) {
      setPath("idle", "Ready", "Waiting for peer");
      ui.detailTransport.textContent = webRTCEnabled
        ? "WebRTC (STUN, DERP fallback)"
        : "DERP relay only";
    } else {
      const priority = { direct: 0, connecting: 1, "webrtc-relay": 2, derp: 3 };
      peers.sort((a, b) => (priority[a.state] ?? 9) - (priority[b.state] ?? 9));
      const best = peers[0];
      const state = best.state || "derp";
      const labels = {
        direct: "Direct P2P",
        connecting: "Upgrading…",
        "webrtc-relay": "TURN relay",
        derp: "DERP relay",
      };
      setPath(state, labels[state] || "Connected", peerDetail(best, peers.length));
      ui.detailTransport.textContent = `${labels[state] || state}${peerDetail(best, peers.length) ? ` · ${peerDetail(best, peers.length)}` : ""}`;
    }
  }
  updateAllBadges();
}

function updateBadge(item) {
  const badge = item.refs?.badge;
  if (!badge) return;
  const finished = item.state === "done" || item.state === "error";
  const peer = item.peerNodeKey ? activePeers.get(item.peerNodeKey) : null;
  const state = finished
    ? (item.pathState ?? peer?.state ?? null)
    : (peer?.state ?? item.pathState);
  if (!state) {
    badge.hidden = true;
    return;
  }
  badge.hidden = false;
  badge.dataset.state = state;
  badge.textContent = badgeText(state);
  badge.title = peer ? peerDetail(peer, 1) : "";
  if (!finished) item.pathState = state;
}

function updateAllBadges() {
  for (const item of incomingItems) updateBadge(item);
  for (const item of outgoingItems) updateBadge(item);
}

/* ---------- Outgoing (send) side ---------- */

function renderOutgoing() {
  ui.outgoingList.replaceChildren();
  for (const item of outgoingItems) {
    const li = document.createElement("li");
    li.className = "file-item";
    li.dataset.state = item.state;

    const row = document.createElement("div");
    row.className = "file-row";

    const main = document.createElement("div");
    main.className = "file-main";

    const name = document.createElement("div");
    name.className = "file-name";
    name.textContent = item.file.name || "file";

    const meta = document.createElement("div");
    meta.className = "file-meta";
    const size = document.createElement("span");
    size.textContent = fmtBytes(item.file.size);
    const badge = document.createElement("span");
    badge.className = "path-badge";
    badge.hidden = true;
    meta.append(size, badge);

    main.append(name, meta);

    const actions = document.createElement("div");
    actions.className = "file-actions";
    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "remove-button";
    remove.title = "Remove file";
    remove.setAttribute("aria-label", `Remove ${item.file.name || "file"}`);
    remove.innerHTML = REMOVE_ICON;
    remove.disabled = sending;
    remove.addEventListener("click", () => {
      if (sending) return;
      const index = outgoingItems.indexOf(item);
      if (index >= 0) outgoingItems.splice(index, 1);
      renderOutgoing();
      updateSendButton();
    });
    actions.append(remove);

    row.append(main, actions);

    const progress = document.createElement("div");
    progress.className = "progress";
    const bar = document.createElement("div");
    bar.className = "bar";
    progress.append(bar);

    const status = document.createElement("div");
    status.className = "file-status";

    li.append(row, progress, status);
    ui.outgoingList.append(li);

    item.refs = { root: li, status, bar, badge, remove };
    updateOutgoingItem(item);
  }

  const hasItems = outgoingItems.length > 0;
  ui.outgoingHead.hidden = !hasItems;
  ui.outgoingCount.textContent = String(outgoingItems.length);
  ui.outgoingEmpty.hidden = true;
  ui.outgoingList.hidden = !hasItems;
  updateClearButtons();
  updateSendButton();
  updateAllBadges();
}

function updateClearButtons() {
  const doneOut = outgoingItems.some((item) => item.state === "done" || item.state === "error");
  ui.clearOutgoing.hidden = sending || !doneOut;
  const doneIn = incomingItems.some((item) => item.state === "done" || item.state === "error");
  ui.clearIncoming.hidden = !doneIn;
}

function outgoingStatusText(item) {
  const percent = item.file.size > 0
    ? Math.min(100, Math.floor((item.sent / item.file.size) * 100))
    : 100;
  switch (item.state) {
    case "queued":
      return item.error ? `Failed: ${item.error}` : "Ready";
    case "connecting":
      return "Connecting…";
    case "sending":
      return `${percent}% · ${fmtBytes(item.sent)} / ${fmtBytes(item.file.size)} · ${fmtRate(item.rate)}`;
    case "confirming":
      return "Confirming…";
    case "done":
      return `Sent · ${fmtBytes(item.file.size)}`;
    case "error":
      return `Failed: ${item.error || "Unknown error"}`;
    default:
      return item.state;
  }
}

function updateOutgoingItem(item) {
  const refs = item.refs;
  if (!refs) return;
  refs.root.dataset.state = item.state;
  refs.status.textContent = outgoingStatusText(item);
  let width = 0;
  if (item.state === "done") width = 100;
  else if (item.file.size > 0) width = Math.min(100, (item.sent / item.file.size) * 100);
  else if (item.state === "sending" || item.state === "confirming") width = 100;
  refs.bar.style.width = `${width}%`;
  if (refs.remove) refs.remove.disabled = sending;
  updateBadge(item);
  updateClearButtons();
}

function updateSendButton() {
  const pending = outgoingItems.filter((item) => item.state !== "done");
  const totalBytes = pending.reduce((sum, item) => sum + item.file.size, 0);
  ui.sendBtn.disabled = Boolean(
    sending || !runtime || fatalError || pending.length === 0 || !ui.sendAddr.value.trim()
  );
  if (sending) {
    ui.sendBtn.textContent = "Sending…";
  } else if (pending.length > 0) {
    ui.sendBtn.textContent = `Send ${pending.length} file${pending.length === 1 ? "" : "s"} · ${fmtBytes(totalBytes)}`;
  } else if (outgoingItems.length > 0) {
    ui.sendBtn.textContent = "Sent";
  } else {
    ui.sendBtn.textContent = "Send files";
  }
}

function addFiles(fileList) {
  const files = Array.from(fileList || []);
  if (!files.length) return;
  clearAlert();
  for (const file of files) {
    if (!file) continue;
    const item = {
      id: ++outgoingSeq,
      file,
      state: "queued",
      error: null,
      sent: 0,
      rate: 0,
      peerNodeKey: null,
      pathState: null,
      refs: null,
      lastUi: 0,
    };
    outgoingItems.push(item);
  }
  renderOutgoing();
  updateSendButton();
}

async function sendOne(item, address) {
  item.state = "connecting";
  item.error = null;
  item.sent = 0;
  item.rate = 0;
  item.pathState = null;
  item.peerNodeKey = null;
  item.lastUi = 0;
  updateOutgoingItem(item);

  const controller = new AbortController();
  const timeout = setTimeout(
    () => controller.abort(new Error("Connection timed out")),
    DIAL_TIMEOUT_MS
  );
  let conn = null;
  try {
    conn = await runtime.dial(address, DERP_MAP_URL, {
      port: 1,
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timeout);
  }

  item.peerNodeKey = conn.peerNodeKey;
  item.pathState = activePeers.get(conn.peerNodeKey)?.state ?? "connecting";
  updateOutgoingItem(item);

  try {
    const meta = {
      name: item.file.name || "file",
      size: item.file.size,
      type: item.file.type || "application/octet-stream",
    };
    const metaBytes = encoder.encode(JSON.stringify(meta));
    const head = new Uint8Array(8 + metaBytes.length);
    head.set(MAGIC, 0);
    new DataView(head.buffer).setUint32(4, metaBytes.length, false);
    head.set(metaBytes, 8);
    await conn.write(head);

    item.state = "sending";
    item.rate = 0;
    const meter = new RateMeter();
    updateOutgoingItem(item);

    let offset = 0;
    while (offset < item.file.size) {
      const end = Math.min(offset + CHUNK_SIZE, item.file.size);
      const buffer = await item.file.slice(offset, end).arrayBuffer();
      const bytes = new Uint8Array(buffer);
      await conn.write(bytes);
      offset += bytes.length;
      item.sent = offset;
      item.rate = meter.sample(offset);
      const now = performance.now();
      if (now - item.lastUi > 80 || offset === item.file.size) {
        item.lastUi = now;
        updateOutgoingItem(item);
      }
    }

    item.state = "confirming";
    updateOutgoingItem(item);
    await conn.closeWrite();

    const chunks = [];
    let ackBytes = 0;
    for (;;) {
      const chunk = await conn.read();
      if (chunk === null) break;
      ackBytes += chunk.length;
      if (ackBytes > MAX_ACK_SIZE) throw new Error("Receiver sent an oversized response");
      chunks.push(chunk);
    }
    let ackText = "";
    if (ackBytes > 0) {
      const merged = new Uint8Array(ackBytes);
      let off = 0;
      for (const chunk of chunks) {
        merged.set(chunk, off);
        off += chunk.length;
      }
      ackText = decoder.decode(merged);
    }
    let ack = null;
    if (ackText) {
      try {
        ack = JSON.parse(ackText);
      } catch {
        throw new Error("Receiver sent an invalid confirmation");
      }
    }
    if (!ack) throw new Error("Receiver closed the connection without confirming the file");
    if (!ack.ok) throw new Error(ack.error || "Receiver rejected the file");
    if (typeof ack.bytes !== "number" || ack.bytes !== item.file.size) {
      throw new Error(`Receiver confirmed ${ack.bytes} of ${item.file.size} bytes`);
    }

    item.state = "done";
    item.sent = item.file.size;
    updateOutgoingItem(item);
  } finally {
    item.pathState = activePeers.get(item.peerNodeKey)?.state ?? item.pathState;
    await conn.close().catch(() => {});
    updateOutgoingItem(item);
  }
}

function detectAddressEngine(address) {
  if (isPairingCode(address) || isJsAddress(address)) return "js";
  if (address.startsWith("tc")) return "wasm";
  return null;
}

async function sendAll() {
  if (sending) return;
  clearAlert();
  const address = normalizeAddress(ui.sendAddr.value);
  if (!address) {
    showAlert("Enter the recipient's address first.");
    return;
  }
  ui.sendAddr.value = address;
  const targetEngine = detectAddressEngine(address);
  if (!targetEngine) {
    showAlert("That doesn't look like a valid CatDrop or tailcat address.");
    return;
  }

  sending = true;
  ui.sendAddr.disabled = true;
  updateSendButton();
  renderOutgoing();

  try {
    if (targetEngine !== engineMode || !runtime) {
      await switchEngine(targetEngine);
    }
    if (!runtime) throw new Error("Transport engine failed to start.");
    try {
      await runtime.describeAddress(address);
    } catch {
      throw new Error("That doesn't look like a valid address for this engine.");
    }

    for (const item of outgoingItems) {
      if (item.state === "done") continue;
      item.state = "queued";
      item.error = null;
      item.sent = 0;
      item.rate = 0;
      item.peerNodeKey = null;
      item.pathState = null;
      updateOutgoingItem(item);
    }
    renderOutgoing();

    for (const item of outgoingItems) {
      if (item.state === "done") continue;
      try {
        await sendOne(item, address);
        updateSendButton();
      } catch (error) {
        item.state = "error";
        item.error = error?.message || String(error);
        updateOutgoingItem(item);
        showAlert(`Sending "${item.file.name}" failed: ${item.error}`);
        break;
      }
    }
  } catch (error) {
    showAlert(error?.message || String(error));
  } finally {
    sending = false;
    ui.sendAddr.disabled = false;
    renderOutgoing();
    updateSendButton();
    renderTransport();
  }
}

/* ---------- Incoming (receive) side ---------- */

function createIncomingItem(conn, reader, rawMode, meta, prefix) {
  const item = {
    id: ++incomingSeq,
    conn,
    reader,
    rawMode,
    name: cleanFilename(meta.name),
    size: meta.size,
    type: meta.type || "application/octet-stream",
    prefix,
    peerNodeKey: conn.peerNodeKey,
    pathState: null,
    state: "waiting",
    received: 0,
    rate: 0,
    error: null,
    refs: null,
    startedAt: 0,
    elapsedMs: 0,
    lastUi: 0,
  };
  incomingItems.unshift(item);
  buildIncomingElement(item);
  updateIncomingCount();
  updateAllBadges();
  return item;
}

function buildIncomingElement(item) {
  const li = document.createElement("li");
  li.className = "file-item";
  li.dataset.state = item.state;

  const row = document.createElement("div");
  row.className = "file-row";

  const main = document.createElement("div");
  main.className = "file-main";

  const name = document.createElement("div");
  name.className = "file-name";
  name.textContent = item.name;

  const meta = document.createElement("div");
  meta.className = "file-meta";
  const size = document.createElement("span");
  size.textContent = item.size === null ? "Unknown size" : fmtBytes(item.size);
  const from = document.createElement("span");
  from.textContent = shortPeerKey(item.peerNodeKey);
  const badge = document.createElement("span");
  badge.className = "path-badge";
  badge.hidden = true;
  if (item.rawMode) {
    const kind = document.createElement("span");
    kind.textContent = "Raw";
    meta.append(size, kind, from, badge);
  } else {
    meta.append(size, from, badge);
  }

  main.append(name, meta);

  const actions = document.createElement("div");
  actions.className = "file-actions";
  const saveBtn = document.createElement("button");
  saveBtn.type = "button";
  saveBtn.className = "btn btn-sm btn-primary";
  saveBtn.textContent = item.rawMode ? "Save" : "Save";
  saveBtn.addEventListener("click", () => { void acceptIncoming(item); });
  const discardBtn = document.createElement("button");
  discardBtn.type = "button";
  discardBtn.className = "text-btn subtle";
  discardBtn.textContent = "Discard";
  discardBtn.addEventListener("click", () => { void discardIncoming(item); });
  actions.append(saveBtn, discardBtn);

  row.append(main, actions);

  const progress = document.createElement("div");
  progress.className = "progress";
  const bar = document.createElement("div");
  bar.className = "bar";
  progress.append(bar);

  const status = document.createElement("div");
  status.className = "file-status";

  li.append(row, progress, status);
  item.refs = { root: li, status, bar, badge, saveBtn, discardBtn };
  ui.incomingList.prepend(li);
  updateIncomingItem(item);
}

function incomingStatusText(item) {
  switch (item.state) {
    case "waiting":
      return item.rawMode ? "Raw stream · save to start" : "Waiting to save";
    case "choosing":
      return "Choose location…";
    case "receiving": {
      const pct = item.size !== null && item.size > 0
        ? `${Math.min(100, Math.floor((item.received / item.size) * 100))}% · `
        : "";
      const total = item.size !== null ? ` / ${fmtBytes(item.size)}` : "";
      const memory = item.memory ? " · memory" : "";
      return `${pct}${fmtBytes(item.received)}${total} · ${fmtRate(item.rate)}${memory}`;
    }
    case "done": {
      const time = item.elapsedMs > 0 ? ` in ${fmtDuration(item.elapsedMs)}` : "";
      return `Saved · ${fmtBytes(item.received)}${time}`;
    }
    case "error":
      return `Failed: ${item.error || "Unknown error"}`;
    default:
      return item.state;
  }
}

function updateIncomingItem(item) {
  const refs = item.refs;
  if (!refs) return;
  refs.root.dataset.state = item.state;
  refs.status.textContent = incomingStatusText(item);
  refs.saveBtn.hidden = item.state !== "waiting";
  refs.discardBtn.hidden = item.state !== "waiting";

  let width = 0;
  if (item.state === "done") {
    width = 100;
  } else if (item.state === "receiving") {
    if (item.size === null) width = 100;
    else if (item.size > 0) width = Math.min(100, (item.received / item.size) * 100);
    else width = 100;
  }
  refs.bar.style.width = `${width}%`;
  updateBadge(item);
  updateClearButtons();
}

function updateIncomingCount() {
  ui.incomingCount.textContent = String(incomingItems.length);
  ui.incomingEmpty.hidden = incomingItems.length > 0;
  updateClearButtons();
}

async function discardIncoming(item) {
  if (item.state !== "waiting") return;
  const index = incomingItems.indexOf(item);
  if (index >= 0) incomingItems.splice(index, 1);
  if (item.refs?.root) item.refs.root.remove();
  updateIncomingCount();
  await item.conn.close().catch(() => {});
}

function triggerDownload(blob, name) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = name;
  anchor.rel = "noopener";
  anchor.style.display = "none";
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

async function acceptIncoming(item) {
  if (item.state !== "waiting") return;
  clearAlert();

  let writable = null;
  item.state = "choosing";
  updateIncomingItem(item);

  if (typeof globalThis.showSaveFilePicker === "function") {
    try {
      const handle = await globalThis.showSaveFilePicker({ suggestedName: item.name });
      writable = await handle.createWritable();
    } catch (error) {
      if (error?.name === "AbortError") {
        item.state = "waiting";
        updateIncomingItem(item);
        return;
      }
      writable = null;
    }
  }
  if (!incomingItems.includes(item) || item.state !== "choosing") return;

  item.state = "receiving";
  item.startedAt = performance.now();
  item.memory = !writable;
  updateIncomingItem(item);

  const meter = new RateMeter();
  const chunks = [];
  const startedAt = performance.now();

  const writeChunk = writable
    ? (chunk) => writable.write(chunk)
    : (chunk) => { chunks.push(chunk); };

  const onChunk = async (chunk) => {
    if (!chunk.length) return;
    await writeChunk(chunk);
    item.received += chunk.length;
    item.rate = meter.sample(item.received);
    const now = performance.now();
    if (now - item.lastUi > 80) {
      item.lastUi = now;
      updateIncomingItem(item);
    }
  };

  try {
    if (item.prefix && item.prefix.length) await onChunk(item.prefix);
    await item.reader.drain(onChunk);
    if (item.size !== null && item.received !== item.size) {
      throw new Error(`Stream ended after ${item.received} of ${item.size} bytes`);
    }
    if (writable) {
      await writable.close();
      writable = null;
    } else {
      const blob = new Blob(chunks, { type: item.type || "application/octet-stream" });
      triggerDownload(blob, item.name);
    }

    item.elapsedMs = performance.now() - startedAt;
    item.rate = meter.sample(item.received);
    item.state = "done";
    updateIncomingItem(item);
    updateIncomingCount();

    if (!item.rawMode) {
      try {
        const ack = encoder.encode(JSON.stringify({ ok: true, bytes: item.received }));
        await item.conn.write(ack);
        await item.conn.closeWrite();
        for (;;) {
          const chunk = await item.conn.read();
          if (chunk === null) break;
        }
      } catch {
        // The file is already saved; ignore a sender that vanished before confirmation.
      }
    }
  } catch (error) {
    item.state = "error";
    item.error = error?.message || String(error);
    updateIncomingItem(item);
    if (writable) {
      await writable.abort().catch(() => {});
      writable = null;
    }
    if (!item.rawMode) {
      try {
        const ack = encoder.encode(JSON.stringify({ ok: false, error: item.error }));
        await item.conn.write(ack);
        await item.conn.closeWrite();
      } catch {
        // Best effort.
      }
    }
  } finally {
    item.pathState = activePeers.get(item.peerNodeKey)?.state ?? item.pathState;
    await item.conn.close().catch(() => {});
    updateIncomingItem(item);
    updateAllBadges();
  }
}

async function handleIncoming(conn) {
  const reader = new StreamReader(conn);
  let first;
  try {
    first = await reader.readUpTo(8);
  } catch {
    await conn.close().catch(() => {});
    return;
  }

  const hasMagic =
    first.length === 8 &&
    first[0] === MAGIC[0] &&
    first[1] === MAGIC[1] &&
    first[2] === MAGIC[2] &&
    first[3] === MAGIC[3];

  let rawMode = false;
  let prefix = null;
  let meta = null;

  if (hasMagic) {
    const metaLength = new DataView(first.buffer, first.byteOffset + 4, 4).getUint32(0);
    if (metaLength > MAX_META_SIZE) {
      showAlert("Ignored an incoming stream with an oversized header.");
      await conn.close().catch(() => {});
      return;
    }
    let metaBytes;
    try {
      metaBytes = await reader.readExact(metaLength);
    } catch {
      showAlert("Ignored an incoming file with a truncated header.");
      await conn.close().catch(() => {});
      return;
    }
    if (metaBytes === null) {
      showAlert("Ignored an incoming file with a truncated header.");
      await conn.close().catch(() => {});
      return;
    }
    let parsed;
    try {
      parsed = JSON.parse(decoder.decode(metaBytes));
    } catch {
      showAlert("Ignored an incoming file with an invalid header.");
      await conn.close().catch(() => {});
      return;
    }
    if (
      !parsed ||
      typeof parsed !== "object" ||
      typeof parsed.name !== "string" ||
      !Number.isSafeInteger(parsed.size) ||
      parsed.size < 0
    ) {
      showAlert("Ignored an incoming file with an invalid header.");
      await conn.close().catch(() => {});
      return;
    }
    meta = {
      name: parsed.name,
      size: parsed.size,
      type: typeof parsed.type === "string" ? parsed.type : "application/octet-stream",
    };
  } else {
    rawMode = true;
    prefix = first;
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    meta = {
      name: `incoming-${stamp}.bin`,
      size: null,
      type: "application/octet-stream",
    };
  }

  createIncomingItem(conn, reader, rawMode, meta, prefix);
}

/* ---------- Engine boot ---------- */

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
    const match = hostName && entries.find((region) =>
      (region.Nodes || []).some((node) => node.HostName?.toLowerCase() === hostName.toLowerCase())
    );
    if (match) regionEntry = match;
    else if (desc?.RegionID != null) regionEntry = map.Regions[String(desc.RegionID)] || regionEntry;
  }
  const parts = [];
  if (regionEntry?.RegionCode) parts.push(regionEntry.RegionCode);
  if (regionEntry?.RegionID != null) parts.push(`(${regionEntry.RegionID})`);
  if (regionEntry?.RegionName) parts.push(`- ${regionEntry.RegionName}`);
  const label = parts.join(" ");
  let regionText = label && hostName ? `${label} · ${hostName}` : label || hostName;
  if (!regionText && desc?.RegionID != null) regionText = String(desc.RegionID);
  ui.detailRegion.textContent = regionText || "unknown";
}

function updateEngineUI() {
  const isWasm = engineMode === "wasm";
  ui.engineJsBtn.setAttribute("aria-pressed", String(!isWasm));
  ui.engineWasmBtn.setAttribute("aria-pressed", String(isWasm));
  ui.engineJsBtn.disabled = sending;
  ui.engineWasmBtn.disabled = sending;
  ui.engineDesc.textContent = isWasm
    ? "Full WireGuard + tailcat CLI interop (~6.1 MB WASM)"
    : "Pure JS · WebRTC + DERP relay (no WASM download)";
  ui.engineFootnote.textContent = isWasm
    ? "Alpha — experimental tailcat-wasm WebRTC transport, not security-reviewed. Do not send sensitive data."
    : "Pure JS · WebRTC DTLS + NaCl over public tailcat.dev DERP relays. Ephemeral, no backend.";
}

function handleRuntimeError(error, seq = bootSeq) {
  if (closing || seq !== bootSeq) return;
  const message = error?.message || String(error);
  fatalError = message;
  runtime = null;
  showAlert(`The transport engine stopped: ${message}.`);
  ui.engineNotice.hidden = false;
  ui.engineNoticeText.textContent = `Engine stopped: ${message}`;
  ui.engineNotice.querySelector(".spinner")?.remove();
  renderTransport();
  updateSendButton();
}

function ensureNoticeSpinner() {
  if (!ui.engineNotice.querySelector(".spinner")) {
    const spinner = document.createElement("span");
    spinner.className = "spinner";
    spinner.setAttribute("aria-hidden", "true");
    ui.engineNotice.prepend(spinner);
  }
}

async function boot(mode = engineMode) {
  const seq = ++bootSeq;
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
  ui.engineNoticeText.textContent = mode === "wasm"
    ? "Loading tailcat WASM (~6 MB)…"
    : "Connecting to DERP relay…";

  webRTCEnabled = ui.webrtcToggle.checked;
  ui.webrtcNote.textContent = webRTCEnabled
    ? "Uses STUN inside the encrypted tunnel, with DERP fallback."
    : "Disabled. All traffic relays through DERP.";
  renderTransport();
  updateSendButton();

  let instance = null;
  try {
    const callbacks = {
      onConnection: (conn) => {
        if (seq !== bootSeq) { void conn.close().catch(() => {}); return; }
        void handleIncoming(conn);
      },
      onTransportChange: (peers) => {
        if (seq !== bootSeq) return;
        activePeers.clear();
        for (const peer of peers) activePeers.set(peer.peerNodeKey, peer);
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
    renderQrCode();
    ui.engineNotice.hidden = true;
    ui.detailNode.textContent = listener.nodeKey || "-";
    renderTransport();
    updateSendButton();

    runtime.describeAddress(listener.address)
      .then(async (desc) => {
        if (seq !== bootSeq) return;
        renderAddressDetails(desc, await derpMapPromise);
      })
      .catch(() => {});
  } catch (error) {
    if (seq !== bootSeq) return;
    if (instance) {
      try { instance.close(); } catch {}
    }
    runtime = null;
    handleRuntimeError(error, seq);
  }
}

async function switchEngine(mode) {
  if (mode !== "js" && mode !== "wasm") return;
  if (mode === engineMode && runtime && !fatalError) return;
  clearAlert();
  const prev = runtime;
  runtime = null;
  listener = null;
  bootSeq += 1;
  if (prev) {
    try { prev.close(); } catch {}
  }
  await boot(mode);
}

/* ---------- Events ---------- */

ui.alertClose.addEventListener("click", clearAlert);

const copyTimers = new WeakMap();

function flashButton(btn, label, ok = true) {
  const span = btn.querySelector("span");
  if (!span) return;
  if (!btn.dataset.origLabel) btn.dataset.origLabel = span.textContent;
  const prev = copyTimers.get(btn);
  if (prev) clearTimeout(prev);
  span.textContent = label;
  btn.dataset.copied = ok ? "true" : "false";
  ui.copyNote.textContent = label;
  copyTimers.set(btn, setTimeout(() => {
    span.textContent = btn.dataset.origLabel;
    delete btn.dataset.copied;
    ui.copyNote.textContent = "";
    copyTimers.delete(btn);
  }, 1800));
}

ui.copyCode.addEventListener("click", async () => {
  const code = runtime?.pairingCode;
  if (!code) return;
  try {
    await navigator.clipboard.writeText(code);
    flashButton(ui.copyCode, "Copied");
  } catch {
    const selection = window.getSelection();
    const range = document.createRange();
    range.selectNodeContents(ui.pairingCode);
    selection.removeAllRanges();
    selection.addRange(range);
    flashButton(ui.copyCode, "Selected", false);
  }
});

ui.rotateCode.addEventListener("click", async () => {
  if (!runtime?.rotatePairingCode) return;
  ui.rotateCode.disabled = true;
  ui.pairingCode.textContent = "…";
  try {
    await runtime.rotatePairingCode();
  } catch (err) {
    showAlert(`Could not rotate pairing code: ${err?.message || err}`);
  } finally {
    ui.rotateCode.disabled = false;
  }
});

ui.copyAddr.addEventListener("click", async () => {
  if (!listener?.address) return;
  try {
    await navigator.clipboard.writeText(listener.address);
    flashButton(ui.copyAddr, "Copied");
  } catch {
    const selection = window.getSelection();
    const range = document.createRange();
    range.selectNodeContents(ui.listenAddr);
    selection.removeAllRanges();
    selection.addRange(range);
    flashButton(ui.copyAddr, "Selected", false);
  }
});

ui.copyLink.addEventListener("click", async () => {
  if (!listener?.address) return;
  const link = inviteLink();
  try {
    await navigator.clipboard.writeText(link);
    flashButton(ui.copyLink, "Copied");
  } catch {
    flashButton(ui.copyLink, "Copy failed", false);
  }
});

ui.clearIncoming.addEventListener("click", () => {
  for (let i = incomingItems.length - 1; i >= 0; i -= 1) {
    const item = incomingItems[i];
    if (item.state === "done" || item.state === "error") {
      item.refs?.root?.remove();
      incomingItems.splice(i, 1);
    }
  }
  updateIncomingCount();
});

ui.clearOutgoing.addEventListener("click", () => {
  if (sending) return;
  for (let i = outgoingItems.length - 1; i >= 0; i -= 1) {
    const item = outgoingItems[i];
    if (item.state === "done" || item.state === "error") {
      outgoingItems.splice(i, 1);
    }
  }
  renderOutgoing();
});

function inviteLink() {
  if (!listener?.address) return "";
  return `${location.origin}${location.pathname}${location.search}#${listener.address}`;
}

/* ---------- QR display ---------- */

function renderQrCode() {
  const container = ui.qrCode;
  container.replaceChildren();
  const link = inviteLink();
  if (!link) return;
  const factory = globalThis.qrcode;
  if (typeof factory !== "function") {
    container.textContent = "QR generator is unavailable.";
    return;
  }
  try {
    if (factory.stringToBytesFuncs && factory.stringToBytesFuncs["UTF-8"]) {
      factory.stringToBytes = factory.stringToBytesFuncs["UTF-8"];
    }
    const qr = factory(0, "M");
    qr.addData(link);
    qr.make();
    container.innerHTML = qr.createSvgTag({
      cellSize: 4,
      margin: 6,
      scalable: true,
      alt: "QR code for the CatDrop invite link",
      title: "Scan to send a file to this receiver",
    });
  } catch {
    container.textContent = "Could not create a QR code for this address.";
  }
}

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
    if (state.timer) {
      clearInterval(state.timer);
      state.timer = null;
    }
    stopScanTracks(state);
    state.detector = null;
  }
  try { ui.scanVideo.pause(); } catch {}
  ui.scanVideo.srcObject = null;
}

async function startScanner() {
  stopScanner();
  const state = {
    active: true,
    stream: null,
    timer: null,
    busy: false,
    detector: null,
    canvas: document.createElement("canvas"),
  };
  scanner = state;
  ui.scanStatus.textContent = "Starting camera...";

  try {
    state.stream = await navigator.mediaDevices.getUserMedia({
      audio: false,
      video: {
        facingMode: { ideal: "environment" },
        width: { ideal: 1280 },
        height: { ideal: 720 },
      },
    });
  } catch (error) {
    stopScanTracks(state);
    if (scanner === state) scanner = null;
    if (!state.active) return;
    if (error?.name === "NotAllowedError" || error?.name === "SecurityError") {
      ui.scanStatus.textContent = "Camera permission was denied. Allow camera access and try again.";
    } else if (error?.name === "NotFoundError" || error?.name === "OverconstrainedError") {
      ui.scanStatus.textContent = "No usable camera was found on this device.";
    } else {
      ui.scanStatus.textContent = `Could not start the camera: ${error?.message || error}`;
    }
    return;
  }

  if (scanner !== state || !state.active) {
    stopScanTracks(state);
    return;
  }

  ui.scanVideo.srcObject = state.stream;
  try {
    await ui.scanVideo.play();
  } catch (error) {
    if (scanner === state) scanner = null;
    stopScanTracks(state);
    ui.scanVideo.srcObject = null;
    ui.scanStatus.textContent = `Could not start camera video: ${error?.message || error}`;
    return;
  }
  if (scanner !== state || !state.active) {
    stopScanTracks(state);
    return;
  }

  if (typeof globalThis.BarcodeDetector === "function") {
    try {
      const formats = typeof globalThis.BarcodeDetector.getSupportedFormats === "function"
        ? await globalThis.BarcodeDetector.getSupportedFormats()
        : ["qr_code"];
      if (formats.includes("qr_code")) {
        state.detector = new globalThis.BarcodeDetector({ formats: ["qr_code"] });
      }
    } catch {
      state.detector = null;
    }
  }
  if (scanner !== state || !state.active) {
    stopScanTracks(state);
    return;
  }
  if (!state.detector && typeof globalThis.jsQR !== "function") {
    ui.scanStatus.textContent = "QR decoding is not supported in this browser. Paste the address instead.";
    stopScanner();
    return;
  }

  ui.scanStatus.textContent = "Point your camera at the QR code on the receiver's screen.";
  state.timer = setInterval(() => { void scanFrame(state); }, 180);
}

function decodeWithJsQr(state, video) {
  const width = video.videoWidth;
  const height = video.videoHeight;
  if (!width || !height) return null;
  const maxSide = 800;
  const scale = Math.min(1, maxSide / Math.max(width, height));
  const w = Math.max(1, Math.round(width * scale));
  const h = Math.max(1, Math.round(height * scale));
  if (state.canvas.width !== w || state.canvas.height !== h) {
    state.canvas.width = w;
    state.canvas.height = h;
  }
  const context = state.canvas.getContext("2d", { willReadFrequently: true });
  if (!context) return null;
  context.drawImage(video, 0, 0, w, h);
  const image = context.getImageData(0, 0, w, h);
  const result = globalThis.jsQR(image.data, w, h, { inversionAttempts: "dontInvert" });
  return result?.data || null;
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
      for (const code of codes) {
        if (code?.rawValue) {
          value = code.rawValue;
          break;
        }
      }
    } else {
      value = decodeWithJsQr(state, video);
    }
    if (value && scanner === state) await acceptScannedValue(value, state);
  } catch {
    // A detector error may mean the API is present but unusable; fall back to jsQR.
    if (state.detector && typeof globalThis.jsQR === "function") {
      state.detector = null;
    }
  } finally {
    state.busy = false;
  }
}

async function acceptScannedValue(rawValue, state) {
  const now = performance.now();
  if (rawValue === rejectedScanText && now - rejectedScanAt < 2500) return;
  const address = normalizeAddress(rawValue);
  const targetEngine = detectAddressEngine(address);
  if (!targetEngine) {
    rejectedScanText = rawValue;
    rejectedScanAt = now;
    ui.scanStatus.textContent = "That QR code is not a CatDrop address. Keep scanning…";
    return;
  }
  if (targetEngine === engineMode && runtime) {
    try {
      await runtime.describeAddress(address);
    } catch {
      rejectedScanText = rawValue;
      rejectedScanAt = now;
      ui.scanStatus.textContent = "That QR code is not a valid address. Keep scanning…";
      return;
    }
  }
  if (scanner !== state) return;
  ui.sendAddr.value = address;
  updateSendButton();
  stopScanner();
  if (ui.scanDialog.open) ui.scanDialog.close();
  clearAlert();
  if (targetEngine !== engineMode && !sending) {
    void switchEngine(targetEngine);
  }
  ui.sendAddr.focus();
}

async function openScanner() {
  clearAlert();
  if (!globalThis.isSecureContext) {
    showAlert("Camera scanning requires HTTPS or localhost.");
    return;
  }
  if (!navigator.mediaDevices?.getUserMedia) {
    showAlert("Camera access is not available in this browser. Paste the address instead.");
    return;
  }
  if (typeof globalThis.BarcodeDetector !== "function" && typeof globalThis.jsQR !== "function") {
    showAlert("QR scanning is not supported in this browser. Paste the address instead.");
    return;
  }
  if (!ui.scanDialog.open) ui.scanDialog.showModal();
  await startScanner();
}

ui.scanBtn.addEventListener("click", () => { void openScanner(); });
ui.scanClose.addEventListener("click", () => ui.scanDialog.close());
ui.scanCancel.addEventListener("click", () => ui.scanDialog.close());
ui.scanDialog.addEventListener("click", (event) => {
  if (event.target === ui.scanDialog) ui.scanDialog.close();
});
ui.scanDialog.addEventListener("close", () => stopScanner());

function applyHashAddress() {
  const raw = location.hash.slice(1);
  if (!raw) {
    ui.workspace.classList.remove("has-invite");
    return null;
  }
  const address = normalizeAddress(raw);
  const targetEngine = detectAddressEngine(address);
  if (!targetEngine) {
    ui.workspace.classList.remove("has-invite");
    return null;
  }
  ui.sendAddr.value = address;
  ui.workspace.classList.add("has-invite");
  updateSendButton();
  return targetEngine;
}

window.addEventListener("hashchange", () => {
  const targetEngine = applyHashAddress();
  if (targetEngine && targetEngine !== engineMode && !sending) {
    void switchEngine(targetEngine);
  }
});

ui.sendAddr.addEventListener("input", updateSendButton);
ui.sendAddr.addEventListener("keydown", (event) => {
  if (event.key === "Enter" && !ui.sendBtn.disabled) ui.sendBtn.click();
});

ui.fileInput.addEventListener("change", () => {
  addFiles(ui.fileInput.files);
  ui.fileInput.value = "";
});

ui.dropzone.addEventListener("click", () => ui.fileInput.click());
ui.dropzone.addEventListener("keydown", (event) => {
  if (event.key === "Enter" || event.key === " ") {
    event.preventDefault();
    ui.fileInput.click();
  }
});

let dragDepth = 0;
window.addEventListener("dragenter", (event) => {
  if (!event.dataTransfer?.types?.includes("Files")) return;
  event.preventDefault();
  dragDepth += 1;
  ui.dropzone.classList.add("dragging");
});
window.addEventListener("dragover", (event) => {
  if (!event.dataTransfer?.types?.includes("Files")) return;
  event.preventDefault();
});
window.addEventListener("dragleave", () => {
  dragDepth = Math.max(0, dragDepth - 1);
  if (dragDepth === 0) ui.dropzone.classList.remove("dragging");
});
ui.dropzone.addEventListener("drop", (event) => {
  event.preventDefault();
  dragDepth = 0;
  ui.dropzone.classList.remove("dragging");
  if (event.dataTransfer?.files?.length) addFiles(event.dataTransfer.files);
});
window.addEventListener("drop", (event) => {
  event.preventDefault();
  dragDepth = 0;
  ui.dropzone.classList.remove("dragging");
});

ui.sendBtn.addEventListener("click", () => { void sendAll(); });

ui.engineJsBtn.addEventListener("click", () => {
  if (!sending) void switchEngine("js");
});
ui.engineWasmBtn.addEventListener("click", () => {
  if (!sending) void switchEngine("wasm");
});

ui.webrtcToggle.addEventListener("change", () => {
  webRTCEnabled = ui.webrtcToggle.checked;
  ui.webrtcNote.textContent = webRTCEnabled
    ? "Uses STUN inside the encrypted tunnel, with DERP fallback."
    : "Disabled. All traffic relays through DERP.";
  runtime?.setWebRTCEnabled(webRTCEnabled);
  renderTransport();
});

window.addEventListener("pagehide", () => {
  closing = true;
  stopScanner();
  try { runtime?.close(); } catch {}
});

const initialHashEngine = applyHashAddress();
updateSendButton();
renderTransport();
void boot(initialHashEngine || "js");

// Read-only hook for local debugging and automated tests.
window.__catdrop = {
  incomingItems,
  outgoingItems,
  get engineMode() { return engineMode; },
  get runtime() { return runtime; },
  get listener() { return listener; },
  get activePeers() { return activePeers; },
  get webRTCEnabled() { return webRTCEnabled; },
  get inviteLink() { return inviteLink(); },
  get scannerActive() { return Boolean(scanner); },
  switchEngine,
  normalizeAddress,
};
