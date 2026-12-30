import { Effect, Fiber } from "effect";
import { createJsEngine, isJsAddress, isPairingCode, normalizePairingCode } from "./js-engine";
import { cleanupItemStorage, opfsCreatePart, opfsRemovePart, opfsSweepOrphansEffect } from "./opfs";
import {
  constantTimeEqual,
  createAddressHelpers,
  dayKey,
  decoder,
  DIAL_TIMEOUT_MS,
  encoder,
  F_ACCEPT,
  F_HELLO,
  F_REJECT,
  fileExtension,
  fmtBytes,
  fmtClock,
  fmtDayLabel,
  formatPeerShort,
  isImageType,
  isMagic,
  MAGIC,
  makeResumeToken,
  makeTransferId,
  MAX_TEXT_LEN,
  RateMeter,
  StreamReader,
} from "./protocol";
import { createQrScanner, renderQrSvg } from "./qr";
import { PairedSession } from "./session";
import {
  appendLinkifiedText,
  generateThumbnail,
  getUiRefs,
  ICONS,
  pickFileIcon,
  revokeItemUrls,
  transferStatusText,
} from "./ui";
import type {
  AddressDescription,
  DerpMap,
  DerpRegion,
  EngineCallbacks,
  EngineMode,
  FileHandleLike,
  ListenerInfo,
  PeerTransportInfo,
  TextItem,
  TimelineItem,
  TransferItem,
  TransportConn,
  TransportEngine,
  TransportState,
  WritableLike,
} from "./types";

const DERP_MAP_URL = new URL("./derpmap.json", location.href).href;
const derpMapPromise: Promise<DerpMap | null> = fetch(DERP_MAP_URL)
  .then((r) => (r.ok ? (r.json() as Promise<DerpMap>) : null))
  .catch(() => null);

const { parseInviteInput, normalizeAddress, detectAddressEngine } = createAddressHelpers(
  isPairingCode,
  normalizePairingCode,
  isJsAddress,
);

const ui = getUiRefs();

interface PendingReconnectSnapshot {
  timeline: TimelineItem[];
  seenIds: string[];
  frag: DocumentFragment;
  peerAddress: string;
  peerNodeKey: string;
  resumeToken: string;
  draft: string;
  session: PairedSession | null;
  timer: ReturnType<typeof setTimeout> | null;
}

interface TailcatModule {
  createTailcat: (opts: { webRTC: Record<string, unknown> } & EngineCallbacks) => Promise<TransportEngine>;
}

let runtime: TransportEngine | null = null;
let listener: ListenerInfo | null = null;
let session: PairedSession | null = null;
let sessionEnded = false;
let disconnectedLabel = "Peer disconnected.";
let lastPeerAddress = "";
let lastPeerNodeKey = "";
let lastPeerConnKey = "";
let sessionResumeToken = "";
let outgoingResumeToken = "";
let pendingReconnect: PendingReconnectSnapshot | null = null;
let previewCurrentItem: TransferItem | null = null;
let engineMode: EngineMode = "js";
let bootSeq = 0;
let fatalError: string | null = null;
let closing = false;
let connecting = false;
let connectAbort: AbortController | null = null;
const OPFS_PICKER_THRESHOLD_BYTES = 2 * 1024 * 1024 * 1024;
const hasSavePicker = typeof globalThis.showSaveFilePicker === "function";
ui.savePickerRow.hidden = !hasSavePicker;
let savePickerEnabled = false;
let webRTCEnabled = ui.webrtcToggle.checked;
let nextFileIdCounter = 1 + (crypto.getRandomValues(new Uint32Array(1))[0] & 0x3fffffff);
let nextMsgIdCounter = 1;
let dragDepth = 0;
let pendingAutoConnect: string | null = null;

const AUTO_RECONNECT_DELAYS_MS = [1000, 2000, 3000, 5000, 8000, 10_000, 10_000, 10_000];
const AUTO_RECONNECT_FOLLOWER_STAGGER_MS = 2500;
const AUTO_RECONNECT_DIAL_TIMEOUT_MS = 12_000;

let autoReconnectFiber: Fiber.Fiber<void, never> | null = null;
let lastDropWasClean = false;

const activePeers = new Map<string, PeerTransportInfo>();
const timeline: TimelineItem[] = [];
const seenIncomingIds = new Set<string>();

/* ---------- Alerts & status UI ---------- */

function showAlert(msg: string): void {
  ui.alertText.textContent = msg;
  ui.alert.hidden = false;
}

function clearAlert(): void {
  ui.alert.hidden = true;
  ui.alertText.textContent = "";
}

function setPath(state: string, label: string, detail?: string): void {
  ui.pathStatus.dataset.state = state;
  ui.pathLabel.textContent = label;
  ui.pathDetail.textContent = detail || "";
}

function peerDetail(peer: PeerTransportInfo | undefined): string {
  if (!peer) return "";
  const parts: string[] = [];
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

function currentTransportState(): TransportState | null {
  if (!session) return null;
  const peer = activePeers.get(session.peerNodeKey) || Array.from(activePeers.values())[0];
  return peer?.state || "derp";
}

function updateDisconnectButton(state: string, label: string): void {
  ui.disconnectBtn.dataset.state = state || "idle";
  const tip = label ? `Disconnect · ${label}` : "Disconnect";
  ui.disconnectBtn.title = tip;
  ui.disconnectBtn.setAttribute("aria-label", tip);
}

function renderTransport(): void {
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
    const labels: Record<string, string> = {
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

let lastViewportHeight = 0;
function isNearBottom(): boolean {
  const el = ui.chatScroll || ui.chatLog;
  return el.scrollHeight - el.scrollTop - el.clientHeight < 96;
}

function scrollChatToBottom(): void {
  const el = ui.chatScroll || ui.chatLog;
  el.scrollTop = el.scrollHeight;
}

function syncViewportHeight(): void {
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

function canQueueOffline(): boolean {
  return Boolean(!session && sessionEnded && lastPeerAddress);
}

function autoGrowComposer(): void {
  if (!ui.msgInput.value) {
    ui.msgInput.style.height = "";
  } else {
    ui.msgInput.style.height = "auto";
    ui.msgInput.style.height = `${Math.max(34, Math.min(128, ui.msgInput.scrollHeight))}px`;
  }
  ui.sendBtn.disabled = (!session && !canQueueOffline()) || !ui.msgInput.value.trim();
}

function updateEngineUI(): void {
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

function updateConnectButton(): void {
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

function syncView(): void {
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
  ui.reconnectBtn.classList.toggle("spinning", connecting);
  const reconnectSpan = ui.reconnectBtn.querySelector("span");
  if (reconnectSpan) {
    reconnectSpan.textContent = connecting ? "Reconnecting…" : "Reconnect now";
  }
  ui.cancelReconnectBtn.hidden = !sessionEnded || paired || !autoReconnectFiber;
  if (!paired) {
    ui.dropOverlay.hidden = true;
    dragDepth = 0;
  }
  const peerKey = paired ? session!.peerNodeKey : lastPeerNodeKey;
  if (ui.detailPeer) ui.detailPeer.textContent = peerKey ? formatPeerShort(peerKey) : "-";
  syncViewportHeight();
  autoGrowComposer();
  updateConnectButton();
  updateEngineUI();
  updateTransferCounts();
  renderTransport();
  syncSettingsPair();
}

function cancelConnect(): void {
  const ctrl = connectAbort;
  connectAbort = null;
  connecting = false;
  updateConnectButton();
  updateEngineUI();
  renderTransport();
  if (ctrl) ctrl.abort(new DOMException("Cancelled", "AbortError"));
}

/* ---------- Previews & timeline rendering ---------- */

function syncPreviewAction(item: TransferItem | null): void {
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

function openPreview(item: TransferItem): void {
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

function demoteBrokenPhoto(item: TransferItem): void {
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

function renderThumbElement(item: TransferItem): HTMLElement {
  const src = item.previewFailed ? null : item.previewUrl || item.thumb;
  const isClickable = Boolean(src);
  const el = document.createElement(isClickable ? "button" : "div");
  el.className = "file-thumb";
  if (isClickable) {
    (el as HTMLButtonElement).type = "button";
    el.title = "Preview image";
    el.setAttribute("aria-label", `Preview ${item.name}`);
    el.addEventListener("click", () => openPreview(item));
    const img = document.createElement("img");
    img.src = src!;
    img.alt = "";
    img.decoding = "async";
    img.addEventListener("error", () => {
      demoteBrokenPhoto(item);
    });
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

function renderPhotoWrap(item: TransferItem): HTMLButtonElement | null {
  const src = item.previewFailed ? null : item.previewUrl || item.thumb;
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
  img.addEventListener("error", () => {
    demoteBrokenPhoto(item);
  });
  btn.append(img);
  return btn;
}

function refreshThumb(item: TransferItem): void {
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
    if (refs.photo && nextPhoto) {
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

function ensureChatEmptyState(): void {
  const existing = ui.chatLog.querySelector(".chat-empty");
  if (timeline.length === 0) {
    const text = session ? "Connected. Send a message or drop a file." : "No messages in this session.";
    if (!existing) {
      const empty = document.createElement("div");
      empty.className = "chat-empty";
      empty.textContent = text;
      ui.chatLog.append(empty);
    } else {
      existing.textContent = text;
    }
  } else if (existing) {
    existing.remove();
  }
}

function updateTransferCounts(): void {
  const clearable = timeline.some((t) => {
    if (t.kind === "text") return true;
    return t.state === "done" || t.state === "error" || t.state === "rejected";
  });
  ui.clearTransfers.hidden = !clearable;
  const waitingIn = timeline.filter((t) => t.kind === "file" && t.dir === "in" && t.state === "waiting").length;
  ui.saveAllBtn.hidden = waitingIn < 2 || !session;
  if (waitingIn >= 2) {
    const span = ui.saveAllBtn.querySelector("span");
    if (span) span.textContent = `Save all (${waitingIn})`;
  }
  ensureChatEmptyState();
}

function appendTimelineRow(item: TimelineItem, rowEl: HTMLDivElement, shouldStick: boolean): void {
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

function renderMsgStatusIcon(item: TextItem): string {
  if (item.dir !== "out") return "";
  if (item.state === "sent") return ICONS.checkSmall;
  if (item.state === "sending" || item.state === "queued") return ICONS.clockSmall;
  return "";
}

function copyMessageText(text: string, btn: HTMLButtonElement): void {
  if (!navigator.clipboard?.writeText) return;
  navigator.clipboard
    .writeText(text)
    .then(() => {
      btn.dataset.copied = "true";
      btn.innerHTML = ICONS.check;
      setTimeout(() => {
        delete btn.dataset.copied;
        btn.innerHTML = ICONS.copy;
      }, 1400);
    })
    .catch(() => {});
}

function addTextMessage(item: TextItem): void {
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
    if ((e.target as HTMLElement | null)?.closest("a")) return;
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
      session.retryText(item);
    } else if (lastPeerAddress && !connecting) {
      void connectToPeer(lastPeerAddress);
    }
  });
  errRow.append(errLabel, retryBtn);

  row.append(wrap, queuedRow, errRow);
  item.refs = { root: row, bubble, time, statusIcon, queuedRow, errRow, errLabel, retryBtn };
  appendTimelineRow(item, row, stick);
}

function updateTextMessage(item: TextItem): void {
  const refs = item.refs;
  if (!refs) return;
  refs.root.dataset.state = item.state || "sent";
  if (refs.time) refs.time.textContent = fmtClock(item.ts);
  if (refs.statusIcon) {
    const html = renderMsgStatusIcon(item);
    refs.statusIcon.innerHTML = html;
    refs.statusIcon.hidden = !html;
  }
  if (refs.queuedRow) refs.queuedRow.hidden = item.state !== "queued";
  if (refs.errRow) {
    refs.errRow.hidden = item.state !== "error";
    if (refs.errLabel) refs.errLabel.textContent = item.error ? `Not sent · ${item.error}` : "Not sent";
  }
  updateTransferCounts();
}

function addTransferRow(item: TransferItem): void {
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

  let photo: HTMLButtonElement | null = null;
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

  let saveBtn: HTMLButtonElement | null = null;
  let discardBtn: HTMLButtonElement | null = null;
  if (item.dir === "in") {
    saveBtn = document.createElement("button");
    saveBtn.type = "button";
    saveBtn.className = "btn btn-sm btn-primary";
    saveBtn.innerHTML = `${ICONS.download}<span>Save</span>`;
    saveBtn.addEventListener("click", () => {
      void acceptIncomingFile(item);
    });

    discardBtn = document.createElement("button");
    discardBtn.type = "button";
    discardBtn.className = "text-btn subtle";
    discardBtn.textContent = "Discard";
    discardBtn.addEventListener("click", () => {
      void rejectIncomingFile(item);
    });
    actions.append(saveBtn, discardBtn);
  }

  const pauseBtn = document.createElement("button");
  pauseBtn.type = "button";
  pauseBtn.className = "text-btn subtle";
  pauseBtn.textContent = "Pause";
  pauseBtn.hidden = true;
  pauseBtn.addEventListener("click", () => {
    void session?.pauseTransfer(item);
  });

  const resumeBtn = document.createElement("button");
  resumeBtn.type = "button";
  resumeBtn.className = "btn btn-sm btn-primary";
  resumeBtn.textContent = "Resume";
  resumeBtn.hidden = true;
  resumeBtn.addEventListener("click", () => {
    void session?.resumeTransfer(item);
  });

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
  item.refs = {
    root: row,
    card,
    photo,
    thumb,
    bar,
    status,
    saveBtn,
    discardBtn,
    pauseBtn,
    resumeBtn,
    cancelBtn,
    doneIcon,
    dirPill,
    time,
  };
  appendTimelineRow(item, row, stick);
  updateTransferItem(item);
}

function updateTransferItem(item: TransferItem): void {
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
    const showCancel =
      item.state === "sending" ||
      item.state === "receiving" ||
      item.state === "paused" ||
      (item.dir === "out" && item.state === "waiting");
    refs.cancelBtn.hidden = !showCancel;
  }
  if (refs.doneIcon) refs.doneIcon.hidden = item.state !== "done";
  if (refs.dirPill) {
    const label = refs.dirPill.querySelector("span");
    if (label) {
      if (item.dir === "in") {
        const map: Record<string, string> = {
          done: "Received",
          paused: "Paused",
          error: item.error === "Cancelled" ? "Cancelled" : "Failed",
          rejected: "Declined",
          finishing: "Saving",
        };
        label.textContent = map[item.state] || "Incoming";
      } else {
        const map: Record<string, string> = {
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

function syncTimelineGrouping(): void {
  for (const el of ui.chatLog.querySelectorAll(".chat-day")) el.remove();
  let prev: TimelineItem | null = null;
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

function discardPendingReconnect(): void {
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

function restorePendingReconnect(sess: PairedSession): void {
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
  if (snap.resumeToken) sessionResumeToken = snap.resumeToken;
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

function resetTimeline(): void {
  discardPendingReconnect();
  for (const t of timeline) {
    if (t.kind === "file") {
      cleanupItemStorage(t);
      revokeItemUrls(t);
    }
  }
  timeline.length = 0;
  seenIncomingIds.clear();
  sessionResumeToken = "";
  ui.chatLog.replaceChildren();
  updateTransferCounts();
}

function clearFinishedTransfers(): void {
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

/* ---------- Incoming accept / reject ---------- */

async function acceptIncomingFile(item: TransferItem): Promise<"ok" | "aborted" | "skipped" | "error"> {
  if (!session || item.state !== "waiting") return "skipped";
  clearAlert();
  item.state = "choosing";
  updateTransferItem(item);

  let writable: WritableLike | null = null;
  let saveHandle: FileHandleLike | null = null;
  let opfsName: string | null = null;
  let opfsHandle: FileHandleLike | null = null;
  let storage: "picker" | "opfs" | "memory" = "memory";

  // Default to OPFS -> browser Downloads so files appear in Chrome's Downloads bubble on PC too.
  // Use showSaveFilePicker only when opted in or for very large files (> 2 GB).
  const usePicker = hasSavePicker && (savePickerEnabled || item.size > OPFS_PICKER_THRESHOLD_BYTES);
  if (usePicker && globalThis.showSaveFilePicker) {
    try {
      saveHandle = await globalThis.showSaveFilePicker({ suggestedName: item.name });
      writable = await saveHandle.createWritable();
      storage = "picker";
    } catch (err) {
      if ((err as { name?: string })?.name === "AbortError") {
        item.state = "waiting";
        updateTransferItem(item);
        return "aborted";
      }
      saveHandle = null;
      writable = null;
    }
  }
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
    await session.failIncomingFile(item, err instanceof Error ? err.message : String(err));
    return "error";
  }
}

async function rejectIncomingFile(item: TransferItem): Promise<void> {
  if (!session || item.state !== "waiting") return;
  session.incoming.delete(item.fileId);
  revokeItemUrls(item);
  item.refs?.root?.remove();
  const idx = timeline.indexOf(item);
  if (idx >= 0) timeline.splice(idx, 1);
  syncTimelineGrouping();
  updateTransferCounts();
  try {
    await session.sendFrame(F_REJECT, item.fileId, encoder.encode(JSON.stringify({ tid: item.tid })));
  } catch {}
}

/* ---------- Session lifecycle & dialing ---------- */

function stopAutoReconnect(): void {
  if (!autoReconnectFiber) return;
  const f = autoReconnectFiber;
  autoReconnectFiber = null;
  Effect.runFork(Fiber.interrupt(f));
}

function startAutoReconnect(immediate = false): void {
  if (closing || !sessionEnded || session || !lastPeerAddress || lastDropWasClean) return;
  if (autoReconnectFiber) return;
  const isLeader = !listener?.nodeKey || !lastPeerNodeKey || listener.nodeKey < lastPeerNodeKey;
  const initialStagger = !immediate && !isLeader ? AUTO_RECONNECT_FOLLOWER_STAGGER_MS : 0;

  let fiber: Fiber.Fiber<void, never> | null = null;
  const loop = Effect.gen(function* () {
    for (let i = 0; i < AUTO_RECONNECT_DELAYS_MS.length; i += 1) {
      const baseDelay = i === 0 && immediate ? 0 : AUTO_RECONNECT_DELAYS_MS[i] + (i === 0 ? initialStagger : 0);
      if (baseDelay > 0) {
        let remainingMs = baseDelay;
        while (remainingMs > 0) {
          if (closing || !sessionEnded || session || !lastPeerAddress || lastDropWasClean) return;
          const secs = Math.max(1, Math.ceil(remainingMs / 1000));
          disconnectedLabel = `Reconnecting in ${secs}s…`;
          syncView();
          const step = Math.min(1000, remainingMs);
          yield* Effect.sleep(step);
          remainingMs -= step;
        }
      }
      if (closing || !sessionEnded || session || !lastPeerAddress || lastDropWasClean) return;
      if (typeof navigator !== "undefined" && navigator.onLine === false) {
        disconnectedLabel = "Offline · waiting to reconnect…";
        syncView();
        continue;
      }
      if (!connecting) {
        disconnectedLabel = "Reconnecting…";
        syncView();
        yield* Effect.promise(() => connectToPeer(lastPeerAddress, { silent: true }));
      }
      if (session || !sessionEnded || closing || lastDropWasClean) return;
    }
    if (!session && sessionEnded && !lastDropWasClean) {
      disconnectedLabel = "Connection lost.";
    }
  }).pipe(
    Effect.ensuring(
      Effect.sync(() => {
        if (fiber && autoReconnectFiber === fiber) {
          autoReconnectFiber = null;
          syncView();
        }
      }),
    ),
  );

  fiber = Effect.runFork(loop);
  autoReconnectFiber = fiber;
  syncView();
}

const sessionHost = {
  timeline,
  seenIncomingIds,
  getListener: () => listener,
  getLastPeerNodeKey: () => lastPeerNodeKey,
  consumeOutgoingResumeToken: () => {
    const tok = outgoingResumeToken;
    outgoingResumeToken = "";
    return tok;
  },
  setLastPeerAddress: (addr: string) => {
    lastPeerAddress = addr;
  },
  setLastPeerNodeKey: (key: string) => {
    lastPeerNodeKey = key;
  },
  currentTransportState,
  nextFileId: () => nextFileIdCounter++,
  nextMsgId: () => nextMsgIdCounter++,
  isCurrentSession: (sess: PairedSession) => session === sess,
  onSessionDestroyed: (sess: PairedSession, endedText: string | null, cleanBye: boolean) => {
    if (session === sess) {
      session = null;
      lastDropWasClean = cleanBye;
      if (timeline.length > 0 && !closing) {
        sessionEnded = true;
        disconnectedLabel = endedText || "Connection lost.";
        if (!cleanBye && lastPeerAddress) {
          startAutoReconnect();
        }
      } else {
        sessionEnded = false;
        stopAutoReconnect();
      }
    }
  },
  showAlert,
  syncView,
  addTextMessage,
  updateTextMessage,
  addTransferRow,
  updateTransferItem,
  refreshThumb,
  onHelloCheckReconnect: (sess: PairedSession, incomingNodeKey: string, incomingResume: string) => {
    if (pendingReconnect && pendingReconnect.session === sess) {
      const resumeMatch = Boolean(
        incomingResume &&
          pendingReconnect.resumeToken &&
          constantTimeEqual(incomingResume, pendingReconnect.resumeToken),
      );
      const keyMatch = Boolean(incomingNodeKey && incomingNodeKey === pendingReconnect.peerNodeKey);
      if (resumeMatch || keyMatch) {
        restorePendingReconnect(sess);
        if (incomingNodeKey) lastPeerNodeKey = incomingNodeKey;
      } else {
        discardPendingReconnect();
      }
    }
  },
};

function attachSession(conn: TransportConn, reader: StreamReader, { isReconnect = false } = {}): void {
  if (session && !session.closed) {
    void conn.close().catch(() => {});
    return;
  }
  clearAlert();
  stopAutoReconnect();
  lastDropWasClean = false;
  discardPendingReconnect();
  const peerKey = conn.peerNodeKey || "";
  const matchesKnownPeer = Boolean(peerKey && (peerKey === lastPeerNodeKey || peerKey === lastPeerConnKey));
  const samePeerReconnect = Boolean((isReconnect || sessionEnded) && matchesKnownPeer);
  const wasEndedWithHistory = Boolean(sessionEnded && lastPeerNodeKey && timeline.length > 0 && !samePeerReconnect);
  sessionEnded = false;

  let stagedSnap: PendingReconnectSnapshot | null = null;
  if (wasEndedWithHistory) {
    const savedFrag = document.createDocumentFragment();
    while (ui.chatLog.firstChild) savedFrag.append(ui.chatLog.firstChild);
    stagedSnap = {
      timeline: timeline.splice(0, timeline.length),
      seenIds: Array.from(seenIncomingIds),
      frag: savedFrag,
      peerAddress: lastPeerAddress,
      peerNodeKey: lastPeerNodeKey,
      resumeToken: sessionResumeToken,
      draft: ui.msgInput.value,
      session: null,
      timer: null,
    };
    seenIncomingIds.clear();
    lastPeerAddress = "";
    lastPeerNodeKey = "";
    lastPeerConnKey = "";
    sessionResumeToken = makeResumeToken();
    ui.msgInput.value = "";
  } else if (!samePeerReconnect) {
    resetTimeline();
    lastPeerAddress = "";
    lastPeerNodeKey = "";
    lastPeerConnKey = "";
    sessionResumeToken = makeResumeToken();
    ui.msgInput.value = "";
  } else if (!sessionResumeToken) {
    sessionResumeToken = makeResumeToken();
  }
  if (peerKey) lastPeerConnKey = peerKey;
  if (!lastPeerNodeKey && peerKey) lastPeerNodeKey = peerKey;

  session = new PairedSession(conn, reader, sessionHost);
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

async function waitForResumeHello(conn: TransportConn, reader: StreamReader, timeoutMs = 3000): Promise<{
  addr: string;
  nodeKey: string;
  resume: string;
} | null> {
  const timer = setTimeout(() => {
    void conn.close().catch(() => {});
  }, timeoutMs);
  try {
    const hdr = await reader.readExact(9);
    if (!hdr) return null;
    const type = hdr[0];
    const view = new DataView(hdr.buffer, hdr.byteOffset, 9);
    const len = view.getUint32(5, false);
    if (type !== F_HELLO || len === 0 || len > 4096) return null;
    const payload = await reader.readExact(len);
    if (!payload) return null;
    const info = JSON.parse(decoder.decode(payload)) as Record<string, unknown>;
    const resume =
      typeof info?.resume === "string" && /^[0-9a-f]{32}$/i.test(info.resume) ? info.resume.toLowerCase() : "";
    const addr =
      typeof info?.addr === "string" &&
      info.addr.length < 512 &&
      !/\s/.test(info.addr) &&
      (isJsAddress(info.addr) || (info.addr as string).startsWith("tc"))
        ? info.addr
        : "";
    const nodeKey =
      typeof info?.nodeKey === "string" && info.nodeKey && info.nodeKey.length < 128 ? info.nodeKey : "";
    return { addr, nodeKey, resume };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function handleIncomingConnection(conn: TransportConn): Promise<void> {
  const reader = new StreamReader(conn);
  let magic: Uint8Array | null;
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

  // If a session is currently active, only allow a new connection to take over when it
  // presents the matching per-session resume token from this device's Settings QR/link.
  if (session && !session.closed) {
    if (!sessionResumeToken) {
      await conn.close().catch(() => {});
      return;
    }
    const hello = await waitForResumeHello(conn, reader);
    if (!hello || !constantTimeEqual(hello.resume, sessionResumeToken)) {
      await conn.close().catch(() => {});
      return;
    }
    const oldSession = session;
    session = null;
    oldSession.destroy(null, null, "replaced", true);
    sessionEnded = false;
    stopAutoReconnect();
    lastDropWasClean = false;
    if (hello.addr) lastPeerAddress = hello.addr;
    if (hello.nodeKey) lastPeerNodeKey = hello.nodeKey;
    if (conn.peerNodeKey) lastPeerConnKey = conn.peerNodeKey;
    session = new PairedSession(conn, reader, sessionHost);
    syncView();
    autoGrowComposer();
    void session.startReadLoop();
    return;
  }

  attachSession(conn, reader);
}

async function connectToPeer(rawValue?: string, { silent = false }: { silent?: boolean } = {}): Promise<void> {
  if (connecting || session) return;
  if (!silent) clearAlert();
  const parsed = parseInviteInput(rawValue ?? ui.peerInput.value);
  const address = parsed.address;
  if (!address) {
    if (!silent) showAlert("Enter a pairing code, address, or invite link first.");
    return;
  }
  const targetEngine = detectAddressEngine(address);
  if (!targetEngine) {
    if (!silent) showAlert("That doesn't look like a valid pairing code or address.");
    return;
  }
  if (parsed.resumeToken) outgoingResumeToken = parsed.resumeToken;
  ui.peerInput.value = address;
  const controller = new AbortController();
  connectAbort = controller;
  connecting = true;
  syncView();

  let conn: TransportConn | null = null;
  try {
    if (targetEngine !== engineMode || !runtime || !listener) {
      await boot(targetEngine);
    }
    if (controller.signal.aborted) throw controller.signal.reason;
    if (!runtime) throw new Error("Transport engine failed to start.");
    await runtime.describeAddress(address);

    const timeoutMs = silent ? AUTO_RECONNECT_DIAL_TIMEOUT_MS : DIAL_TIMEOUT_MS;
    const timer = setTimeout(() => controller.abort(new Error("Connection timed out")), timeoutMs);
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
    if (!silent && (err as { name?: string })?.name !== "AbortError") {
      showAlert(err instanceof Error ? err.message : String(err));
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

function renderAddressDetails(desc: AddressDescription, map: DerpMap | null): void {
  if (listener?.nodeKey) ui.detailNode.textContent = listener.nodeKey;
  let hostName = "";
  let regionEntry: DerpRegion | null = null;
  if (Array.isArray(desc?.Region)) {
    for (const region of desc.Region) {
      if (region?.RegionID != null || region?.RegionCode) regionEntry = region;
      const node = Array.isArray(region?.Nodes) ? region.Nodes[0] : null;
      if (node?.HostName) hostName = node.HostName;
    }
  }
  if (map?.Regions) {
    const entries = Object.values(map.Regions);
    const match =
      hostName &&
      entries.find((r) => (r.Nodes || []).some((n) => n.HostName?.toLowerCase() === hostName.toLowerCase()));
    if (match) regionEntry = match;
    else if (desc?.RegionID != null) regionEntry = map.Regions[String(desc.RegionID)] || regionEntry;
  }
  const parts: string[] = [];
  if (regionEntry?.RegionCode) parts.push(regionEntry.RegionCode);
  if (regionEntry?.RegionID != null) parts.push(`(${regionEntry.RegionID})`);
  if (regionEntry?.RegionName) parts.push(`- ${regionEntry.RegionName}`);
  const label = parts.join(" ");
  let text = label && hostName ? `${label} · ${hostName}` : label || hostName;
  if (!text && desc?.RegionID != null) text = String(desc.RegionID);
  ui.detailRegion.textContent = text || "unknown";
}

function handleRuntimeError(err: unknown, seq = bootSeq): void {
  if (closing || seq !== bootSeq) return;
  const msg = err instanceof Error ? err.message : String(err);
  fatalError = msg;
  runtime = null;
  showAlert(`Engine stopped: ${msg}`);
  ui.engineNotice.hidden = false;
  ui.engineNoticeText.textContent = `Engine stopped: ${msg}`;
  ui.engineNotice.querySelector(".spinner")?.remove();
  renderTransport();
}

function ensureNoticeSpinner(): void {
  if (!ui.engineNotice.querySelector(".spinner")) {
    const s = document.createElement("span");
    s.className = "spinner";
    s.setAttribute("aria-hidden", "true");
    ui.engineNotice.prepend(s);
  }
}

function inviteLink(): string {
  if (!listener?.address) return "";
  return `${location.origin}${location.pathname}${location.search}#${listener.address}`;
}

function settingsInviteLink(): string {
  const base = inviteLink();
  if (!base) return "";
  const canResume = Boolean((session || (sessionEnded && timeline.length > 0)) && sessionResumeToken);
  return canResume ? `${base}&r=${sessionResumeToken}` : base;
}

function syncSettingsPair(): void {
  if (!listener?.address) {
    ui.settingsPair.hidden = true;
    return;
  }
  ui.settingsPair.hidden = false;
  const code = engineMode === "js" ? runtime?.pairingCode || "" : "";
  ui.settingsCodeBlock.hidden = !code;
  if (code) ui.settingsPairingCode.textContent = code;
  const inChat = Boolean(session || (sessionEnded && timeline.length > 0));
  ui.settingsPairHint.textContent = inChat
    ? "Scan the QR or open the link to continue this chat on a new tab or device."
    : "Scan the QR or share this code to pair.";
  if (ui.settingsDialog.open) {
    renderQrSvg(ui.settingsQrCode, settingsInviteLink());
  }
}

async function boot(mode: EngineMode = engineMode): Promise<void> {
  const seq = ++bootSeq;
  if (runtime) {
    try {
      runtime.close();
    } catch {}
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

  let instance: TransportEngine | null = null;
  try {
    const callbacks: EngineCallbacks = {
      onConnection: (conn) => {
        if (seq !== bootSeq) {
          void conn.close().catch(() => {});
          return;
        }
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
        syncSettingsPair();
      },
      onError: (err) => handleRuntimeError(err, seq),
    };

    if (mode === "wasm") {
      // Load prebuilt tailcat-wasm dynamically from public/dist/index.js only when requested.
      const wasmUrl = new URL("./dist/index.js", location.href).href;
      const { createTailcat } = (await import(/* @vite-ignore */ wasmUrl)) as TailcatModule;
      if (seq !== bootSeq) return;
      instance = await createTailcat({ webRTC: {}, ...callbacks });
    } else {
      instance = await createJsEngine(callbacks);
    }

    if (seq !== bootSeq) {
      try {
        instance.close();
      } catch {}
      return;
    }

    runtime = instance;
    runtime.setWebRTCEnabled(webRTCEnabled);

    const nextListener = await runtime.listenWithIdentity(DERP_MAP_URL);
    if (seq !== bootSeq) {
      try {
        runtime.close();
      } catch {}
      return;
    }

    listener = nextListener;
    ui.listenAddr.textContent = listener.address;
    ui.addressArea.hidden = false;
    if (mode === "js") {
      ui.codeBlock.hidden = false;
      ui.pairingCode.textContent = runtime.pairingCode || "…";
    }
    renderQrSvg(ui.qrCode, inviteLink());
    syncSettingsPair();
    ui.engineNotice.hidden = true;
    ui.detailNode.textContent = listener.nodeKey || "-";
    renderTransport();

    runtime
      .describeAddress(listener.address)
      .then(async (desc) => {
        if (seq !== bootSeq) return;
        renderAddressDetails(desc, await derpMapPromise);
      })
      .catch(() => {});

    if (pendingAutoConnect && !session && !connecting) {
      const addr = pendingAutoConnect;
      pendingAutoConnect = null;
      void connectToPeer(addr);
    }
  } catch (err) {
    if (seq !== bootSeq) return;
    if (instance) {
      try {
        instance.close();
      } catch {}
    }
    runtime = null;
    handleRuntimeError(err, seq);
  }
}

/* ---------- Events ---------- */

const copyTimers = new WeakMap<HTMLElement, ReturnType<typeof setTimeout>>();
function flashButton(btn: HTMLButtonElement, label: string, ok = true): void {
  const span = btn.querySelector("span");
  const svg = btn.querySelector("svg");
  if (!span) return;
  if (!btn.dataset.origLabel) btn.dataset.origLabel = span.textContent || "";
  if (svg && !btn.dataset.origIcon) btn.dataset.origIcon = svg.outerHTML;
  const prev = copyTimers.get(btn);
  if (prev) clearTimeout(prev);
  span.textContent = label;
  if (svg && ok) svg.outerHTML = ICONS.check;
  btn.dataset.copied = ok ? "true" : "false";
  ui.copyNote.textContent = label;
  copyTimers.set(
    btn,
    setTimeout(() => {
      span.textContent = btn.dataset.origLabel || "";
      const curSvg = btn.querySelector("svg");
      if (curSvg && btn.dataset.origIcon) curSvg.outerHTML = btn.dataset.origIcon;
      delete btn.dataset.copied;
      ui.copyNote.textContent = "";
      copyTimers.delete(btn);
    }, 1800),
  );
}

async function copyPairingCode(flashTarget: HTMLElement): Promise<void> {
  const code = runtime?.pairingCode;
  if (!code) return;
  try {
    await navigator.clipboard.writeText(code);
    flashButton(ui.copyCode, "Copied");
    if (flashTarget === ui.pairingCode) {
      ui.pairingCode.dataset.copied = "true";
      setTimeout(() => {
        delete ui.pairingCode.dataset.copied;
      }, 1200);
    }
  } catch {
    flashButton(ui.copyCode, "Failed", false);
  }
}

function queueOfflineText(rawText: string): void {
  const text = String(rawText ?? "").replace(/\r\n?/g, "\n").trim();
  if (!text) return;
  if (text.length > MAX_TEXT_LEN) {
    showAlert(`Message is too long (max ${Math.round(MAX_TEXT_LEN / 1024)} KB).`);
    return;
  }
  addTextMessage({
    kind: "text",
    dir: "out",
    msgId: nextMsgIdCounter++,
    text,
    ts: Date.now(),
    state: "queued",
    error: null,
    refs: null,
  });
}

async function queueOfflineFile(file: File): Promise<void> {
  if (!canQueueOffline()) return;
  const fileId = nextFileIdCounter++;
  const tid = makeTransferId();
  const ts = Date.now();
  const previewUrl = isImageType(file.type, file.name) ? URL.createObjectURL(file) : null;
  const item: TransferItem = {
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

function submitChatMessage(): void {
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

ui.alertClose.addEventListener("click", clearAlert);
ui.copyCode.addEventListener("click", () => {
  void copyPairingCode(ui.copyCode);
});
ui.pairingCode.addEventListener("click", () => {
  void copyPairingCode(ui.pairingCode);
});
ui.rotateCode.addEventListener("click", async () => {
  if (!runtime?.rotatePairingCode) return;
  ui.rotateCode.disabled = true;
  ui.rotateCode.classList.add("spinning");
  ui.pairingCode.textContent = "…";
  try {
    await runtime.rotatePairingCode();
  } catch (err) {
    showAlert(`Could not rotate code: ${err instanceof Error ? err.message : String(err)}`);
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
    stopAutoReconnect();
    lastDropWasClean = false;
    disconnectedLabel = "Reconnecting…";
    syncView();
    void connectToPeer(lastPeerAddress);
  }
});
ui.cancelReconnectBtn.addEventListener("click", () => {
  stopAutoReconnect();
  if (connecting) cancelConnect();
  lastDropWasClean = true; // Don't immediately restart on focus/online until user clicks Reconnect now.
  disconnectedLabel = "Connection lost.";
  syncView();
});
ui.newSessionBtn.addEventListener("click", () => {
  stopAutoReconnect();
  lastDropWasClean = false;
  if (connecting) cancelConnect();
  sessionEnded = false;
  lastPeerAddress = "";
  lastPeerNodeKey = "";
  lastPeerConnKey = "";
  resetTimeline();
  clearAlert();
  syncView();
});

function setDropDragging(active: boolean): void {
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

window.addEventListener("paste", (e) => {
  if (!session && !canQueueOffline()) return;
  const target = e.target as HTMLElement | null;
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
  const waiting = timeline.filter(
    (t): t is TransferItem => t.kind === "file" && t.dir === "in" && t.state === "waiting",
  );
  for (const item of waiting) {
    const res = await acceptIncomingFile(item);
    if (res === "aborted") break;
  }
});

ui.settingsBtn.addEventListener("click", () => {
  syncSettingsPair();
  if (!ui.settingsDialog.open) {
    ui.settingsDialog.showModal();
    renderQrSvg(ui.settingsQrCode, settingsInviteLink());
  }
});
ui.settingsCopyCode.addEventListener("click", () => {
  const code = runtime?.pairingCode;
  if (!code) return;
  navigator.clipboard?.writeText(code).then(
    () => flashButton(ui.settingsCopyCode, "Copied"),
    () => flashButton(ui.settingsCopyCode, "Failed", false),
  );
});
ui.settingsPairingCode.addEventListener("click", () => {
  const code = runtime?.pairingCode;
  if (!code) return;
  navigator.clipboard?.writeText(code).then(
    () => {
      flashButton(ui.settingsCopyCode, "Copied");
      ui.settingsPairingCode.dataset.copied = "true";
      setTimeout(() => { delete ui.settingsPairingCode.dataset.copied; }, 1200);
    },
    () => flashButton(ui.settingsCopyCode, "Failed", false),
  );
});
ui.settingsCopyLink.addEventListener("click", () => {
  const link = settingsInviteLink();
  if (!link) return;
  navigator.clipboard?.writeText(link).then(
    () => flashButton(ui.settingsCopyLink, "Copied"),
    () => flashButton(ui.settingsCopyLink, "Failed", false),
  );
});
ui.settingsCopyAddr.addEventListener("click", () => {
  if (!listener?.address) return;
  navigator.clipboard?.writeText(listener.address).then(
    () => flashButton(ui.settingsCopyAddr, "Copied"),
    () => flashButton(ui.settingsCopyAddr, "Failed", false),
  );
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
ui.savePickerToggle.addEventListener("change", () => {
  savePickerEnabled = ui.savePickerToggle.checked;
});

/* ---------- QR scanner ---------- */

const qrScanner = createQrScanner({
  dialog: ui.scanDialog,
  video: ui.scanVideo,
  status: ui.scanStatus,
  showAlert,
  clearAlert,
  normalizeAddress,
  detectAddressEngine,
  onDetected: (rawInvite) => {
    const parsed = parseInviteInput(rawInvite);
    if (parsed.resumeToken) outgoingResumeToken = parsed.resumeToken;
    ui.peerInput.value = parsed.address;
    updateConnectButton();
    void connectToPeer(rawInvite);
  },
});

ui.scanBtn.addEventListener("click", () => {
  if (connecting) cancelConnect();
  void qrScanner.open();
});
ui.scanClose.addEventListener("click", () => ui.scanDialog.close());
ui.scanCancel.addEventListener("click", () => ui.scanDialog.close());
ui.scanDialog.addEventListener("click", (e) => {
  if (e.target === ui.scanDialog) ui.scanDialog.close();
});
ui.scanDialog.addEventListener("close", () => qrScanner.stop());

/* ---------- Hash auto-pair ---------- */

function consumeUrlHash(): void {
  if (location.hash) {
    history.replaceState(null, "", `${location.pathname}${location.search}`);
  }
}

function applyHashAddress(): { address: string; targetEngine: EngineMode } | null {
  const raw = location.hash.slice(1);
  if (!raw) {
    ui.pairView.classList.remove("has-invite");
    return null;
  }
  const { address, resumeToken } = parseInviteInput(raw);
  const targetEngine = detectAddressEngine(address);
  if (!targetEngine) {
    ui.pairView.classList.remove("has-invite");
    return null;
  }
  if (resumeToken) outgoingResumeToken = resumeToken;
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

function nudgeAutoReconnect(): void {
  if (closing) return;
  if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
  if (session && !session.closed) {
    session.probeNow();
    return;
  }
  if (!sessionEnded || connecting || !lastPeerAddress || lastDropWasClean) return;
  stopAutoReconnect();
  startAutoReconnect(true);
}

window.addEventListener("online", nudgeAutoReconnect);
window.addEventListener("focus", nudgeAutoReconnect);
document.addEventListener("visibilitychange", nudgeAutoReconnect);

window.addEventListener("pagehide", (event) => {
  if (event?.persisted) return;
  closing = true;
  stopAutoReconnect();
  qrScanner.stop();
  for (const t of timeline) {
    if (t.kind === "file") cleanupItemStorage(t);
  }
  if (session) session.destroy(null);
  try {
    runtime?.close();
  } catch {}
});

Effect.runFork(opfsSweepOrphansEffect);
const initialHash = applyHashAddress();
if (initialHash) pendingAutoConnect = initialHash.address;
syncView();
void boot(initialHash?.targetEngine || "js");

// Read-only debug/test hook.
window.__catdrop = {
  timeline,
  get transfers() {
    return timeline.filter((t) => t.kind === "file");
  },
  get engineMode() {
    return engineMode;
  },
  get runtime() {
    return runtime;
  },
  get listener() {
    return listener;
  },
  get session() {
    return session;
  },
  get paired() {
    return Boolean(session);
  },
  get sessionEnded() {
    return sessionEnded;
  },
  get activePeers() {
    return activePeers;
  },
  get webRTCEnabled() {
    return webRTCEnabled;
  },
  get inviteLink() {
    return inviteLink();
  },
  get settingsInviteLink() {
    return settingsInviteLink();
  },
  connectToPeer,
  switchEngine: (m) => boot(m),
  normalizeAddress,
};
