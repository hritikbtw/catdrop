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
  clearPersistedSession,
  loadPersistedSession,
  restoreTextItems,
  savePersistedSession,
} from "./session-store";
import { chooseSaveStrategy } from "./storage-policy";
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
  IncomingTransfer,
  ListenerInfo,
  OutgoingTransfer,
  PeerTransportInfo,
  StorageTarget,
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

type AppState =
  | { readonly _tag: "booting"; readonly mode: EngineMode }
  | { readonly _tag: "fatal"; readonly mode: EngineMode; readonly message: string }
  | { readonly _tag: "ready" }
  | {
      readonly _tag: "connecting";
      readonly abort: AbortController;
      readonly priorEnded: boolean;
      readonly silent: boolean;
      readonly retry: Fiber.Fiber<void, never> | null;
    }
  | { readonly _tag: "paired"; readonly session: PairedSession }
  | {
      readonly _tag: "disconnected";
      readonly reason: string;
      readonly clean: boolean;
      readonly retry: Fiber.Fiber<void, never> | null;
    }
  | { readonly _tag: "closing" };

let runtime: TransportEngine | null = null;
let listener: ListenerInfo | null = null;
let appState: AppState = { _tag: "booting", mode: "js" };
let lastPeerAddress = "";
let lastPeerNodeKey = "";
let lastPeerConnKey = "";
let sessionResumeToken = "";
let outgoingResumeToken = "";
let pendingReconnect: PendingReconnectSnapshot | null = null;
let previewCurrentItem: TransferItem | null = null;
let engineMode: EngineMode = "js";
let bootSeq = 0;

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

function getSession(): PairedSession | null {
  return appState._tag === "paired" ? appState.session : null;
}

function isSessionEnded(): boolean {
  return appState._tag === "disconnected" || (appState._tag === "connecting" && appState.priorEnded);
}

function isConnecting(): boolean {
  return appState._tag === "connecting";
}

function isClosing(): boolean {
  return appState._tag === "closing";
}

function getRetryFiber(): Fiber.Fiber<void, never> | null {
  return appState._tag === "disconnected" || appState._tag === "connecting" ? appState.retry : null;
}

function isLastDropClean(): boolean {
  return appState._tag === "disconnected" ? appState.clean : false;
}

function getDisconnectedLabel(): string {
  if (appState._tag === "disconnected") return appState.reason;
  if (appState._tag === "connecting" && appState.priorEnded) return "Reconnecting…";
  return "Peer disconnected.";
}

function setDisconnectedLabel(label: string): void {
  if (appState._tag === "disconnected") {
    appState = { ...appState, reason: label };
  }
}

function copyText(text: string | undefined, flashBtn: HTMLButtonElement, codeEl?: HTMLElement): void {
  if (!text) return;
  const nav = navigator.clipboard;
  if (!nav?.writeText) {
    flashButton(flashBtn, "Failed", false);
    return;
  }
  nav.writeText(text).then(
    () => {
      flashButton(flashBtn, "Copied");
      if (codeEl) {
        codeEl.dataset.copied = "true";
        setTimeout(() => {
          delete codeEl.dataset.copied;
        }, 1200);
      }
    },
    () => flashButton(flashBtn, "Failed", false),
  );
}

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
  const sess = getSession();
  if (!sess) return null;
  const peer = activePeers.get(sess.peerNodeKey) || Array.from(activePeers.values())[0];
  return peer?.state || "derp";
}

function updateDisconnectButton(state: string, label: string): void {
  ui.disconnectBtn.dataset.state = state || "idle";
  const tip = label ? `Disconnect · ${label}` : "Disconnect";
  ui.disconnectBtn.title = tip;
  ui.disconnectBtn.setAttribute("aria-label", tip);
}

function renderTransport(): void {
  switch (appState._tag) {
    case "fatal":
      setPath("error", "Stopped", appState.message);
      updateDisconnectButton("error", "Stopped");
      ui.detailTransport.textContent = "Stopped after error";
      return;
    case "booting":
      setPath("loading", "Connecting…", appState.mode === "wasm" ? "Loading WASM" : "Starting relay");
      updateDisconnectButton("connecting", "Connecting…");
      ui.detailTransport.textContent = "Loading…";
      return;
    case "connecting": {
      const label = appState.priorEnded ? "Reconnecting…" : "Connecting…";
      setPath("connecting", label, "Handshaking");
      updateDisconnectButton("connecting", label);
      ui.detailTransport.textContent = appState.priorEnded ? "Reconnecting…" : "Pairing…";
      return;
    }
    case "disconnected":
      setPath("idle", "Disconnected", "");
      updateDisconnectButton("idle", "Disconnected");
      ui.detailTransport.textContent = "Disconnected";
      return;
    case "ready":
    case "closing":
      if (!runtime || !listener) {
        setPath("loading", "Connecting…", engineMode === "wasm" ? "Loading WASM" : "Starting relay");
        updateDisconnectButton("connecting", "Connecting…");
        ui.detailTransport.textContent = "Loading…";
      } else {
        setPath("idle", "Ready", "Not paired");
        updateDisconnectButton("idle", "");
        ui.detailTransport.textContent = webRTCEnabled ? "WebRTC (STUN, DERP fallback)" : "DERP relay only";
      }
      return;
    case "paired": {
      const peer = activePeers.get(appState.session.peerNodeKey) || Array.from(activePeers.values())[0];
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
      return;
    }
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
  return Boolean(!getSession() && isSessionEnded() && lastPeerAddress);
}

function autoGrowComposer(): void {
  if (!ui.msgInput.value) {
    ui.msgInput.style.height = "";
    ui.msgInput.style.overflowY = "";
  } else {
    ui.msgInput.style.height = "auto";
    const sh = ui.msgInput.scrollHeight;
    ui.msgInput.style.height = `${Math.max(34, Math.min(128, sh))}px`;
    ui.msgInput.style.overflowY = sh > 128 ? "auto" : "hidden";
  }
  ui.sendBtn.disabled = (!getSession() && !canQueueOffline()) || !ui.msgInput.value.trim();
}

function updateEngineUI(): void {
  const isWasm = engineMode === "wasm";
  ui.engineJsBtn.setAttribute("aria-pressed", String(!isWasm));
  ui.engineWasmBtn.setAttribute("aria-pressed", String(isWasm));
  ui.engineJsBtn.disabled = isConnecting() || Boolean(getSession());
  ui.engineWasmBtn.disabled = isConnecting() || Boolean(getSession());
  ui.engineDesc.textContent = isWasm
    ? "Full WireGuard + tailcat CLI interop (~6.1 MB WASM)"
    : "Pure JS · WebRTC + DERP relay (no WASM download)";
  ui.engineFootnote.textContent = isWasm
    ? "Alpha — experimental tailcat-wasm WebRTC transport, not security-reviewed. Do not send sensitive data."
    : "Pure JS · WebRTC DTLS + NaCl/CPace over public tailcat.dev DERP relays. Ephemeral, no backend.";
}

function updateConnectButton(): void {
  const hasValue = Boolean(ui.peerInput.value.trim());
  if (isConnecting()) {
    ui.connectBtn.disabled = false;
    ui.connectBtn.textContent = "Cancel";
    ui.connectBtn.classList.remove("btn-primary");
  } else {
    ui.connectBtn.disabled = Boolean(getSession() || !hasValue);
    ui.connectBtn.textContent = "Connect";
    ui.connectBtn.classList.add("btn-primary");
  }
  ui.peerInput.disabled = Boolean(isConnecting() || getSession());
}

function syncView(): void {
  const sess = getSession();
  const paired = Boolean(sess);
  const ended = isSessionEnded();
  const dialing = isConnecting();
  const showSession = paired || ended;
  document.documentElement.classList.toggle("in-session", showSession);
  document.body.classList.toggle("in-session", showSession);
  ui.shell.classList.toggle("in-session", showSession);
  ui.pairView.hidden = showSession;
  ui.sessionView.hidden = !showSession;
  const canQueue = !paired && ended && Boolean(lastPeerAddress);
  ui.disconnectBtn.hidden = !paired;
  ui.chatComposer.hidden = !paired && !canQueue;
  ui.msgInput.placeholder = paired ? "Message" : "Message (queued)";
  ui.disconnectedBar.hidden = !ended || paired;
  ui.disconnectedText.textContent = getDisconnectedLabel();
  ui.reconnectBtn.hidden = !ended || paired || !lastPeerAddress;
  ui.reconnectBtn.disabled = dialing;
  ui.reconnectBtn.classList.toggle("spinning", dialing);
  const reconnectSpan = ui.reconnectBtn.querySelector("span");
  if (reconnectSpan) {
    reconnectSpan.textContent = dialing ? "Reconnecting…" : "Reconnect now";
  }
  ui.cancelReconnectBtn.hidden = !ended || paired || !getRetryFiber();
  if (!paired) {
    ui.dropOverlay.hidden = true;
    dragDepth = 0;
  }
  const peerKey = sess ? sess.peerNodeKey : lastPeerNodeKey;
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
  if (appState._tag !== "connecting") return;
  const { abort, priorEnded, retry } = appState;
  appState = priorEnded
    ? { _tag: "disconnected", reason: "Connection lost.", clean: true, retry: null }
    : { _tag: "ready" };
  if (retry) Effect.runFork(Fiber.interrupt(retry));
  updateConnectButton();
  updateEngineUI();
  renderTransport();
  abort.abort(new DOMException("Cancelled", "AbortError"));
}

/* ---------- Previews & timeline rendering ---------- */

function syncPreviewAction(item: TransferItem | null): void {
  if (!ui.previewAction) return;
  if (!item) {
    ui.previewAction.hidden = true;
    return;
  }
  const sess = getSession();
  const canSave = item.dir === "in" && item.state === "waiting" && Boolean(sess && !sess.closed);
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
    el.innerHTML = pickFileIcon(item.type || (item.dir === "out" ? item.file?.type : undefined), item.name);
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
    const text = getSession() ? "Connected. Send a message or drop a file." : "No messages in this session.";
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
  ui.saveAllBtn.hidden = waitingIn < 2 || !getSession();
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
    const sess = getSession();
    if (sess && !sess.closed) {
      sess.retryText(item);
    } else if (lastPeerAddress && !isConnecting()) {
      void connectToPeer(lastPeerAddress);
    }
  });
  errRow.append(errLabel, retryBtn);

  row.append(wrap, queuedRow, errRow);
  item.refs = { root: row, bubble, time, statusIcon, queuedRow, errRow, errLabel, retryBtn };
  appendTimelineRow(item, row, stick);
  persistSessionNow();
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
    void getSession()?.pauseTransfer(item);
  });

  const resumeBtn = document.createElement("button");
  resumeBtn.type = "button";
  resumeBtn.className = "btn btn-sm btn-primary";
  resumeBtn.textContent = "Resume";
  resumeBtn.hidden = true;
  resumeBtn.addEventListener("click", () => {
    void getSession()?.resumeTransfer(item);
  });

  const cancelBtn = document.createElement("button");
  cancelBtn.type = "button";
  cancelBtn.className = "text-btn subtle";
  cancelBtn.textContent = "Cancel";
  cancelBtn.hidden = true;
  cancelBtn.addEventListener("click", () => {
    const sess = getSession();
    if (sess && !sess.closed) {
      void sess.cancelTransfer(item);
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
  const sess = getSession();
  const connected = Boolean(sess && !sess.closed);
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

function persistSessionNow(): void {
  if (!lastPeerAddress || !sessionResumeToken || !timeline.some((t) => t.kind === "text")) return;
  savePersistedSession({
    peerAddress: lastPeerAddress,
    peerNodeKey: lastPeerNodeKey,
    resumeToken: sessionResumeToken,
    draft: ui.msgInput.value,
    timeline,
  });
}

function resetTimeline(): void {
  discardPendingReconnect();
  clearPersistedSession();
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
      if (t.kind === "text" && getSession()?.unackedTexts) {
        getSession()!.unackedTexts.delete(t.msgId);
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
  if (!timeline.some((t) => t.kind === "text")) {
    clearPersistedSession();
  } else {
    persistSessionNow();
  }
}

/* ---------- Incoming accept / reject ---------- */

async function acceptIncomingFile(item: IncomingTransfer): Promise<"ok" | "aborted" | "skipped" | "error"> {
  const sess = getSession();
  if (!sess || item.state !== "waiting") return "skipped";
  clearAlert();
  item.state = "choosing";
  updateTransferItem(item);

  let target: StorageTarget = { _tag: "memory", chunks: [] };

  // Default to OPFS -> browser Downloads so files appear in Chrome's Downloads bubble on PC too.
  // Use showSaveFilePicker only when opted in or for very large files (> 2 GB).
  const strategy = chooseSaveStrategy({
    size: item.size,
    hasSavePicker,
    savePickerEnabled,
    hasOpfs: Boolean(navigator.storage?.getDirectory),
  });
  if (strategy === "picker" && globalThis.showSaveFilePicker) {
    try {
      const saveHandle = await globalThis.showSaveFilePicker({ suggestedName: item.name });
      const writable = await saveHandle.createWritable();
      target = { _tag: "picker", handle: saveHandle, writable };
    } catch (err) {
      if ((err as { name?: string })?.name === "AbortError") {
        item.state = "waiting";
        updateTransferItem(item);
        return "aborted";
      }
      target = { _tag: "memory", chunks: [] };
    }
  }
  if (target._tag === "memory" && item.size > 0) {
    const part = await opfsCreatePart(item.tid || makeTransferId());
    if (part) {
      target = { _tag: "opfs", name: part.name, handle: part.handle, writable: part.writable };
    }
  }
  const curSess = getSession();
  if (!curSess || curSess.closed || item.state !== "choosing") {
    if (target._tag === "opfs" || target._tag === "picker") {
      if (target.writable) await target.writable.abort().catch(() => {});
      if (target._tag === "opfs") void opfsRemovePart(target.name);
    }
    return "aborted";
  }

  item.target = target;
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
  item.startedAt = performance.now();
  item.meter = new RateMeter();
  item.state = "receiving";
  updateTransferItem(item);

  try {
    await sess.sendFrame(F_ACCEPT, item.fileId, encoder.encode(JSON.stringify({ tid: item.tid, offset: 0 })));
    if (item.size === 0) {
      item.state = "finishing";
      await sess.finishIncomingFile(item);
    }
    return "ok";
  } catch (err) {
    await sess.failIncomingFile(item, err instanceof Error ? err.message : String(err));
    return "error";
  }
}

async function rejectIncomingFile(item: IncomingTransfer): Promise<void> {
  const sess = getSession();
  if (!sess || item.state !== "waiting") return;
  sess.incoming.delete(item.fileId);
  revokeItemUrls(item);
  item.refs?.root?.remove();
  const idx = timeline.indexOf(item);
  if (idx >= 0) timeline.splice(idx, 1);
  syncTimelineGrouping();
  updateTransferCounts();
  try {
    await sess.sendFrame(F_REJECT, item.fileId, encoder.encode(JSON.stringify({ tid: item.tid })));
  } catch {}
}

/* ---------- Session lifecycle & dialing ---------- */

function stopAutoReconnect(): void {
  const f = getRetryFiber();
  if (!f) return;
  if (appState._tag === "disconnected" || appState._tag === "connecting") {
    appState = { ...appState, retry: null };
  }
  Effect.runFork(Fiber.interrupt(f));
}

function startAutoReconnect(immediate = false): void {
  if (appState._tag !== "disconnected" || appState.clean || appState.retry || !lastPeerAddress) return;
  const isLeader = !listener?.nodeKey || !lastPeerNodeKey || listener.nodeKey < lastPeerNodeKey;
  const initialStagger = !immediate && !isLeader ? AUTO_RECONNECT_FOLLOWER_STAGGER_MS : 0;

  let fiber: Fiber.Fiber<void, never> | null = null;
  const loop = Effect.gen(function* () {
    for (let i = 0; i < AUTO_RECONNECT_DELAYS_MS.length; i += 1) {
      const baseDelay = i === 0 && immediate ? 0 : AUTO_RECONNECT_DELAYS_MS[i] + (i === 0 ? initialStagger : 0);
      if (baseDelay > 0) {
        let remainingMs = baseDelay;
        while (remainingMs > 0) {
          if (appState._tag !== "disconnected" || appState.clean || !lastPeerAddress) return;
          const secs = Math.max(1, Math.ceil(remainingMs / 1000));
          setDisconnectedLabel(`Reconnecting in ${secs}s…`);
          syncView();
          const step = Math.min(1000, remainingMs);
          yield* Effect.sleep(step);
          remainingMs -= step;
        }
      }
      if (appState._tag !== "disconnected" || appState.clean || !lastPeerAddress) return;
      if (typeof navigator !== "undefined" && navigator.onLine === false) {
        setDisconnectedLabel("Offline · waiting to reconnect…");
        syncView();
        continue;
      }
      if (!isConnecting()) {
        setDisconnectedLabel("Reconnecting…");
        syncView();
        yield* Effect.promise(() => connectToPeer(lastPeerAddress, { silent: true }));
      }
      if (appState._tag !== "disconnected" || appState.clean) return;
    }
    if (appState._tag === "disconnected" && !appState.clean) {
      setDisconnectedLabel("Connection lost.");
    }
  }).pipe(
    Effect.ensuring(
      Effect.sync(() => {
        if (fiber && getRetryFiber() === fiber && (appState._tag === "disconnected" || appState._tag === "connecting")) {
          appState = { ...appState, retry: null };
          syncView();
        }
      }),
    ),
  );

  fiber = Effect.runFork(loop);
  appState = { ...appState, retry: fiber };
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
    persistSessionNow();
  },
  setLastPeerNodeKey: (key: string) => {
    lastPeerNodeKey = key;
  },
  currentTransportState,
  nextFileId: () => nextFileIdCounter++,
  nextMsgId: () => nextMsgIdCounter++,
  isCurrentSession: (sess: PairedSession) => getSession() === sess,
  onSessionDestroyed: (sess: PairedSession, endedText: string | null, cleanBye: boolean) => {
    if (getSession() === sess) {
      if (cleanBye) {
        clearPersistedSession();
      }
      if (timeline.length > 0 && !isClosing()) {
        appState = {
          _tag: "disconnected",
          reason: endedText || "Connection lost.",
          clean: cleanBye,
          retry: null,
        };
        if (!cleanBye && lastPeerAddress) {
          persistSessionNow();
          startAutoReconnect();
        }
      } else {
        stopAutoReconnect();
        appState = { _tag: "ready" };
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
  const active = getSession();
  if (active && !active.closed) {
    void conn.close().catch(() => {});
    return;
  }
  clearAlert();
  stopAutoReconnect();
  discardPendingReconnect();
  const ended = isSessionEnded();
  const peerKey = conn.peerNodeKey || "";
  const matchesKnownPeer = Boolean(peerKey && (peerKey === lastPeerNodeKey || peerKey === lastPeerConnKey));
  const samePeerReconnect = Boolean((isReconnect || ended) && matchesKnownPeer);
  const wasEndedWithHistory = Boolean(ended && lastPeerNodeKey && timeline.length > 0 && !samePeerReconnect);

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

  const nextSession = new PairedSession(conn, reader, sessionHost);
  appState = { _tag: "paired", session: nextSession };
  if (stagedSnap) {
    stagedSnap.session = nextSession;
    stagedSnap.timer = setTimeout(() => {
      if (pendingReconnect === stagedSnap) discardPendingReconnect();
    }, 5000);
    pendingReconnect = stagedSnap;
  }
  syncView();
  autoGrowComposer();
  void nextSession.startReadLoop();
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
  if (appState._tag === "paired" && !appState.session.closed) {
    if (!sessionResumeToken) {
      await conn.close().catch(() => {});
      return;
    }
    const hello = await waitForResumeHello(conn, reader);
    if (!hello || !constantTimeEqual(hello.resume, sessionResumeToken)) {
      await conn.close().catch(() => {});
      return;
    }
    const oldSession = appState.session;
    appState = { _tag: "ready" };
    oldSession.destroy(null, null, "replaced", true);
    if (hello.addr) lastPeerAddress = hello.addr;
    if (hello.nodeKey) lastPeerNodeKey = hello.nodeKey;
    if (conn.peerNodeKey) lastPeerConnKey = conn.peerNodeKey;
    const nextSession = new PairedSession(conn, reader, sessionHost);
    appState = { _tag: "paired", session: nextSession };
    syncView();
    autoGrowComposer();
    void nextSession.startReadLoop();
    return;
  }

  attachSession(conn, reader);
}

async function connectToPeer(rawValue?: string, { silent = false }: { silent?: boolean } = {}): Promise<void> {
  if (isConnecting() || getSession()) return;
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
  const priorEnded = isSessionEnded();
  const retry = silent ? getRetryFiber() : null;
  appState = { _tag: "connecting", abort: controller, priorEnded, silent, retry };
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
    const wasReconnect = Boolean(priorEnded && lastPeerAddress && address === lastPeerAddress);
    appState = { _tag: "ready" };
    attachSession(conn, reader, { isReconnect: wasReconnect });
    lastPeerAddress = address;
    syncView();
  } catch (err) {
    if (conn) await conn.close().catch(() => {});
    if (!silent && (err as { name?: string })?.name !== "AbortError") {
      showAlert(err instanceof Error ? err.message : String(err));
    }
  } finally {
    if (appState._tag === "connecting" && appState.abort === controller) {
      appState = appState.priorEnded
        ? { _tag: "disconnected", reason: "Connection lost.", clean: false, retry: appState.retry }
        : { _tag: "ready" };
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
  if (isClosing() || seq !== bootSeq) return;
  const msg = err instanceof Error ? err.message : String(err);
  appState = { _tag: "fatal", mode: engineMode, message: msg };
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
  const canResume = Boolean((getSession() || (isSessionEnded() && timeline.length > 0)) && sessionResumeToken);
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
  const inChat = Boolean(getSession() || (isSessionEnded() && timeline.length > 0));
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
  if (appState._tag !== "connecting") appState = { _tag: "booting", mode };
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
    if (appState._tag === "booting") appState = { _tag: "ready" };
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

    if (pendingAutoConnect && !getSession() && !isConnecting()) {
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
      refreshThumb(item);
    }
  } catch {}
}

function submitChatMessage(): void {
  const text = ui.msgInput.value;
  if (!text.trim()) return;
  const sess = getSession();
  if (sess && !sess.closed) {
    void sess.sendText(text);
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
ui.copyCode.addEventListener("click", () => copyText(runtime?.pairingCode, ui.copyCode));
ui.pairingCode.addEventListener("click", () => copyText(runtime?.pairingCode, ui.copyCode, ui.pairingCode));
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
ui.copyLink.addEventListener("click", () => copyText(inviteLink(), ui.copyLink));
ui.copyAddr.addEventListener("click", () => copyText(listener?.address, ui.copyAddr));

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
  if (isConnecting()) cancelConnect();
  else void connectToPeer();
});
ui.disconnectBtn.addEventListener("click", () => {
  const sess = getSession();
  if (sess) void sess.disconnect();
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
    const sess = getSession();
    for (const file of ui.fileInput.files) {
      if (sess && !sess.closed) void sess.offerFile(file);
      else if (canQueueOffline()) void queueOfflineFile(file);
    }
  }
  ui.fileInput.value = "";
});

ui.reconnectBtn.addEventListener("click", () => {
  if (lastPeerAddress && !isConnecting() && !getSession()) {
    stopAutoReconnect();
    appState = { _tag: "disconnected", reason: "Reconnecting…", clean: false, retry: null };
    syncView();
    void connectToPeer(lastPeerAddress);
  }
});
ui.cancelReconnectBtn.addEventListener("click", () => {
  stopAutoReconnect();
  if (isConnecting()) cancelConnect();
  appState = { _tag: "disconnected", reason: "Connection lost.", clean: true, retry: null };
  syncView();
});
ui.newSessionBtn.addEventListener("click", () => {
  stopAutoReconnect();
  if (isConnecting()) cancelConnect();
  appState = { _tag: "ready" };
  lastPeerAddress = "";
  lastPeerNodeKey = "";
  lastPeerConnKey = "";
  resetTimeline();
  clearAlert();
  syncView();
});

function setDropDragging(active: boolean): void {
  ui.dropOverlay.hidden = !(active && (getSession() || canQueueOffline()));
}
window.addEventListener("dragenter", (e) => {
  if ((!getSession() && !canQueueOffline()) || !e.dataTransfer?.types?.includes("Files")) return;
  e.preventDefault();
  dragDepth += 1;
  setDropDragging(true);
});
window.addEventListener("dragover", (e) => {
  if ((!getSession() && !canQueueOffline()) || !e.dataTransfer?.types?.includes("Files")) return;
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
    const sess = getSession();
    for (const file of e.dataTransfer.files) {
      if (sess && !sess.closed) void sess.offerFile(file);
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
  if (!getSession() && !canQueueOffline()) return;
  const target = e.target as HTMLElement | null;
  if (target?.tagName === "INPUT" || (target?.tagName === "TEXTAREA" && target !== ui.msgInput)) return;
  const files = Array.from(e.clipboardData?.files || []);
  if (!files.length) return;
  e.preventDefault();
  const sess = getSession();
  for (const file of files) {
    if (sess && !sess.closed) void sess.offerFile(file);
    else if (canQueueOffline()) void queueOfflineFile(file);
  }
});

ui.saveAllBtn.addEventListener("click", async () => {
  if (!getSession()) return;
  const waiting = timeline.filter(
    (t): t is IncomingTransfer => t.kind === "file" && t.dir === "in" && t.state === "waiting",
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
ui.settingsCopyCode.addEventListener("click", () => copyText(runtime?.pairingCode, ui.settingsCopyCode));
ui.settingsPairingCode.addEventListener("click", () =>
  copyText(runtime?.pairingCode, ui.settingsCopyCode, ui.settingsPairingCode),
);
ui.settingsCopyLink.addEventListener("click", () => copyText(settingsInviteLink(), ui.settingsCopyLink));
ui.settingsCopyAddr.addEventListener("click", () => copyText(listener?.address, ui.settingsCopyAddr));
ui.settingsClose.addEventListener("click", () => ui.settingsDialog.close());
ui.settingsDialog.addEventListener("click", (e) => {
  if (e.target === ui.settingsDialog) ui.settingsDialog.close();
});

ui.previewAction?.addEventListener("click", () => {
  const item = previewCurrentItem;
  if (!item) return;
  const sess = getSession();
  if (item.dir === "in" && item.state === "waiting" && sess && !sess.closed) {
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
  if (!isConnecting() && !getSession() && engineMode !== "js") {
    clearAlert();
    void boot("js");
  }
});
ui.engineWasmBtn.addEventListener("click", () => {
  if (!isConnecting() && !getSession() && engineMode !== "wasm") {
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
  if (isConnecting()) cancelConnect();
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
  if (hash && !getSession() && !isConnecting()) {
    void connectToPeer(hash.address);
  }
});

function nudgeAutoReconnect(): void {
  if (isClosing()) return;
  if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
  const sess = getSession();
  if (sess && !sess.closed) {
    sess.probeNow();
    return;
  }
  if (appState._tag !== "disconnected" || appState.clean || !lastPeerAddress) return;
  stopAutoReconnect();
  startAutoReconnect(true);
}

window.addEventListener("online", nudgeAutoReconnect);
window.addEventListener("focus", nudgeAutoReconnect);
document.addEventListener("visibilitychange", nudgeAutoReconnect);

window.addEventListener("pagehide", (event) => {
  if (event?.persisted) return;
  const prevSess = getSession();
  if (prevSess && !prevSess.closed && lastPeerAddress && sessionResumeToken) {
    persistSessionNow();
  }
  stopAutoReconnect();
  appState = { _tag: "closing" };
  qrScanner.stop();
  for (const t of timeline) {
    if (t.kind === "file") cleanupItemStorage(t);
  }
  if (prevSess) prevSess.destroy(null);
  try {
    runtime?.close();
  } catch {}
});

Effect.runFork(opfsSweepOrphansEffect);
const initialHash = applyHashAddress();
if (initialHash) {
  pendingAutoConnect = initialHash.address;
} else {
  const saved = loadPersistedSession();
  if (saved && saved.messages.length > 0) {
    lastPeerAddress = saved.peerAddress;
    lastPeerNodeKey = saved.peerNodeKey;
    sessionResumeToken = saved.resumeToken;
    ui.msgInput.value = saved.draft;
    const restored = restoreTextItems(saved.messages);
    let maxMsgId = 0;
    for (const msg of restored) {
      if (msg.msgId > maxMsgId) maxMsgId = msg.msgId;
      addTextMessage(msg);
    }
    nextMsgIdCounter = Math.max(nextMsgIdCounter, maxMsgId + 1);
    appState = {
      _tag: "disconnected",
      reason: "Tab restored — reconnect to rejoin peer.",
      clean: false,
      retry: null,
    };
  }
}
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
    return getSession();
  },
  get paired() {
    return Boolean(getSession());
  },
  get sessionEnded() {
    return isSessionEnded();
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
