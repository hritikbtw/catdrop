import {
  fileExtension,
  fmtBytes,
  fmtDuration,
  fmtEta,
  fmtRate,
  isImageType,
  MAX_THUMB_SOURCE_BYTES,
  validateThumbDataUrl,
} from "./protocol";
import type { TransferItem } from "./types";

export const ICONS = {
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

function el<T extends HTMLElement>(id: string): T {
  const node = document.getElementById(id);
  if (!node) throw new Error(`Missing DOM element #${id}`);
  return node as T;
}

export function getUiRefs() {
  return {
    shell: el<HTMLDivElement>("shell"),
    pairView: el<HTMLElement>("pair-view"),
    sessionView: el<HTMLElement>("session-view"),
    pathStatus: el<HTMLDivElement>("path-status"),
    pathLabel: el<HTMLSpanElement>("path-label"),
    pathDetail: el<HTMLSpanElement>("path-detail"),
    settingsBtn: el<HTMLButtonElement>("settings-btn"),
    settingsDialog: el<HTMLDialogElement>("settings-dialog"),
    settingsClose: el<HTMLButtonElement>("settings-close"),
    disconnectBtn: el<HTMLButtonElement>("disconnect-btn"),
    alert: el<HTMLDivElement>("alert"),
    alertText: el<HTMLSpanElement>("alert-text"),
    alertClose: el<HTMLButtonElement>("alert-close"),
    resumeBanner: el<HTMLDivElement>("resume-banner"),
    resumeBannerText: el<HTMLSpanElement>("resume-banner-text"),
    resumeSessionBtn: el<HTMLButtonElement>("resume-session-btn"),
    dismissResumeBtn: el<HTMLButtonElement>("dismiss-resume-btn"),
    engineNotice: el<HTMLDivElement>("engine-notice"),
    engineNoticeText: el<HTMLSpanElement>("engine-notice-text"),
    addressArea: el<HTMLDivElement>("address-area"),
    codeBlock: el<HTMLDivElement>("code-block"),
    pairingCode: el<HTMLButtonElement>("pairing-code"),
    copyCode: el<HTMLButtonElement>("copy-code"),
    rotateCode: el<HTMLButtonElement>("rotate-code"),
    listenAddr: el<HTMLElement>("listen-addr"),
    copyAddr: el<HTMLButtonElement>("copy-addr"),
    copyLink: el<HTMLButtonElement>("copy-link"),
    copyNote: el<HTMLSpanElement>("copy-note"),
    qrCode: el<HTMLDivElement>("qr-code"),
    peerInput: el<HTMLInputElement>("peer-input"),
    pasteBtn: el<HTMLButtonElement>("paste-btn"),
    peerHint: el<HTMLDivElement>("peer-hint"),
    connectProgress: el<HTMLDivElement>("connect-progress"),
    connectStage: el<HTMLSpanElement>("connect-stage"),
    connectBtn: el<HTMLButtonElement>("connect-btn"),
    scanBtn: el<HTMLButtonElement>("scan-btn"),
    scanDialog: el<HTMLDialogElement>("scan-dialog"),
    scanVideo: el<HTMLVideoElement>("scan-video"),
    scanStatus: el<HTMLParagraphElement>("scan-status"),
    scanClose: el<HTMLButtonElement>("scan-close"),
    scanCancel: el<HTMLButtonElement>("scan-cancel"),
    previewDialog: el<HTMLDialogElement>("preview-dialog"),
    previewTitle: el<HTMLHeadingElement>("preview-title"),
    previewSub: el<HTMLSpanElement>("preview-sub"),
    previewImg: el<HTMLImageElement>("preview-img"),
    previewAction: el<HTMLButtonElement>("preview-action"),
    previewClose: el<HTMLButtonElement>("preview-close"),
    chatScroll: el<HTMLDivElement>("chat-scroll"),
    chatLog: el<HTMLDivElement>("chat-log"),
    dropOverlay: el<HTMLDivElement>("drop-overlay"),
    chatComposer: el<HTMLFormElement>("chat-composer"),
    attachBtn: el<HTMLButtonElement>("attach-btn"),
    fileInput: el<HTMLInputElement>("file-input"),
    msgInput: el<HTMLTextAreaElement>("msg-input"),
    sendBtn: el<HTMLButtonElement>("send-btn"),
    disconnectedBar: el<HTMLDivElement>("disconnected-bar"),
    disconnectedText: el<HTMLSpanElement>("disconnected-text"),
    reconnectBtn: el<HTMLButtonElement>("reconnect-btn"),
    cancelReconnectBtn: el<HTMLButtonElement>("cancel-reconnect-btn"),
    newSessionBtn: el<HTMLButtonElement>("new-session-btn"),
    saveAllBtn: el<HTMLButtonElement>("save-all-btn"),
    clearTransfers: el<HTMLButtonElement>("clear-transfers"),
    engineJsBtn: el<HTMLButtonElement>("engine-js"),
    engineWasmBtn: el<HTMLButtonElement>("engine-wasm"),
    engineDesc: el<HTMLSpanElement>("engine-desc"),
    engineFootnote: el<HTMLSpanElement>("engine-footnote"),
    webrtcToggle: el<HTMLInputElement>("webrtc-toggle"),
    webrtcNote: el<HTMLSpanElement>("webrtc-note"),
    lanIpRow: el<HTMLDivElement>("lan-ip-row"),
    lanIpBtn: el<HTMLButtonElement>("lan-ip-btn"),
    lanIpStatus: el<HTMLSpanElement>("lan-ip-status"),
    lanIpNote: el<HTMLSpanElement>("lan-ip-note"),
    savePickerRow: el<HTMLLabelElement>("save-picker-row"),
    savePickerToggle: el<HTMLInputElement>("save-picker-toggle"),
    detailPeer: el<HTMLElement>("detail-peer"),
    detailRegion: el<HTMLElement>("detail-region"),
    detailNode: el<HTMLElement>("detail-node"),
    detailTransport: el<HTMLElement>("detail-transport"),
    settingsPair: el<HTMLDivElement>("settings-pair"),
    settingsPairHint: el<HTMLSpanElement>("settings-pair-hint"),
    settingsCodeBlock: el<HTMLDivElement>("settings-code-block"),
    settingsPairingCode: el<HTMLButtonElement>("settings-pairing-code"),
    settingsCopyCode: el<HTMLButtonElement>("settings-copy-code"),
    settingsQrCode: el<HTMLDivElement>("settings-qr-code"),
    settingsCopyLink: el<HTMLButtonElement>("settings-copy-link"),
    settingsCopyAddr: el<HTMLButtonElement>("settings-copy-addr"),
    settingsCopyNote: el<HTMLSpanElement>("settings-copy-note"),
  };
}

export type UiRefs = ReturnType<typeof getUiRefs>;

export function pickFileIcon(type: string | undefined, name: string): string {
  const t = String(type || "").toLowerCase();
  const ext = fileExtension(name);
  if (t.startsWith("image/") || ["jpg", "jpeg", "png", "webp", "gif", "svg", "avif", "heic"].includes(ext)) {
    return ICONS.image;
  }
  if (t.startsWith("video/") || ["mp4", "mkv", "webm", "mov", "avi"].includes(ext)) return ICONS.video;
  if (t.startsWith("audio/") || ["mp3", "wav", "flac", "ogg", "m4a", "opus"].includes(ext)) return ICONS.audio;
  if (["zip", "tar", "gz", "zst", "7z", "rar", "bz2", "xz"].includes(ext)) return ICONS.fileArchive;
  if (
    ["js", "ts", "mjs", "py", "go", "rs", "c", "h", "cpp", "json", "toml", "yaml", "yml", "html", "css", "sh", "md"].includes(
      ext,
    )
  ) {
    return ICONS.fileCode;
  }
  if (t === "application/pdf" || t.startsWith("text/") || ["pdf", "doc", "docx", "txt", "rtf", "csv"].includes(ext)) {
    return ICONS.fileText;
  }
  return ICONS.file;
}

export async function generateThumbnail(file: File): Promise<string | null> {
  if (!isImageType(file.type, file.name) || file.size > MAX_THUMB_SOURCE_BYTES) return null;
  let bitmap: ImageBitmap | null = null;
  try {
    bitmap = await createImageBitmap(file);
    const canvas = document.createElement("canvas");
    const ctx = canvas.getContext("2d");
    if (!ctx) return null;
    const attempts = [
      { maxSide: 320, quality: 0.78 },
      { maxSide: 240, quality: 0.7 },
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
    try {
      bitmap?.close();
    } catch {}
  }
}

export function revokeItemUrls(item: TransferItem): void {
  if (item.previewUrl) {
    try {
      URL.revokeObjectURL(item.previewUrl);
    } catch {}
    item.previewUrl = null;
  }
}

export function triggerDownload(blob: Blob, name: string): void {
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

export function appendLinkifiedText(parent: HTMLElement, text: string): void {
  const re = /(https?:\/\/[^\s<>"']+)/g;
  let last = 0;
  let match: RegExpExecArray | null;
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

export function transferStatusText(item: TransferItem): string {
  const rawPct = item.size > 0 ? Math.floor((item.transferred / item.size) * 100) : 100;
  const pct = item.state === "done" ? 100 : Math.min(99, Math.max(0, rawPct));
  const rem = Math.max(0, item.size - item.transferred);
  const eta = fmtEta(rem, item.rate);
  if (item.dir === "out") {
    switch (item.state) {
      case "waiting":
        return "Waiting for peer";
      case "sending":
        if (item.size > 0 && item.transferred >= item.size) return `Finishing… · ${fmtBytes(item.size)}`;
        return `${pct}% · ${fmtBytes(item.transferred)} / ${fmtBytes(item.size)} · ${fmtRate(item.rate)}${eta ? ` · ${eta}` : ""}`;
      case "paused":
        return `Paused · ${fmtBytes(item.transferred)} / ${fmtBytes(item.size)}${item.pauseReason ? ` · ${item.pauseReason}` : ""}`;
      case "done":
        return `Sent${item.elapsedMs ? ` in ${fmtDuration(item.elapsedMs)}` : ""}`;
      case "rejected":
        return "Declined by peer";
      case "error":
        return `Failed: ${item.error || "Unknown error"}`;
      default:
        return item.state;
    }
  } else {
    switch (item.state) {
      case "waiting":
        return "Ready to save";
      case "choosing":
        return "Choose save location…";
      case "receiving":
        return `${pct}% · ${fmtBytes(item.transferred)} / ${fmtBytes(item.size)} · ${fmtRate(item.rate)}${eta ? ` · ${eta}` : ""}${item.target._tag === "memory" ? " · memory" : ""}`;
      case "finishing":
        return `Finishing… · ${fmtBytes(item.size)}`;
      case "paused":
        return `Paused · ${fmtBytes(item.transferred)} / ${fmtBytes(item.size)}${item.pauseReason ? ` · ${item.pauseReason}` : ""}`;
      case "done":
        return `Saved${item.elapsedMs ? ` in ${fmtDuration(item.elapsedMs)}` : ""}`;
      case "error":
        return `Failed: ${item.error || "Unknown error"}`;
      default:
        return item.state;
    }
  }
}
