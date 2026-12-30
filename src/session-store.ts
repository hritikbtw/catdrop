import type { TextItem, TextState, TimelineItem } from "./types";

const STORAGE_KEY = "telepathy.session.v1";
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const MAX_SAVED_MESSAGES = 80;

export interface SavedTextMessage {
  dir: "in" | "out";
  msgId: number;
  text: string;
  ts: number;
  state: TextState;
}

export interface PersistedSession {
  savedAt: number;
  peerAddress: string;
  peerNodeKey: string;
  resumeToken: string;
  draft: string;
  messages: SavedTextMessage[];
}

export function savePersistedSession(data: {
  peerAddress: string;
  peerNodeKey: string;
  resumeToken: string;
  draft: string;
  timeline: TimelineItem[];
}): void {
  if (typeof localStorage === "undefined") return;
  if (!data.peerAddress || !data.resumeToken) return;
  const messages: SavedTextMessage[] = [];
  for (const item of data.timeline) {
    if (item.kind !== "text") continue;
    messages.push({
      dir: item.dir,
      msgId: item.msgId,
      text: item.text,
      ts: item.ts,
      state: item.state === "sending" ? "queued" : item.state,
    });
  }
  const trimmed = messages.length > MAX_SAVED_MESSAGES ? messages.slice(-MAX_SAVED_MESSAGES) : messages;
  const payload: PersistedSession = {
    savedAt: Date.now(),
    peerAddress: data.peerAddress,
    peerNodeKey: data.peerNodeKey,
    resumeToken: data.resumeToken,
    draft: data.draft.slice(0, 4000),
    messages: trimmed,
  };
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(payload));
  } catch {}
}

export function loadPersistedSession(): PersistedSession | null {
  if (typeof localStorage === "undefined") return null;
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<PersistedSession>;
    if (!parsed || typeof parsed.savedAt !== "number" || Date.now() - parsed.savedAt > SESSION_TTL_MS) {
      localStorage.removeItem(STORAGE_KEY);
      return null;
    }
    if (typeof parsed.peerAddress !== "string" || !parsed.peerAddress) return null;
    if (typeof parsed.resumeToken !== "string" || !/^[0-9a-f]{16,64}$/i.test(parsed.resumeToken)) return null;
    const messages: SavedTextMessage[] = Array.isArray(parsed.messages)
      ? parsed.messages
          .filter(
            (m): m is SavedTextMessage =>
              Boolean(m) &&
              (m.dir === "in" || m.dir === "out") &&
              typeof m.msgId === "number" &&
              typeof m.text === "string" &&
              typeof m.ts === "number",
          )
          .slice(-MAX_SAVED_MESSAGES)
      : [];
    return {
      savedAt: parsed.savedAt,
      peerAddress: parsed.peerAddress,
      peerNodeKey: typeof parsed.peerNodeKey === "string" ? parsed.peerNodeKey : "",
      resumeToken: parsed.resumeToken,
      draft: typeof parsed.draft === "string" ? parsed.draft : "",
      messages,
    };
  } catch {
    return null;
  }
}

export function clearPersistedSession(): void {
  if (typeof localStorage === "undefined") return;
  try {
    localStorage.removeItem(STORAGE_KEY);
  } catch {}
}

export function restoreTextItems(saved: SavedTextMessage[]): TextItem[] {
  return saved.map((m) => ({
    kind: "text",
    dir: m.dir,
    msgId: m.msgId,
    text: m.text,
    ts: m.ts,
    state: m.state === "sending" ? "queued" : m.state,
    error: null,
    refs: null,
  }));
}
