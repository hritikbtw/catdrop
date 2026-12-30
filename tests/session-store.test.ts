import assert from "node:assert/strict";
import {
  clearPersistedSession,
  loadPersistedSession,
  restoreTextItems,
  savePersistedSession,
} from "../src/session-store";
import type { TextItem } from "../src/types";

const store = new Map<string, string>();
Object.defineProperty(globalThis, "localStorage", {
  configurable: true,
  value: {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => void store.set(k, v),
    removeItem: (k: string) => void store.delete(k),
  },
});

const msgs: TextItem[] = [
  { kind: "text", dir: "out", msgId: 1, text: "hello", ts: 1000, state: "sent", error: null, refs: null },
  { kind: "text", dir: "in", msgId: 2, text: "hi!", ts: 2000, state: "sending", error: null, refs: null },
];

savePersistedSession({
  peerAddress: "cd1.304.TEST",
  peerNodeKey: "abcd",
  resumeToken: "0123456789abcdef0123456789abcdef",
  draft: "draft text",
  timeline: msgs,
});

const loaded = loadPersistedSession();
assert.ok(loaded, "should load saved session");
assert.equal(loaded.peerAddress, "cd1.304.TEST");
assert.equal(loaded.draft, "draft text");
assert.equal(loaded.messages.length, 2);
assert.equal(loaded.messages[1].state, "queued", "sending state should downgrade to queued");

const restored = restoreTextItems(loaded.messages);
assert.equal(restored.length, 2);
assert.equal(restored[0].text, "hello");

// Expired session should self-clean.
const raw = JSON.parse(store.get("telepathy.session.v1")!);
raw.savedAt = Date.now() - 24 * 60 * 60 * 1000;
store.set("telepathy.session.v1", JSON.stringify(raw));
assert.equal(loadPersistedSession(), null, "expired session must return null");

// Clear removes entry.
savePersistedSession({
  peerAddress: "cd1.304.TEST",
  peerNodeKey: "abcd",
  resumeToken: "0123456789abcdef0123456789abcdef",
  draft: "",
  timeline: msgs,
});
clearPersistedSession();
assert.equal(loadPersistedSession(), null, "cleared session must return null");

console.log("PASS session-store: save, restore, downgrade, TTL expiry, clear.");
