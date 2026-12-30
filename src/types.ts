import { Data } from "effect";
import type { TreeHasher } from "./sha256";

/* ---------- Tagged Effect errors ---------- */

export class CryptoError extends Data.TaggedError("CryptoError")<{
  readonly message: string;
  readonly cause?: unknown;
}> {}

export class AddressError extends Data.TaggedError("AddressError")<{
  readonly message: string;
}> {}

export class DerpError extends Data.TaggedError("DerpError")<{
  readonly message: string;
  readonly url?: string;
  readonly cause?: unknown;
}> {}

export class PairingError extends Data.TaggedError("PairingError")<{
  readonly message: string;
  readonly cause?: unknown;
}> {}

export class StreamError extends Data.TaggedError("StreamError")<{
  readonly message: string;
  readonly cause?: unknown;
}> {}

export class ProtocolError extends Data.TaggedError("ProtocolError")<{
  readonly message: string;
  readonly cause?: unknown;
}> {}

export class OpfsError extends Data.TaggedError("OpfsError")<{
  readonly message: string;
  readonly cause?: unknown;
}> {}

export class AbortError extends Data.TaggedError("AbortError")<{
  readonly message: string;
}> {}

export class EngineError extends Data.TaggedError("EngineError")<{
  readonly message: string;
  readonly cause?: unknown;
}> {}

/* ---------- DERP map & peer types ---------- */

export type EngineMode = "js" | "wasm";

export interface DerpNode {
  Name?: string;
  RegionID?: number;
  HostName: string;
  [key: string]: unknown;
}

export interface DerpRegion {
  RegionID: number;
  RegionCode?: string;
  RegionName?: string;
  Nodes?: DerpNode[];
  [key: string]: unknown;
}

export interface DerpMap {
  Regions?: Record<string, DerpRegion>;
}

export interface AddressDescription {
  RegionID: number | null;
  Region: DerpRegion[];
}

export type TransportState = "direct" | "connecting" | "webrtc-relay" | "derp";

export interface PeerTransportInfo {
  peerNodeKey: string;
  state: TransportState;
  detail?: string;
  candidateProtocol?: string;
  localCandidateType?: string;
  remoteCandidateType?: string;
  rttMS?: number;
}

export interface KeyPair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

/* ---------- Transport engine contract (JS & Tailcat WASM) ---------- */

export interface TransportConn {
  peerNodeKey: string;
  peerClosedBye?: boolean;
  onDerpReconnect?: (() => void) | null;
  read(): Promise<Uint8Array | null>;
  write(bytes: Uint8Array, opts?: { priority?: boolean }): Promise<void>;
  close(reason?: string | null): Promise<void>;
  flushPendingDerp?(timeoutMs?: number): Promise<void>;
}

export interface ListenerInfo {
  address: string;
  nodeKey: string;
  region?: DerpRegion | null;
}

export interface EngineCallbacks {
  onConnection?: (conn: TransportConn) => void;
  onTransportChange?: (peers: PeerTransportInfo[]) => void;
  onPairingCodeChange?: (code: string) => void;
  onError?: (err: unknown) => void;
}

export interface TransportEngine {
  readonly engine: EngineMode;
  readonly pairingCode?: string;
  rotatePairingCode?(): Promise<string>;
  setWebRTCEnabled(enabled: boolean): void;
  listenWithIdentity(derpMapURL: string): Promise<ListenerInfo>;
  describeAddress(address: string): Promise<AddressDescription>;
  dial(
    address: string,
    derpMapURL: string,
    opts?: { port?: number; signal?: AbortSignal },
  ): Promise<TransportConn>;
  close(): void;
}

/* ---------- Timeline / chat / transfer types ---------- */

export type ItemDirection = "in" | "out";
export type TextState = "sending" | "sent" | "queued" | "error";
export type TransferState =
  | "waiting"
  | "choosing"
  | "sending"
  | "receiving"
  | "finishing"
  | "paused"
  | "done"
  | "rejected"
  | "error";

export interface TextItemRefs {
  root: HTMLDivElement;
  bubble: HTMLDivElement;
  time: HTMLSpanElement;
  statusIcon: HTMLSpanElement;
  queuedRow: HTMLDivElement;
  errRow: HTMLDivElement;
  errLabel: HTMLSpanElement;
  retryBtn: HTMLButtonElement;
}

export interface TextItem {
  kind: "text";
  dir: ItemDirection;
  msgId: number;
  text: string;
  ts: number;
  state: TextState;
  error: string | null;
  refs: TextItemRefs | null;
}

export interface TransferItemRefs {
  root: HTMLDivElement;
  card: HTMLDivElement;
  photo: HTMLButtonElement | null;
  thumb: HTMLElement | null;
  bar: HTMLDivElement;
  status: HTMLDivElement;
  saveBtn: HTMLButtonElement | null;
  discardBtn: HTMLButtonElement | null;
  pauseBtn: HTMLButtonElement;
  resumeBtn: HTMLButtonElement;
  cancelBtn: HTMLButtonElement;
  doneIcon: HTMLSpanElement;
  dirPill: HTMLSpanElement;
  time: HTMLSpanElement;
}

export interface WritableLike {
  write(data: BufferSource | Blob | string): Promise<void>;
  seek?(position: number): Promise<void>;
  close(): Promise<void>;
  abort(): Promise<void>;
}

export interface FileHandleLike {
  createWritable(options?: { keepExistingData?: boolean }): Promise<WritableLike>;
  getFile?(): Promise<File>;
}

export interface RateMeterLike {
  sample(bytes: number): number;
}

export type StorageTarget =
  | { readonly _tag: "none" }
  | { readonly _tag: "memory"; chunks: Uint8Array[] }
  | { readonly _tag: "opfs"; name: string; readonly handle: FileHandleLike; writable: WritableLike | null }
  | { readonly _tag: "picker"; readonly handle: FileHandleLike; writable: WritableLike | null };

export interface TransferBase {
  kind: "file";
  fileId: number;
  tid: string;
  gen: number;
  name: string;
  size: number;
  type: string;
  thumb: string | null;
  previewUrl: string | null;
  previewFailed: boolean;
  ts: number;
  state: TransferState;
  transferred: number;
  rate: number;
  elapsedMs: number;
  sha256?: string | null;
  verified?: boolean;
  error: string | null;
  pauseReason: string;
  manualPause: boolean;
  autoResume: boolean;
  meter?: RateMeterLike | null;
  startedAt: number;
  lastUi: number;
  refs: TransferItemRefs | null;
}

export interface OutgoingTransfer extends TransferBase {
  dir: "out";
  file?: File;
  hasher?: TreeHasher | null;
  hashPromise?: Promise<string | null> | null;
  ackBytes?: number;
  sendOff?: number;
  sendDone?: boolean;
  prefetch?: Promise<ArrayBuffer> | null;
  prefetchOff?: number;
  slab?: Uint8Array | null;
  slabOff?: number;
}

export interface IncomingTransfer extends TransferBase {
  dir: "in";
  target: StorageTarget;
  writtenBytes?: number;
  stagedBytes?: number;
  writeAborted?: boolean;
  writeChain?: Promise<void>;
  flushPromise?: Promise<void> | null;
  writeBatch?: Uint8Array[];
  writeBatchLen?: number;
  pendingWriteBytes?: number;
  writeError?: string | null;
  lastProgAt?: number;
  hasher?: TreeHasher | null;
}

export type TransferItem = OutgoingTransfer | IncomingTransfer;

export type TimelineItem = TextItem | TransferItem;
