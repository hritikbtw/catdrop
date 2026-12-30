export {};

interface NaclBox {
  (message: Uint8Array, nonce: Uint8Array, theirPublicKey: Uint8Array, mySecretKey: Uint8Array): Uint8Array;
  keyPair(): { publicKey: Uint8Array; secretKey: Uint8Array };
  open(box: Uint8Array, nonce: Uint8Array, theirPublicKey: Uint8Array, mySecretKey: Uint8Array): Uint8Array | null;
}

interface NaclSecretbox {
  (message: Uint8Array, nonce: Uint8Array, key: Uint8Array): Uint8Array;
  open(box: Uint8Array, nonce: Uint8Array, key: Uint8Array): Uint8Array | null;
}

interface NaclScalarMult {
  (scalar: Uint8Array, groupElement: Uint8Array): Uint8Array;
  base(scalar: Uint8Array): Uint8Array;
}

interface NaclLib {
  box: NaclBox;
  secretbox: NaclSecretbox;
  scalarMult: NaclScalarMult;
  hash(message: Uint8Array): Uint8Array;
  randomBytes(n: number): Uint8Array;
  verify(x: Uint8Array, y: Uint8Array): boolean;
}

interface QrCodeInstance {
  addData(data: string): void;
  make(): void;
  createSvgTag(opts?: {
    cellSize?: number;
    margin?: number;
    scalable?: boolean;
    alt?: string;
  }): string;
}

interface QrCodeFactory {
  (typeNumber: number, errorCorrectionLevel: "L" | "M" | "Q" | "H"): QrCodeInstance;
  stringToBytes?: (s: string) => number[];
  stringToBytesFuncs?: Record<string, (s: string) => number[]>;
}

interface JsQrResult {
  data: string;
}

type JsQrFn = (
  data: Uint8ClampedArray,
  width: number,
  height: number,
  options?: { inversionAttempts?: "dontInvert" | "onlyInvert" | "attemptBoth" | "invertFirst" },
) => JsQrResult | null;

interface DetectedCode {
  rawValue?: string;
}

interface BarcodeDetectorInstance {
  detect(image: ImageBitmapSource): Promise<DetectedCode[]>;
}

interface BarcodeDetectorCtor {
  new (options?: { formats?: string[] }): BarcodeDetectorInstance;
  getSupportedFormats?: () => Promise<string[]>;
}

interface SaveFilePickerWritable {
  write(data: BufferSource | Blob | string): Promise<void>;
  seek?(position: number): Promise<void>;
  close(): Promise<void>;
  abort(): Promise<void>;
}

interface SaveFilePickerHandle {
  createWritable(options?: { keepExistingData?: boolean }): Promise<SaveFilePickerWritable>;
  getFile?(): Promise<File>;
}

declare global {
  // eslint-disable-next-line no-var
  var nacl: NaclLib | undefined;
  // eslint-disable-next-line no-var
  var qrcode: QrCodeFactory | undefined;
  // eslint-disable-next-line no-var
  var jsQR: JsQrFn | undefined;
  // eslint-disable-next-line no-var
  var BarcodeDetector: BarcodeDetectorCtor | undefined;
  // eslint-disable-next-line no-var
  var showSaveFilePicker: ((opts?: { suggestedName?: string }) => Promise<SaveFilePickerHandle>) | undefined;

  interface Window {
    __catdrop?: CatDropDebugHandle;
  }
}

export interface CatDropDebugHandle {
  timeline: unknown[];
  readonly transfers: unknown[];
  readonly engineMode: "js" | "wasm";
  readonly runtime: unknown;
  readonly listener: unknown;
  readonly session: unknown;
  readonly paired: boolean;
  readonly sessionEnded: boolean;
  readonly activePeers: Map<string, unknown>;
  readonly webRTCEnabled: boolean;
  readonly inviteLink: string;
  readonly settingsInviteLink: string;
  connectToPeer(rawValue?: string): Promise<void>;
  switchEngine(mode: "js" | "wasm"): Promise<void>;
  normalizeAddress(value: string): string;
}
