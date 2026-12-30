export function renderQrSvg(container: HTMLElement, link: string): void {
  container.replaceChildren();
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
      alt: "QR code to pair with Telepathy",
    });
  } catch {
    container.textContent = "QR unavailable";
  }
}

interface ScannerState {
  active: boolean;
  stream: MediaStream | null;
  timer: ReturnType<typeof setInterval> | null;
  busy: boolean;
  detector: InstanceType<NonNullable<typeof globalThis.BarcodeDetector>> | null;
  canvas: HTMLCanvasElement;
}

export interface QrScannerDeps {
  dialog: HTMLDialogElement;
  video: HTMLVideoElement;
  status: HTMLElement;
  showAlert: (msg: string) => void;
  clearAlert: () => void;
  normalizeAddress: (value: unknown) => string;
  detectAddressEngine: (address: string) => "js" | "wasm" | null;
  onDetected: (address: string) => void;
}

export function createQrScanner(deps: QrScannerDeps) {
  let scanner: ScannerState | null = null;
  let rejectedScanText = "";
  let rejectedScanAt = 0;

  function stopScanTracks(state: ScannerState | null): void {
    if (!state?.stream) return;
    for (const track of state.stream.getTracks()) {
      try {
        track.stop();
      } catch {}
    }
    state.stream = null;
  }

  function stop(): void {
    const state = scanner;
    scanner = null;
    if (state) {
      state.active = false;
      if (state.timer) clearInterval(state.timer);
      stopScanTracks(state);
      state.detector = null;
    }
    try {
      deps.video.pause();
    } catch {}
    deps.video.srcObject = null;
  }

  function decodeWithJsQr(state: ScannerState, video: HTMLVideoElement): string | null {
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
    if (!ctx || typeof globalThis.jsQR !== "function") return null;
    ctx.drawImage(video, 0, 0, w, h);
    const img = ctx.getImageData(0, 0, w, h);
    return globalThis.jsQR(img.data, w, h, { inversionAttempts: "dontInvert" })?.data || null;
  }

  async function scanFrame(state: ScannerState): Promise<void> {
    if (scanner !== state || state.busy) return;
    const video = deps.video;
    if (video.readyState < 2 || !video.videoWidth) return;
    state.busy = true;
    try {
      let value: string | null = null;
      if (state.detector) {
        const codes = await state.detector.detect(video);
        value = codes.find((c) => c?.rawValue)?.rawValue || null;
      } else {
        value = decodeWithJsQr(state, video);
      }
      if (value && scanner === state) {
        const now = performance.now();
        if (value === rejectedScanText && now - rejectedScanAt < 2500) return;
        const address = deps.normalizeAddress(value);
        if (!deps.detectAddressEngine(address)) {
          rejectedScanText = value;
          rejectedScanAt = now;
          deps.status.textContent = "That QR code is not a Telepathy address. Keep scanning…";
          return;
        }
        stop();
        if (deps.dialog.open) deps.dialog.close();
        deps.onDetected(value);
      }
    } catch {
      if (state.detector && typeof globalThis.jsQR === "function") state.detector = null;
    } finally {
      state.busy = false;
    }
  }

  async function open(): Promise<void> {
    deps.clearAlert();
    if (!globalThis.isSecureContext) {
      deps.showAlert("Camera scanning requires HTTPS or localhost.");
      return;
    }
    if (!navigator.mediaDevices?.getUserMedia) {
      deps.showAlert("Camera access is not available in this browser.");
      return;
    }
    if (typeof globalThis.BarcodeDetector !== "function" && typeof globalThis.jsQR !== "function") {
      deps.showAlert("QR scanning is not supported in this browser.");
      return;
    }
    if (!deps.dialog.open) deps.dialog.showModal();
    stop();
    const state: ScannerState = {
      active: true,
      stream: null,
      timer: null,
      busy: false,
      detector: null,
      canvas: document.createElement("canvas"),
    };
    scanner = state;
    deps.status.textContent = "Starting camera…";
    try {
      state.stream = await navigator.mediaDevices.getUserMedia({
        audio: false,
        video: { facingMode: { ideal: "environment" }, width: { ideal: 1280 }, height: { ideal: 720 } },
      });
      if (scanner !== state || !state.active) {
        stopScanTracks(state);
        return;
      }
      deps.video.srcObject = state.stream;
      await deps.video.play();
      if (typeof globalThis.BarcodeDetector === "function") {
        try {
          const fmts = (await globalThis.BarcodeDetector.getSupportedFormats?.()) ?? ["qr_code"];
          if (fmts.includes("qr_code")) {
            state.detector = new globalThis.BarcodeDetector({ formats: ["qr_code"] });
          }
        } catch {
          state.detector = null;
        }
      }
      deps.status.textContent = "Point your camera at the peer's QR code.";
      state.timer = setInterval(() => {
        void scanFrame(state);
      }, 180);
    } catch (err) {
      stopScanTracks(state);
      if (scanner === state) scanner = null;
      const e = err as { name?: string; message?: string };
      deps.status.textContent =
        e?.name === "NotAllowedError"
          ? "Camera permission denied."
          : `Could not start camera: ${e?.message || String(err)}`;
    }
  }

  return { open, stop };
}
