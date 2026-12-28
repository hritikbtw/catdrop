# CatDrop

Browser-to-browser file sharing built on [tailcat](https://github.com/tailscale/tailcat), with WebRTC direct upgrades and DERP fallback. The whole site is static: no app backend, no accounts, no upload endpoint. It can be dropped on GitHub Pages as-is.

Status: working prototype, verified locally between two Chromium contexts. Read the caveats below before treating "fully P2P" as unconditional.

## What this is

- `public/` is the complete static site. It loads a WebAssembly build of tailcat inside a Web Worker.
- Receiving creates an ephemeral tailcat address (`tc...`). The address contains a WireGuard public key, pre-shared key, and relay region.
- **Show QR** renders the invite link as a QR code (generated locally as SVG). Scan it with a phone camera to open the site with the receiver's address prefilled.
- **Scan QR** on the Send card opens the rear camera and scans a receiver QR directly in the page. Android/Chromium uses the native `BarcodeDetector` API; other browsers fall back to the bundled `jsQR` decoder.
- Sending dials that address. tailcat establishes a WireGuard-encrypted tunnel; when WebRTC is available, the tunnel's packets upgrade to a direct browser-to-browser WebRTC DataChannel. If that fails, traffic falls back to the DERP relay.
- Files stream over that encrypted tunnel. The receiver chooses a destination; Chromium streams straight to disk with `showSaveFilePicker`, other browsers buffer a Blob download in memory.
- Keys are ephemeral per page load. Reloading invalidates the address. Nothing is stored in `localStorage`.

## Run locally

```sh
cd public
python3 -m http.server 8765 --bind 127.0.0.1
```

Open `http://127.0.0.1:8765/` in two separate browser contexts (two windows/profiles, or two devices). In the receiver:

1. Wait for the address to appear, click **Copy invite link**.
2. Open that link in the sender browser. It prefills the address.
3. Add files in the sender and click **Send files**.
4. In the receiver, click **Save file** for each incoming file. The sender pauses on backpressure until you accept.

On a phone: open the receiver's **Show QR** dialog on the other screen, then either scan it with the phone's system camera (which opens the invite link) or open CatDrop on the phone and use **Scan QR** on the Send card. Both work without pasting the long address.

Use HTTPS or `localhost`; Web Crypto and the file save picker require a secure context.

## Deploy to GitHub Pages

1. Push the contents of this directory to a GitHub repo.
2. In the repo settings, set **Pages > Build and deployment > Source** to **GitHub Actions**.
3. Push to `main`. `.github/workflows/pages.yml` uploads `public/` and deploys it.

All asset paths are relative, so project pages (`https://user.github.io/repo/`) work. The site is about 6.8 MB, almost all of it the gzipped WASM binary (`public/dist/tailcat.wasm.gz`, 6.4 MB), plus the bundled QR libraries in `public/vendor/` (about 310 KB). The page needs `DecompressionStream('gzip')` to unpack the WASM.

You can also host `public/` on any static host or CDN. There is no build step for the site itself.

## Is it "fully P2P"? What still involves a server?

| Piece | Who runs it | Notes |
| --- | --- | --- |
| Static site, JS, WASM | GitHub Pages (or any static host) | No backend code, no database, no API. |
| Bootstrap + WebRTC signaling | Tailscale's public DERP relays listed in `public/derpmap.json` (`tailcat.dev`) | Free, rate-limited relays. The `tc...` address embeds the relay region. Needed for the initial tunnel/signaling; no Tailscale account or control plane is involved. |
| NAT traversal / candidate discovery | `stun.l.google.com:19302` (the tailcat-wasm default STUN server) | Used to discover public candidates for ICE. No TURN server is configured. |
| File data path | Direct WebRTC DataChannel between the two browsers | WireGuard packets ride inside the DataChannel. Host candidates work on a LAN; STUN-reflexive candidates can work across NATs when hole-punching succeeds. |
| Fallback data path | DERP relay | If WebRTC can't establish, the same end-to-end WireGuard tunnel carries data through DERP (slower, rate-limited, relayed). |

So the data path can be genuinely peer-to-peer, and the site itself has no server, but it is not dependency-free:

- Some rendezvous is required for browser-to-browser WebRTC and tailcat bootstrap. Here that is the public DERP relays. If they are down, a new connection cannot bootstrap (an already-upgraded direct stream can continue, per the tailcat-wasm README). If you want independence, self-host a `derper` and replace `public/derpmap.json` with your own CORS-enabled map.
- ICE needs STUN (and TURN when NAT traversal fails). Google's public STUN is the default. To use your own, edit the `webRTC` option passed to `createTailcat` in `public/app.js`; TURN will show up as "TURN relay", not direct P2P.
- A truly zero-third-party-server browser P2P app is not possible across arbitrary NATs: signaling and STUN/TURN have to come from somewhere (or you do manual SDP copy-paste, which this app does not do). For LAN-only use, host candidates can work without STUN, but tailcat still uses DERP for its own bootstrap/signaling.

Also note: the DERP map is fetched same-origin and upstream WASM picks a relay region from it automatically; it is not latency-probed here. Observed loads chose different regions (nyc/sfo/fra/tok).

## Caveats and limitations

- **Alpha, not security-reviewed.** The browser WebRTC transport comes from [tailfile/tailcat-wasm](https://github.com/tailfile/tailcat-wasm), an experimental fork pinned to tailcat v0.7.0 and pre-release Tailscale. Its README explicitly says not to use it for sensitive data. It also includes a custom WASM Poly1305 that has not had an independent security review. Do not send secrets with this demo.
- **Upstream tailcat's own browser build is DERP-only.** WebRTC support is tracked upstream in [tailscale/tailcat#4](https://github.com/tailscale/tailcat/issues/4); this project vendors tailfile's prebuilt WASM/JS that adds the WebRTC upgrade.
- **Only tested locally in headless Chromium.** Verified with two isolated Chromium contexts on one host: direct WebRTC ("host to host"), SHA-256-verified multi-file transfers, forced DERP fallback, and raw-stream fallback. QR rendering was decoded back to the exact invite link with jsQR. The scanner was exercised in Chromium with a synthetic camera stream through both decoder paths (bundled jsQR fallback and a stubbed `BarcodeDetector`), plus camera-denial and cancel cleanup paths. Real WAN, other browser engines, TURN, symmetric NAT/CGNAT, real phone cameras, and mobile UX are untested.
- **No TURN by default.** On strict NATs the connection falls back to DERP. That works, but it is relayed and rate-limited.
- **Save interaction.** The receiver must click **Save file** before data drains; senders pause on backpressure until then. In Chromium, streaming-to-disk uses the File System Access API. In Firefox/Safari the whole file is buffered in memory and then downloaded, which is unsuitable for very large files.
- **QR scanning needs camera permission and HTTPS/localhost.** The page requests the rear camera only when you press **Scan QR**; the stream is stopped when the dialog closes or a code is accepted. On Android Chrome the native `BarcodeDetector` handles QR decoding; elsewhere the bundled jsQR fallback runs on downscaled video frames. Camera permission denial, missing cameras, and unsupported browsers show an inline message in the dialog.
- **Ephemeral identity.** Closing/reloading the receiver tab kills the address. There is one listener per tab and no persistence.
- **Vendored prebuilt assets.** The WASM/JS in `public/dist/` is copied from tailfile/tailcat-wasm (see `VENDOR.md`). The app JS/CSS/HTML is plain static code in `public/`.
- The public relays at `tailcat.dev` have no uptime or throughput guarantees and may rate-limit or be revoked.

## File protocol (web sender to web receiver)

Over one tailcat connection per file:

1. Sender writes `CDF1` (4 bytes), a big-endian uint32 JSON length, then JSON metadata `{"name": string, "size": number, "type": string}`.
2. Sender writes raw file bytes in chunks, then half-closes the stream.
3. Receiver streams bytes to the chosen sink, verifies the byte count against `size`, and replies with JSON `{"ok": true, "bytes": number}` (or `{"ok": false, "error": string}`), then half-closes.
4. Sender reads the confirmation, validates the byte count, and closes.

Incoming streams that don't start with `CDF1` are treated as raw streams (for example from CLI experiments) and saved as `incoming-<timestamp>.bin` with unknown size; no confirmation is sent for those.

## Files

- `public/index.html`, `public/styles.css`, `public/app.js` — UI, QR display/scanner, and transfer logic.
- `public/vendor/` — `qrcode-generator.js` (MIT) for local QR rendering and `jsQR.js` (Apache-2.0) as the camera-scanning fallback; see `public/vendor/README.md`.
- `public/derpmap.json` — copy of `https://tailcat.dev/derpmap.json`.
- `public/dist/` — prebuilt tailcat-wasm SDK assets (see `VENDOR.md`); includes `THIRD_PARTY_NOTICES.txt`.
- `public/favicon.svg`, `public/.nojekyll`.
- `.github/workflows/pages.yml` — GitHub Pages deployment from `public/`.
- `VENDOR.md` — provenance and update instructions for the bundled SDK.

## Updating the bundled engine

```sh
git clone https://github.com/tailfile/tailcat-wasm
cd tailcat-wasm
# edit src/ or wasm/ as needed, then:
npm ci
npm run build        # JS only; requires committed dist/ wasm
# or, if changing Go/WASM:
GO=/path/to/go npm run build:wasm
cp -r dist/* /path/to/catdrop/public/dist/
```

Keep `public/dist/THIRD_PARTY_NOTICES.txt` with any redistribution. Upstream tailcat is BSD-3-Clause; the bundle's notices file collects the Go runtime and dependency licenses.
