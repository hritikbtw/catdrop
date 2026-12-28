# Vendored assets

`public/dist/` is copied verbatim from [tailfile/tailcat-wasm](https://github.com/tailfile/tailcat-wasm) at commit:

```
1fb91095078266ff576a0b0db22bcbce64383de4
```

The commit's `dist/build.json` records the build:

```json
{
  "tailcat": "v0.7.0",
  "tailscale": "v1.103.0-pre.0.20260916030321-a2263542f260",
  "xcrypto": "v0.57.0",
  "go": "go1.27.1",
  "entrypoint": "wasm/main_js.go",
  "fingerprint": "4109e2dee0f61e5feac5284b3de9e0075e75283d76c2082bd28c0e20c4921955",
  "wasmSHA256": "5dd07f181de04ccb2af7bb7ba85da19d3d0ef3d42c643129848b356532316546",
  "runtimeSHA256": "0c949f4996f9a89698e4b5c586de32249c3b69b7baadb64d220073cc04acba14"
}
```

Notes:

- `tailcat.wasm.gz` (6,418,417 bytes) is the prebuilt gzipped WASM module; its decoded SHA-256 is `wasmSHA256` above.
- The fork's README describes its WebRTC transport and custom WASM Poly1305 as alpha / not independently security-reviewed.
- `public/derpmap.json` is a copy of `https://tailcat.dev/derpmap.json` fetched 2026-12-28.
- `public/dist/THIRD_PARTY_NOTICES.txt` came with the bundle and must stay with redistribution.
- No source changes were made to tailfile/tailcat-wasm; only its `dist/` directory is copied into this site.

Separate from the tailcat SDK, `public/vendor/` contains two small QR libraries:

- `qrcode-generator.js` from npm `qrcode-generator@1.4.4` (MIT).
- `jsQR.js` from npm `jsqr@1.4.0` (Apache-2.0).

See `public/vendor/README.md` and the license files next to them.
