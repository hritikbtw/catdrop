# Vendored QR libraries

These files are unmodified third-party libraries used by the static page.

- `qrcode-generator.js` — [qrcode-generator](https://github.com/kazuhikoarase/qrcode-generator) 1.4.4 (MIT), from npm package `qrcode-generator@1.4.4`. License: `qrcode-generator.LICENSE`.
- `jsQR.js` — [jsQR](https://github.com/cozmo/jsQR) 1.4.0 (Apache-2.0), from npm package `jsqr@1.4.0` (`dist/jsQR.js`). License: `jsQR.LICENSE`.

`qrcode-generator.js` renders the receiver's invite link as an SVG QR code. `jsQR.js` is the fallback camera decoder for browsers that do not expose the `BarcodeDetector` API; Android Chrome and other Chromium browsers use the built-in `BarcodeDetector` first.
