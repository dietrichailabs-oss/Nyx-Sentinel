# Nyx Sentinel artwork

Created on 12 December 2026 for Dietrich AI Labs with OpenAI Codex. The original owl, orbital lines and banner lettering are drawn with geometric paths in render.cjs. No prior Sentinel artwork, stock images or fonts are used. See the [project MIT license](../LICENSE).

![Nyx Sentinel banner](sentinel_banner.png)

To reproduce, install Node.js and @resvg/resvg-js version 2.6.2 in a working directory containing render.cjs. Run `node render.cjs .` there. The renderer is a build dependency only.

- sentinel_icon.svg is the vector mark. sentinel_icon.png is the 256 px app icon.
- sentinel_icon.ico embeds PNGs at 16, 24, 32, 48, 64, 128 and 256 px.
- sentinel_banner.png is the 1600 × 420 project banner.
- orbit.svg is the release page illustration.

SHA256SUMS.txt identifies the drawing source and generated files.
