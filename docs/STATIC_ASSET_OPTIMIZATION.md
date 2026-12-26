# Static asset optimization (P1; dev only)

## Implementation
- Docker build minifies seven local JavaScript and three CSS resources with esbuild.
  Source is kept readable. CKEditor remains lazy loaded; its JS is minified and
  its CSS is extracted. Identifier minification is disabled for global Alpine
  CSP controller compatibility.
- Alpine CSP 3.17.5 is self-hosted from its pinned npm package. No external
  runtime CDN is needed; no inline scripts were added.
- The default branding logo is the repository's `branding/logo.svg`, served
  unchanged as `image/svg+xml`. The Docker build generates a dedicated 48×48
  PNG favicon from that same SVG. Source-only runs fall back to the SVG when
  the generated favicon is absent. Existing branding URLs are retained;
  custom administrator branding uploads remain PNG/ICO only.
- CSS/JS and lazy editor URLs use a shared content SHA-256 prefix generated from
  **deployed bytes**; only matching revision queries get
  `Cache-Control: public, max-age=31536000, immutable`. Old, absent, malformed
  or unknown versions must revalidate. Upgrades change the rendered URL.
- Branding uses `no-cache, must-revalidate`, strong ETags and conditional HTTP
  304 responses. Branding settings already bust image URLs after save/reset.
- All HTML, sessions, and API responses default to `no-store, private`.
  Existing explicitly content-addressed signature-image storage is unchanged.
- Starlette gzip supports direct Uvicorn delivery. Caddy can handle the edge
  compression with `encode zstd gzip`; **Brotli is not enabled by standard
  Caddy**. Verify real public HTTPS headers on both same-host and separated-host
  reverse-proxy configurations, and prevent proxy caching of authenticated data.

## Before vs after: measurement contract

Earlier isolated Chromium baseline (1 Dec 2026): default bundled PNG
**1,333,822 B**; six initial branding 200 responses (~8.00 MB browser-observed
response bodies), CKEditor JS **2,992,435 B**, CSS **271,921 B**. CSS portal
81,883 B, tailwind 81,119 B, JS portal ~196 kB. Earlier direct Uvicorn delivery
had no gzip. **These numbers predate other dev lazy-loading changes.**

Every new Docker image contains `/app/asset-metrics.json` with pre/post
minification/PNG file-size measurements. Read with:

```sh
docker compose exec -T opensigweave cat /app/asset-metrics.json
```

## Verified build sizes and browser benchmark (1 December 2026)

The optimized Docker image built successfully. Build log (source bytes to
optimized bytes): bundled logo **1,333,822 -> 83,758 B** (93.7% less);
portal.js **195,942 -> 121,632 B** (37.9% less); portal.css **81,883 ->
59,463 B** (27.4% less). Image-dependent pages and assets are served without
changing uploaded customer branding.

On the same Playwright benchmark methodology (3 Chromium samples / local Docker,
no production proxy), the immediately preceding unoptimized run
[46680883376](https://github.com/VeiglbergTech/OpenSigWeave/actions/runs/46680883376)
and optimized successful run
[46683504514](https://github.com/VeiglbergTech/OpenSigWeave/actions/runs/46683504514)
returned these P50 values:

| Metric | Before | Optimized | Interpretation |
|---|---:|---:|---|
| First editor asset response bodies | 3,300,681 B | 317,850 B | -90.4% |
| Cold page ready | 213.07 ms | 258.63 ms | +45.56 ms |
| Warm page ready | 116.04 ms | 171.01 ms | +54.97 ms |
| First editor open | 196.29 ms | 271.28 ms | +74.99 ms |
| First contentful paint | 80 ms | 112 ms | +32 ms |

**Do not claim faster page loads:** the 3-sample latency comparison got
slower, despite much smaller resources. Shared CI runners and gzip CPU work
can affect the result. The requests reported by Playwright use
`responseBodySize`; this is not a WAN packet capture and must not be presented
as verified over-the-wire bytes. Cold startup requests for editor assets stay
at zero; first editor open remains 3 requests and repeat is zero. Actual
same-host and separate-host Caddy public HTTPS endpoints were not accessible
from CI and still need to be tested for gzip/Brotli, cache behavior and timings.


## Verify at the actual delivery point

```sh
# Replace host and revision from the HTML rendered by that image.
curl -sSI -H 'Accept-Encoding: gzip' 'https://osw.example/static/js/portal.js?v=<revision>'
curl -sSI -H 'Accept-Encoding: br' 'https://osw.example/static/js/portal.js?v=<revision>'
curl -sSI 'https://osw.example/static/js/portal.js'
curl -sSI 'https://osw.example/branding/logo.png'
curl -sSI 'https://osw.example/api/session/status'
```

Check Content-Encoding, Vary, cache-control, ETag and 304 on a subsequent
conditional request. A gzip response does not prove Brotli availability.
Ensure Caddy preserves the query string, the backend is not shared-cached,
and no duplicate compression is introduced. Test both deployments.
