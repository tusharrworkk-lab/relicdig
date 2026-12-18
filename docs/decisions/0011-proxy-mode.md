# 0011 — Proxy mode: dev servers, source maps, CSP and HMR

**Context.** Milestone M4 puts the gateway in front of a running dev or preview server (Vite, Next.js, webpack dev server) instead of serving static files. The browser then gets bundler output, not the files under `frontend.root`, and the spec asks for counters on generated code that count for the original blocks, CSP and compression handling, and WebSocket (HMR) pass-through. Several details were left to the build.

**Decisions.**

1. **Upstreams are plain `http://`.** Dev servers listen on loopback without TLS; an `https://` upstream is a config error. For a loopback upstream the browser's `Host` header is kept, so any absolute URL the dev server builds points back at the gateway; other upstreams get their own host name.
2. **Buffer only rewrite candidates.** For likely document and module GETs the gateway requests identity encoding and drops `If-None-Match` and `If-Modified-Since` to avoid reusing stale counters. It preserves range requests and library asset validators. Pass-through responses stream immediately, including server-sent events. HEAD, 304 and partial responses keep their metadata. The gateway limits buffered responses and maps to 64 MiB each, also bounding decoded output. It can decode gzip, deflate and Brotli. A response exceeding the buffer limit returns 502. Unsupported charsets and invalid UTF-8 HTML pass through unchanged. Rewritten responses lose their original length and validators and get `Cache-Control: no-store`.

   External source maps are fetched on every bundle request. Their content hash participates in both the instrumentation and pass-through caches, so a failed fetch can recover on the next load. Inline maps are already part of the bundle. A generated segment without an original location ends the previous mapping.

3. **Which original block a generated block counts for.** For each block the scanner finds in the generated JavaScript, in this order:
   1. its own start, mapped through the source map from the nearest mapping at or before it and moved on by the distance (exact for code the transform copied, such as TypeScript with its types stripped), lands on the start of an original block of the same kind: that block;
   2. else the innermost original block around the original position of its first statement, then of its start.

   The first rule exists because transforms insert unmapped code at the top of bodies: React Refresh's `_s()` call is the first statement of every component with hooks, so mapping only the first statement left `App()` without a counter. Generated blocks that map nowhere, or outside `frontend.root`, get no counter (library code, HMR glue).
4. **Finding the original file a map names.** In order: `file://` URLs, `webpack://<namespace>/` paths, absolute paths that are scanned files, Vite's `/@fs/` paths, and otherwise URL paths resolved against the map's own URL, then matched first under the frontend source folder and then by a unique whole-segment path suffix among the scanned files. Vite 8 serves `sources: ["Heading.tsx"]` for `/src/Heading.tsx`, which only the suffix match finds when the Vite root is a subfolder of the source.
5. **A map whose `sourcesContent` differs from the file on disk is not used** for that source (`source_mismatch` warning). This happens while a file is being edited under HMR: the scan describes the file as it was at the start of the run, and counting edited code against it would credit the wrong blocks.
6. **No usable map.** A served script whose URL is a scanned file is scanned as that file, and its blocks count when their stable IDs match (IDs are built from names, not positions). When the served text differs from the file, a `no_sourcemap` warning says that lines may be off. Scripts under `/node_modules/`, `/@vite/`, `/@id/` and similar are never the app's own code and pass through without their maps being fetched.
7. **The old `sourceMappingURL` comment is blanked with spaces** of the same length, so every offset in the script still matches its map while instrumenting. `frontend.keep_devtools_maps: true` appends a rewritten inline map whose generated positions are moved past the inserted counters.
8. **CSP.** The prelude's `'sha256-…'` hash goes into the directive that governs inline script elements (`script-src-elem`, else `script-src`, else a new `script-src` copied from `default-src`), in the header and in `<meta http-equiv>` tags. A directive that already allows inline scripts (`'unsafe-inline'` with no nonce, hash or `'strict-dynamic'`) is left alone, since adding a hash would switch `'unsafe-inline'` off for the app's own inline scripts. `connect-src` (else `default-src`) gets `'self'` when it lacks it, so hits can reach the gateway.
9. **Upgrades are tunnelled byte for byte**: the gateway answers the browser's upgrade with the dev server's own `101` and copies both directions. WebSocket frames do not count as gateway activity for the settle window (HMR sockets stay open for the whole test).
10. **The dev server is part of the stack.** `frontend.proxy.start` runs from the frontend source folder with `${PORT}` (a free port per stack), `RD_WORKER` and `BROWSER=none`; the stack waits until `GET <upstream><ready>` answers 2xx (`frontend.proxy.ready_timeout_s`, default 120). A dev server that dies during a test is handled like a backend crash: that test is `infra_error` with the dev server's log tail, the dev server restarts once, a second crash stops the worker.
11. **`relicdig serve` arrives with M4**, because checking HMR needs a stack with no runner: everything done in the browser until Enter or Ctrl+C is one "manual session" test (`run.mode: "manual"`).
12. **NODE_OPTIONS on Windows.** Node reads backslashes in `NODE_OPTIONS` as escapes, so the bootloader path was mangled for `start:` commands on Windows; it is now written with forward slashes. A `NODE_OPTIONS` set in the backend's `env` (for example `--import tsx`) is kept and the bootloader is added to it.

**Example.** `examples/shop-vite` is the shop as a Vite 8 + React 19 + TypeScript app under `vite dev` (proxy mode), with the backend in TypeScript started by `npx tsx backend/src/server.ts` through the Node bootloader. Its per-test results were checked by hand line by line against the code and decision 0003; the backend matches shop-node's hand-verified numbers:

| Test | Frontend blocks | Backend blocks | Requests |
| --- | --- | --- | --- |
| apply valid coupon | 8/17 | 4/19 | 1 |
| reject expired coupon | 9/17 | 5/19 | 1 |
| guest pays with card | 8/17 | 7/19 | 1 |
| declined card shows error (fails) | 8/17 | 6/19 | 1 |
| empty card number blocked | 5/17 | 0/19 | 0 |

`main.tsx` has no blocks: its `if (root)` is module-level (decision 0003). A second end-to-end test runs `relicdig serve`, opens the app through the gateway, waits for Vite's HMR socket, edits `Heading.tsx` and checks that the page updates in place without a reload.

**Consequences.**

- Inline `<script>` blocks in HTML are not instrumented: the scanner does not read HTML files, so their blocks would have no IDs in `results.json`. Apps whose code lives in modules (every bundler setup) are unaffected.
- webpack's `eval` source-map devtools put modules inside `eval()` strings, which cannot be instrumented; such projects need a `devtool` that emits real files (`source-map`, `cheap-module-source-map`, `inline-source-map`).
- Vite 8 refuses a second dev server for the same project ("Found another Vite dev process"); several workers (M7) need `--bypass-lock` in the start command.
- Hits are sent with a **synchronous** request from the microtask that batches a task's first hits, not with `fetch(..., { keepalive: true })` as the spec sketches. With `fetch`, a test that ended a few milliseconds after its last click could lose that click's hits: Playwright closed the browser before Chromium had sent the queued request (seen on a loaded CI runner with four workers, on the shortest shop-node test). A synchronous request is done before the page can react, so the hit reaches the gateway first. It costs one loopback round trip per task that runs new blocks, and Chromium prints no console message for it. `fetch` with `keepalive` is still used on `pagehide`, where browsers refuse synchronous requests. The prelude keeps its own reference to `XMLHttpRequest`, so fakes installed later by an app or a test do not see these requests.
