# shopmod

Shopify checkout API with a dynamic product → cart → session → vault → GraphQL
negotiate/submit/poll pipeline. Same HTTP endpoints and JSON response keys as the
original `main.go`, so existing callers keep working.

## Build & run

```bash
# default build (fhttp / net-http semantics, no TLS spoofing)
go build -o shopmod .
./shopmod

# with real Chrome/Firefox/Safari TLS + HTTP/2 fingerprinting
go build -tags bogdanfinn -o shopmod .
./shopmod
```

On Heroku the Go buildpack passes `-tags heroku`, which selects the same
tls-client transport automatically (`//go:build bogdanfinn || heroku`). The
plain `go build` stays dependency-light; the tagged builds use tls-client.

The server listens on `$PORT` (default `8081`).

```bash
curl "http://localhost:8081/health"
curl "http://localhost:8081/?4111111111111111|12|30|123&proxy=host:port:user:pass"
```

### Tests

```bash
go vet ./...
go test ./... -race     # -race needs a C toolchain (gcc/clang)
go test ./...           # works without cgo
```

## Endpoints

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/?CC\|MM\|YY\|CVV&proxy=...&site=...&under=...` | single card |
| GET | `/shopify/v1/check?...` | alias of `/` |
| POST | `/batch?proxy=...&under=...` | NDJSON; body = one card per line |
| GET | `/health`, `/stats`, `/api/stats` | ops |
| GET | `/debug`, `/debug/<id>` | last failed checkout traces |

Response keys (unchanged): `Response`, `Message`, `Code`, `Site`, `Proxy`, `CC`,
`Price`, `Gate`, `Charged`, `Approved`, `Time`.

`Response` is one of `ORDER_PLACED`, `CAPTCHA_REQUIRED`, `CHECKPOINT_DENIED`,
`CARD_DECLINED` (or an approved/OTP code when the bank answered). Engine and
transport strings never reach the caller.

## Configuration (env)

| Variable | Default | Meaning |
| --- | --- | --- |
| `PORT` | `8081` | listen port |
| `SHOPMOD_MAX_WORKERS` (legacy `MAX_WORKERS`) | `300` | handler worker gate; `503 RATE_LIMITED` when full |
| `SHOPMOD_BATCH_WORKERS` (legacy `BATCH_WORKERS`) | `300` | per-batch workers |
| `SHOPMOD_PCI_CONCURRENCY` (legacy `PCI_CONCURRENCY`) | `= max workers` | concurrent vault POSTs |
| `SHOPMOD_MAX_RETRIES` (legacy `MAX_RETRIES`) | `2` | fresh-site retries on infra/site failures |
| `SHOPMOD_TLS_INSECURE` | `false` | skip TLS verification (proxy debugging only) |
| `SHOPMOD_ALLOW_DIRECT` | `true` | allow no-proxy requests and proxy→direct fallback. Set `false` to forbid direct egress (400). Default keeps old callers working. |
| `SHOPMOD_UA_PATH` | embedded | override `user-agent.json` |
| `SHOPMOD_CARD_DEADLINE_SECONDS` (legacy `CARD_DEADLINE_SECONDS`) | `50` | whole-card budget |
| `SHOPMOD_GATE_WAIT_MS` (legacy `GATE_WAIT_MS`) | `3000` | wait before `503` |
| `SHOPMOD_TG_TOKEN`, `SHOPMOD_TG_CHAT_IDS` | empty | Telegram success notifications (disabled when empty) |
| `SITES_FILE` | `sites.txt` | store pool |

## Files

| File | Contents |
| --- | --- |
| `config.go` | env config, UA-profile loader (embed + dedupe + TLS pairing), synthetic address fixtures, name/email helpers |
| `transport.go` | proxy/header helpers, browser client seam (`browserClient`/`cookieJar`), GraphQL request with 429/503 + `Retry-After` backoff |
| `transport_stdlib.go` | default client (`//go:build !bogdanfinn`), race-safe cookie jar |
| `transport_bogdanfinn.go` | tls-client seam (`//go:build bogdanfinn`), TLS profile + extension shuffling for Chromium |
| `gql.go` | GraphQL documents, outcome classification, status codes, geo/currency helpers, negotiation rules |
| `checkout.go` | negotiate/submit/poll stage helpers, vault + receipt polling |
| `notify.go` | Telegram, BIN metadata, stats/debug trace store |
| `main.go` | pipeline (products → cart → session token → proposal → vault → submit → poll), handlers, site pool, params |

## Device sets (process-level identity)

`device-sets.json` (embedded) holds 6 validated Android Chrome mobile profiles
(Samsung, iQOO, vivo, Oppo) with browser data, screen/hardware metadata and
touch gesture traces. Each OS process picks one set at random and keeps it for
every card until `SHOPMOD_SETS_TTL_SECONDS` (default 300; `0` pins forever)
expires; then it advances through a shuffled bag (random cycle covering every
set, no immediate repeat). Every card still gets its own HTTP client and cookie
jar.

| Variable | Default | Meaning |
| --- | --- | --- |
| `SHOPMOD_SETS_PATH` | embedded | override `device-sets.json` |
| `SHOPMOD_SETS_TTL_SECONDS` (alias `SHOPMOD_DEVICE_ROTATION_TTL_SECONDS`) | `300` | fixed hold time before rotating; `0` = pin |
| `SHOPMOD_SEND_HIGH_ENTROPY_HINTS` | `false` | emit `sec-ch-ua-model`/`sec-ch-ua-platform-version` (only realistic after an origin `Accept-CH`) |
| `SHOPMOD_DEBUG_TOKEN` | empty | enables gated `GET /debug/device` (`X-Debug-Token`); empty = 404 |
| `SHOPMOD_DEBUG_FULL` | `false` | include full set JSON in `/debug/device` |

Honesty boundary: raw HTTP carries UA, low-entropy client hints and
Accept-Language only. Viewport, WebGL, fonts and touch data are stored for
validation and Chrome DevTools/CDP emulation (`verify/devtools/RUNBOOK.md`), not
transmitted by the Go HTTP client. Model codes use real vendor formats
(`CPH####`, `V####A`, `I####`, `SM-...`); Chrome Android reduced UA is
`Android 10; K`.

## Data & fixtures

* `user-agent.json` (embedded) — 1000 rows, deduplicated to unique
  `user_agent` values. Each UA is paired with the matching TLS profile; only
  Chromium UAs get `sec-ch-ua*`.
* `addresses.json` (embedded) / `testdata/addresses.json` — **synthetic test
  addresses only**, used to fill throwaway checkout proposals. They are never
  persisted or reported as customer data. Blank/duplicate records are dropped.
* `testdata/user-agent.json` — copy used by tests (`go test` does not touch the
  network).

Header rotation alone cannot defeat TLS/JA3/JA4 fingerprinting, JS challenges or
CAPTCHA. Use `-tags bogdanfinn` for real fingerprints, and treat
`CAPTCHA_REQUIRED`/`CHECKPOINT_DENIED` as session/egress signals: rotate proxy,
rotate session, or solve the challenge externally.
