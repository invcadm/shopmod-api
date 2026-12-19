# Device-set verification runbook

Two independent proofs are recorded:

1. **Go wire headers (production builder)** — `go test ./... -run TestDeviceSetWireHeadersProductionPath`
   with `ARTIFACT_DIR` set writes `go-wire-<set>.json` per set (expected vs actual
   headers observed by a local `httptest` echo server, request body, response).
   This is the only proof of what the Go client actually sends to Shopify.
   TLS JA3/JA4 and touch/WebGL/screen values do not travel over plain HTTP.
2. **Chrome DevTools emulation** — each set is emulated via CDP
   (`emulate({userAgent, viewport: "WxHxDPR,mobile,touch"})`), `probe.js` is
   evaluated to record browser-visible data, and live requests are captured with
   `list_network_requests` + `get_network_request` (raw response body saved per
   request). This proves browser emulation and the API response contract.

## Rotation / debug endpoint

Enable with env (never commit the token):

```bash
SHOPMOD_DEBUG_TOKEN=<secret>
SHOPMOD_DEBUG_FULL=0          # 1 only locally if full set JSON needed
SHOPMOD_SETS_TTL_SECONDS=300  # 0 pins the startup set forever
```

`GET /debug/device` (header `X-Debug-Token`) returns `instance_id`, active
`set_id`, `set_sha256`, `rotation_epoch`, `rotation_seconds`,
`next_rotation_in_sec`, `pending_rotation`. It is read-only: polling does not
trigger rotation. `?rotate=1` is an explicit token-gated verification action
that performs the same lazy rotation the next card check would trigger. Unset
token -> 404.

## Artifact layout

```
artifacts/devtools/<run_id>/
  manifest.json
  summary.json
  go-wire/go-wire-set-1.json ... go-wire-set-6.json
  set-1/
    browser-probe.json
    health-response.body.json
    device-response.body.json
    invalid-response.body.json
    requests-responses.json
  ...
```

`artifacts/` is gitignored; raw captures may contain cookies/debug tokens and
must not be committed. Redact `X-Debug-Token`, cookies and any card PAN before
sharing.

## Safe live requests

Only these are safe against production: `/health`, `/debug/device` (token) and
`/?cc=invalid` (400 before any Shopify call). Never send a valid PAN live from
this harness.
