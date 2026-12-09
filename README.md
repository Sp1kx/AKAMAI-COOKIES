# Akamai Bot Manager v3 Solvers & Tools

Essential toolkit for Akamai Bot Manager v3 pure-requests solving:
- `akamai_proxy_server.py`: **proxy-mandatory** FastAPI server (`/solve`, `/forward`, `/sessions`, `/health`). A solve request without a proxy is rejected with HTTP 400.
- `akamai_server.py`: FastAPI/Uvicorn REST API server running on port 8085 (`/solve`, `/forward`, `/health`) — proxy optional.
- `akamai_requests_solver.py`: Core pure-requests + headless Node VM Akamai v3 solver engine (zero browser).
- `akamai_node_runner.js`: Headless Node VM harness executing obfuscated Akamai telemetry bytecode.
- `akamai_pure_solver.py`: Standalone CLI tester for direct request validation.
- `akamai_solution_report.txt`: Complete architectural teardown and sensor validation log.

## Proxy-mandatory server

```bash
python akamai_proxy_server.py                    # 127.0.0.1:8085
python akamai_proxy_server.py --host 0.0.0.0 --port 9000
```

Proxy formats accepted: `host:port:user:pass` (primary), `host:port`, `user:pass@host:port`,
`http://user:pass@host:port`, `socks5://user:pass@host:port`.

`POST /solve` — `url` and `proxy` are both mandatory. Proxy can be sent as JSON body,
form field, `multipart/form-data`, query string, or the `x-proxy` header.

```bash
curl -X POST http://127.0.0.1:8085/solve \
     -H "Content-Type: application/json" \
     -d '{"url":"https://target.example/login","proxy":"1.2.3.4:8000:user:pass"}'
```

Optional fields: `user_agent`, `entry_url`, `oidc_entry_url` (harvest `sessionID`/`sessionData`),
`timeout` (30), `max_posts` (25), `attempts` (3, max 5), `lang`, `node_bin`, `sticky`,
`session_token`, `verbose`.

### Sticky proxy pinning (default ON)
Akamai binds `/akam/<ver>/<hash>` to the IP that loaded the page. On a rotating
residential pool the page GET and the script GET exit from different IPs, so the script
comes back `404 Not Found` (9 bytes). The server therefore appends `-session-<token>` to
the proxy username, one token per `/solve` request, reused across all attempts.
Disable with `"sticky": false`, or pin explicitly with `"session_token": "abc123"`.

### User-Agent / TLS / sensor alignment (all three must agree)
Send `user_agent` and **three** things are aligned to it automatically:

1. **TLS fingerprint** — `curl_cffi` `impersonate` (`firefox155`, `chrome152`, `safari184`, …).
2. **Request headers** — Chrome-only `Sec-Ch-Ua*` client hints are dropped for Firefox/Safari.
3. **The sensor itself** — the headless VM synthesises the browser it is told to be.

Point 3 is the one that silently kills solves. Akamai cross-checks the sensor
against the UA and the TLS handshake; when they disagree it still answers
`201 {"success": true}` on every telemetry POST but **never flips `_abck` off
`~-1~`**. There is no error to read — the only symptom is a cookie that does not
move. For a Firefox run the VM therefore reports `navigator.vendor = ''`, adds
`oscpu`/`buildID`, and removes every Chromium-only surface (`window.chrome`,
`navigator.userAgentData`, `deviceMemory`, `connection`, `scheduling`,
`userActivation`, `webkitTemporaryStorage`, the ad-auction APIs, …) plus the
`(Intel)` → `Google Inc. (Intel)` WebGL vendor wrapper and the `Chromium`
suffix on the WebGL/GLSL version strings.

The family is derived from `user_agent` (`firefox/` → firefox, `safari/` without
`chrome/` → safari, else chrome) and can be forced with `browser_family`.

### Picking the real sensor script
`/akam/<ver>/<hash>` is **not** reliably the sensor. On `dhl.de` / `waitrose.com`
that endpoint serves a ~26 KB bootstrap containing zero `bmak` references, while
the actual sensor is the long random path in the page:

```
/akam/13/22c1f4c1        26,675 B   bmak=0    <- loader, VM stays inert
/0Z9ruN/B9/3g/xNmW/...  665,133 B   bmak=41   <- real sensor
```

Candidates are therefore ranked by *sensor likelihood* (long extensionless
multi-segment paths first, `/akam/` after) and each hit is scored by
`_sensor_strength()` (`bmak`/`sensor_data`/`form_submit` counts + size). A
strong hit is used immediately; a weak one is only kept as a fallback so the
remaining candidates still get probed. Site navigation routes published as
`<a href>` are excluded up front — they match the loose path regex and a miss
costs a full round-trip through the proxy plus a huge 404 body.

### Frozen-cookie early abort
When `_abck` comes back byte-identical for 5 consecutive POSTs the exit IP is
being rejected, so the solver stops instead of burning the rest of `max_posts`.
The server then mints a **fresh sticky token**, which on a rotating pool buys a
different exit node, and retries that slot.

### Extension-probe short circuit
Akamai enumerates ~60 `chrome-extension://` / `moz-extension://` / `data:` URLs
over XHR purely to fingerprint installed addons. They can never succeed in a
clean browser, so the VM fails them locally instead of paying a Python
round-trip — and in server mode a proxy request — for each one.

### Proxy policy
- Direct loopback peer **and no forwarding headers** → proxy optional.
- Any of `x-forwarded-for`, `cf-connecting-ip`, `cf-ray`, `via`, `x-real-ip`,
  `x-request-id`, `traceparent`, … → treated as an outside caller (Cloudflare tunnel
  terminates on loopback, so the socket peer is not trustworthy) → proxy **mandatory**.
- `ALLOW_LOCAL_NO_PROXY=0` disables the local exemption entirely.

### Hardening
Control characters / CRLF rejected in every field · body capped at 64 KB · credentials
inside the target url rejected · remote callers cannot target private, loopback or
link-local hosts (SSRF guard) · caller-supplied `/forward` headers must be on a strict
browser-header allowlist (host, content-length, transfer-encoding, connection,
proxy-authorization and all forwarding headers are never caller-settable) · unknown
top-level parameters on `/solve` and `/forward` are rejected (`400 unknown_parameter`) ·
rate limit for non-local callers (`RATE_LIMIT` per `RATE_WINDOW`) · proxy passwords never
logged, stored or returned · source files are SHA-256 + HMAC verified at startup
(`integrity.py`, `integrity_baseline.json`; tampered code refuses to boot unless
`ALLOW_TAMPERED_START=1`) · every solve/forward/rebaseline/rejection is written to
append-only `audit.log` (JSON lines, rotated at 5 MB, proxies masked, urls truncated to
scheme+host+path).

`GET /health` also returns `integrity_ok`. `GET /integrity` returns the full tamper-check
state (hashes only). `POST /integrity/baseline` re-signs the baseline — loopback peers
only, requires `X-Integrity-Confirm: yes`.

Success response (`200`): `validated`, `abck`, `cookie_header`, `cookies`,
`xor85_fingerprint`, `session_id`, plus `timings` (per-attempt ms and outcome),
`exit_ip`, `proxy_probe`, `proxy_errors`, `browser` and `tries`.
Failure returns `502` with `error` and, where useful, `hints`.

Rejections: missing proxy → `400 proxy_required`, malformed proxy → `400 invalid_proxy`,
missing url → `400 url_required`, every supplied proxy dead → `502 proxy_unreachable`
(fails in ~1 s, before any solve is attempted). The proxy is always masked in logs
and responses; passwords are never logged, stored or returned.

`POST /forward` also requires a proxy; pass the `session_id` returned by `/solve` to reuse
that exact solved session (a session is never reused across a different proxy).
