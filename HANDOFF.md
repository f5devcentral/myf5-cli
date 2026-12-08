# Session Handoff

State of the repository on `main`.

## Start here

1. **`go test -race ./...` passes 100% clean offline** across all 10 packages (resolved **#45** and **#44**, plus `probeGetJSON` transport-error query-key scrubbing).
2. **`downloads` fallback diagnostics updated (#41)** — `api.software.downloads.f5.com` `404` responses are now terminal, `403`/transport fallback errors preserve both primary and redacted fallback details, and live `./bin/myf5 downloads families` confirmed `HTTP 200` catalog retrieval from `api.software.downloads.f5.com`.

## What shipped

| PR | Summary |
| :--- | :--- |
| **#40** | Auto HA peer detection; removed misleading "auto failover" naming; secret-redaction hardening |
| **#42** | `doctor` OAuth + live API diagnostics, plain-language errors, `--explain` |
| **#43** | Support case wizard detects HA peers in Step 1, included by default |
| **#47** | Resolved #41, #44, #45, plus doctor ?k= transport-error scrubbing |

### "Auto failover" was never HA failover

The `failover` vocabulary in this repo referred to the iControl REST ↔ SCP **transport retry**, not to anything HA. An operator watching a push saw a `[FAILOVER]` banner mid-transfer and could reasonably conclude their HA pair had just moved. That banner is now `[FALLBACK]`, and the docs say "transport fallback".

Two names survive deliberately and should **not** be renamed:
- `pkg/bigip/failover.go` — the file, and its `*WithFailover` function names, are the transport-fallback engine. Renaming the exported API was judged out of scope; the doc comments now state it is transport-only.
- `/mgmt/shared/failover-state` and the `failoverState` JSON field — real F5 API names.

### Auto HA Peer Detection

`Client.DiscoverHAPeers` (`pkg/bigip/ha.go`) reads `/mgmt/tm/cm/device` and reports the device group.

- `myf5 bigip qkview <host> --ha-peers` — one QKView per group member.
- `myf5 bigip push <host> <file> --ha-peers` — stage an image on every member.
- `myf5 cases wizard` — detects peers in Step 1, **included by default**.

**Invariant to preserve: this tool never performs an HA failover.** The user was explicit — *"we should never actually failover anything, ever."* Detection is a single `GET`; there is no write path, and a test asserts the request method is `GET`. If you extend this area, keep it read-only.

Two deliberate asymmetries, both load-bearing:

- **CLI fan-out is opt-in; wizard inclusion is default.** Fan-out *connects to* the peer, replaying credentials against a host the operator did not name — so it requires `--ha-peers`. The wizard only *records metadata the queried appliance already reported* and never connects to a peer, so defaulting to include is safe there.
- **Peer addresses are untrusted.** They come from the queried appliance, so a compromised or misconfigured box could otherwise redirect an upload. Every address passes `ValidateHost` before use; rejected peers are listed with a reason but never dialled. Tests cover injected argv, URL, shell-metacharacter and `ProxyCommand` addresses. **Do not remove that validation.**

### Doctor

Previously `doctor` checked only that a credentials file existed, that DNS resolved, and that a TCP socket to port 443 opened. It never acquired a token or called an endpoint — which is why it reported all-pass while `downloads browse` was failing.

It now adds stage 4 (real OAuth2 exchange, MyF5 and iHealth separately) and stage 5 (authenticated read-only `GET` per API surface). It distinguishes auth failures from routing failures: `401`/`403` means the token was rejected, `404` means the token was fine and the gateway had no route.

`myf5 doctor --explain` prints every diagnosis with its remediation and makes **no network calls**. It renders through the same classifier as the live probes, so it cannot drift.

Security properties to preserve: all probes are `GET`s or token requests; response bodies are scrubbed of the bearer token before display (an upstream reflecting the credential back would otherwise have `doctor` print it); the `k` usage key never appears in output. All three have regression tests.

## Resolved test & watchdog issues (#44, #45)

- **#45 (Resolved — hermetic offline tests)**: `isolateTestCredentials(t)` in `cmd/myf5/coverage_test.go` isolates `HOME`/`USERPROFILE`/`APPDATA` and clears `F5_*`/`IHEALTH_*` env vars across `TestHandleDownloads_FlagsAndBrowse`, `TestHandleCases_AdditionalBranches`, `TestHandleCasesUsageAndErrors`, `TestHandleIHealthUsageAndErrors`, `TestHandleDoctor`, auth-branch tests, and mock-server tests. `TestHandleDownloadsWithMockServer` and `cmd/myf5/doctor_api_test.go` use `newInMemoryPipeDialer` / `newInMemoryPipeTLSDialer` so `go test -race ./...` passes 100% offline across all 10 packages with zero credentials.
- **`doctor` `?k=` transport-error leak (Resolved)**: `probeGetJSON` (`cmd/myf5/doctor_api.go`) now scrubs URL query parameters, userinfo, `?k=`/`&k=` parameters, and bearer tokens via `scrubProbeError`/`sanitizeURLForError` before formatting transport or URL errors.
- **#44 (Resolved — `runMain` shutdown watchdog)**: `runMain` (`cmd/myf5/main.go`) closes `done := make(chan struct{})` before `defer stop()` cancels `ctx` on normal return, disarming the 10-second `os.Exit(130)` watchdog while preserving production forced-exit behavior when a cancelled shutdown hangs past `shutdownWatchdogTimeout`. Deterministic unit tests in `cmd/myf5/main_test.go` cover normal return, hung shutdown (`forceExitFunc(130)`), and pre-timeout shutdown completion.

## `v1.2.0` Pre-Release Hardening

- **HA Peer Self-Signed HTTPS Detection Regression Fixed**: Fixed self-signed certificate handling in `detectHATargets` (`cmd/myf5/ha.go`) and `wizardDetectHAPeers` (`cmd/myf5/wizard.go`).
- **Opt-In Zero-Trust TLS Pinning & Custom CA**: Added `--tls-pin`, `--ca-cert`, `--strict-tls`, `--push-tls-pin`, `--push-ca-cert`, `--push-strict-tls`, and corresponding environment variables (`BIGIP_TLS_PIN`, `BIGIQ_TLS_PIN`, `BIGIP_CA_CERT`, `BIGIQ_CA_CERT`). Implemented `NormalizeTLSPin` with constant-time leaf certificate comparison (`subtle.ConstantTimeCompare` resulting in `ErrTLSPinMismatch`) while preserving backward-compatible default self-signed appliance behavior.
- **Cross-Platform Release Parity (`windows/arm64`)**: Added `windows/arm64` (`myf5-windows-arm64.exe`) release targets in `.github/workflows/release.yml` and `Makefile`, and centralized `pkg/client.Version = "1.2.0"` and `pkg/client.DefaultUserAgent = "myf5-cli-go/1.2.0"`.

## Open investigation

**#41 — `downloads browse` returns a gateway 404 (fixed on `main`).**

- `docs/openapi.json` (lines 369–660, 8456–8529) confirms all `/v1/downloads-management/v1/downloads/*` routes target `api.software.downloads.f5.com` with `bearerAuth` (no `?k=`), where `404` is a genuine endpoint response (e.g., `405_Response_NO_FILE`) and `403` is `downloads_403_Response`. Meanwhile `support.apis.f5.com` serves `/case-management/v1/cases*` and rejects `/downloads-management/v1/downloads/...` with Apigee `ApplicationNotFound`.
- `doGetWithFallback` (`pkg/downloads/client.go`) now treats primary HTTP `404` as terminal (never masked by fallback to `support.apis.f5.com`), fixes the primary `200 OK` body-read-error fallthrough, skips fallback when `ctx` is canceled or timed out, and on `403`/transport fallback failure returns both the primary host status/body and the redacted fallback error (`?k=[REDACTED]`, scrubbing `*url.Error`, `c.Token`, `c.APIKey`, and `LegacyKParam`).

- Live `./bin/myf5 downloads families` confirmed `HTTP 200` catalog retrieval from `api.software.downloads.f5.com`.

## Issue status

| # | Title | Status |
| :--- | :--- | :--- |
| **41** | `downloads browse` gateway 404 — primary errors surfaced, `404` terminal | Fixed on `main` (primary `404` terminal, primary `403` + fallback errors both surfaced; live `./bin/myf5 downloads families` confirmed `HTTP 200` from `api.software.downloads.f5.com`) |
| **44** | `runMain` shutdown watchdog disarmed on normal return | Fixed on `main` |
| **45** | All `cmd/myf5` tests isolated & offline via in-memory mock dialers | Fixed on `main` |
| **47** | Resolved #41, #44, #45, plus doctor ?k= transport-error scrubbing | Shipped (#47) |

## Repo conventions worth knowing

From `CONTRIBUTING_AI.md`, plus a local `AGENTS.md` that is **gitignored** (`.gitignore:186`) and therefore not in your checkout — its rules are reproduced here:

- Match CI before pushing: `gofmt -l .` silent, `go vet ./...` clean on native **plus** `GOOS=windows go vet ./...` and `GOOS=linux go vet ./...`, and `go test -race ./...`. CI runs the race suite on Linux, macOS and Windows.
- Keep Unix-only code and tests behind build tags or `_unix` files.
- Don't create releases or tags, and don't force-push, unless asked.
- Security is paramount: choose the secure option by default, and flag existing insecure patterns (`SkipTLSVerify: true`, `ssh.InsecureIgnoreHostKey()`) rather than copying them.
- **Never weaken a test to get green.** In this session a test correctly caught a real token-leak bug; the fix went into the code, not the assertion.
- **This tool writes to a live support system.** `cases create`, `cases comment` and `ihealth upload` create real F5 Support records with no server-side test mode. Use `--dry-run`, or read-only commands, to exercise auth.
- Secrets never go in argv, logs or world-readable files. `auth.CheckNoCLISecrets` enforces this; `auth.RedactFlagArg` strips values from `--flag=value` before they reach stderr.
