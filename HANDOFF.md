# Session Handoff

State of the repository as handed over. Everything described here is merged to `main`; nothing is left uncommitted or unpushed.

## Start here

1. **`go test -race ./...` does not currently pass clean.** Four tests in `cmd/myf5` fail against the live MyF5 API rate limit. This is pre-existing and tracked in **#45**. See [Known-red tests](#known-red-tests) before you treat a red suite as your own regression — the repo's contributor rules ask for a green suite, and that is currently not achievable without fixing #45 first.
2. **A test-harness landmine exists in `cmd/myf5`** that produces CI failures naming the wrong test. See **#44**. It cost a full CI cycle in this session.
3. The original reported bug (**#41**, `downloads browse` 404) is **still open**. The diagnosis changed — see [Open investigation](#open-investigation).

## What shipped

| PR | Summary |
| :--- | :--- |
| **#40** | Auto HA peer detection; removed misleading "auto failover" naming; secret-redaction hardening |
| **#42** | `doctor` OAuth + live API diagnostics, plain-language errors, `--explain` |
| **#43** | Support case wizard detects HA peers in Step 1, included by default |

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

## Known-red tests

These four fail reproducibly on a clean `main` with no local changes:

- `TestHandleDownloads_FlagsAndBrowse`
- `TestHandleCases_AdditionalBranches`
- `TestHandleCasesUsageAndErrors`
- `TestHandleIHealthUsageAndErrors`

They call the **live** MyF5 API and hit its ~10 req/min rate limit, so they also depend on credentials and account entitlement. Verified pre-existing by stashing all session work and re-running. Tracked in **#45**; `pkg/downloads/client_test.go` is the mock-server model to follow.

Everything else passes: `gofmt -l .` clean, `go vet ./...` clean on native, `GOOS=windows` and `GOOS=linux`, and all `pkg/...` suites green.

## The `cmd/myf5` test landmine (#44)

`runMain` starts a goroutine that calls `os.Exit(130)` ten seconds after its context is cancelled. Four tests call `runMain`, so that goroutine outlives them and can kill the test binary mid-run.

Because `os.Exit` bypasses the test framework, the failure **names no test** — you get a `=== RUN` line with no matching result, then `[TIMEOUT] Graceful shutdown timed out`. The test named in the log is the *victim*, not the cause.

In this session a new test that took ~8s of wall-clock was blamed for a CI failure it did not cause. If you add a slow test to `cmd/myf5`, expect this. Fix options are in #44.

## Open investigation

**#41 — `downloads browse` returns a gateway 404.** Still open; the diagnosis moved.

Running the new `doctor` against the live APIs returns **HTTP 200** from the downloads catalog on the primary host. The original report showed the *fallback* host (`support.apis.f5.com`), which `doGetWithFallback` only reaches when the primary returns 403 or 404. That points at an **account/entitlement-specific** failure rather than a universally broken path — but it is unconfirmed, because the fallback logic still discards the primary's status code.

Open questions, unchanged:
- What does the **primary** host actually return? Still swallowed by the fallback.
- Does the legacy host need a different path prefix? Both are sent the same `DownloadsPrefix`, and the gateway `faultstring` suggests the legacy host does not route the `/v1`-prefixed path — so the fallback could not have succeeded regardless.
- Should a primary 404 trigger fallback at all? 403 (entitlement) and 404 (wrong path) are different failures.

**Next step:** have the original reporter re-run `myf5 doctor` on current `main`. Stage 5 names the failing host and status directly, which should settle entitlement vs. routing.

## Open issues

| # | Title |
| :--- | :--- |
| **41** | `downloads browse` gateway 404 — doctor blind spot fixed, root cause still open |
| **44** | `runMain` shutdown watchdog can kill the test binary, naming the wrong test |
| **45** | Four `cmd/myf5` tests call the live MyF5 API and fail on its rate limit |

## Repo conventions worth knowing

From `CONTRIBUTING_AI.md`, plus a local `AGENTS.md` that is **gitignored** (`.gitignore:186`) and therefore not in your checkout — its rules are reproduced here:

- Match CI before pushing: `gofmt -l .` silent, `go vet ./...` clean on native **plus** `GOOS=windows go vet ./...` and `GOOS=linux go vet ./...`, and `go test -race ./...` (modulo #45). CI runs the race suite on Linux, macOS and Windows.
- Keep Unix-only code and tests behind build tags or `_unix` files.
- Don't create releases or tags, and don't force-push, unless asked.
- Security is paramount: choose the secure option by default, and flag existing insecure patterns (`SkipTLSVerify: true`, `ssh.InsecureIgnoreHostKey()`) rather than copying them.
- **Never weaken a test to get green.** In this session a test correctly caught a real token-leak bug; the fix went into the code, not the assertion.
- **This tool writes to a live support system.** `cases create`, `cases comment` and `ihealth upload` create real F5 Support records with no server-side test mode. Use `--dry-run`, or read-only commands, to exercise auth.
- Secrets never go in argv, logs or world-readable files. `auth.CheckNoCLISecrets` enforces this; `auth.RedactFlagArg` strips values from `--flag=value` before they reach stderr.
