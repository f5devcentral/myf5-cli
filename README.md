# myf5-cli

A high-performance, memory-safe, zero-dependency Go CLI and client library for **MyF5 Cloud APIs**, **Software Downloads**, **iHealth Diagnostics**, **BIG-IP TMOS Appliances**, **BIG-IQ Systems**, and **F5OS Systems (rSeries & VELOS)**.

> [!IMPORTANT]
> **DISCLAIMER:** This project is a community-maintained tool authored and maintained by **Greg Robinson** and is **NOT** covered by an official F5 Technical Support SLA.
>
> **API ENTITLEMENT PREREQUISITE:** While this CLI source code is open source, **the MyF5 API itself is not publicly open**. Using MyF5 Cloud API commands (`downloads`, `cases`) requires F5 to enable API support on your customer account and issue account-specific OAuth2 credentials (`F5_CLIENT_ID` and `F5_CLIENT_SECRET`). Direct appliance commands (`bigip`, `bigiq`, `f5os`, `push`, `pull`, `geoip`) and `ihealth` operate independently with your appliance or iHealth credentials.

---

## Key Highlights

- **Memory-Safe & Statically Compiled**: Compiles to a single static binary with zero external runtime dependencies (`CGO_ENABLED=0`).
- **Wire-Speed Multi-GB Streaming**: Streams 2.5 GB – 10+ GB BIG-IP ISOs, OVAs, and qcow2 images directly to disk using `io.TeeReader` with simultaneous SHA-256 verification and minimal RAM footprint (< 10 MB).
- **Direct Appliance Push & Pull Engine**: First-class parity across **BIG-IP TMOS** (`myf5 bigip`), **BIG-IQ** (`myf5 bigiq`), and **F5OS** (`myf5 f5os`), plus unified top-level commands (`ready`, `info`, `serial`, `qkview`, `push`, `pull`, `geoip`) with `--target auto|bigip|bigiq` and **automatic seamless transport fallback** between **iControl REST chunked transfer** (`512 KiB` upload / `1 MiB` download chunks using `Content-Range` over HTTPS) and **verified native Go SCP streaming** (`64 KiB` chunks over SSH).
- **End-to-End Download & Deploy**: Downloads an image from MyF5 (delivered via signed AWS CloudFront `*.cloudfront.net` CDN URLs), cryptographically verifies its SHA-256 checksum, and immediately pushes it to target appliances in a single atomic pipeline (`myf5 downloads get ... --push <host>`).
- **Automated GeoIP Deployment Engine (BIG-IP Only)**: Downloads, stages to `/var/tmp`, unpacks via `unzip -q -o` (or `tar -xzf`), installs Digital Envoy RPMs with `/usr/local/bin/geoip_update_data -f`, reloads via `tmsh load sys geoip`, and verifies with `geoip_lookup 8.8.8.8` (per AskF5 [K11176](https://my.f5.com/manage/s/article/K11176) / [K78974041](https://my.f5.com/manage/s/article/K78974041)) in a single atomic pipeline (`myf5 geoip` or `myf5 downloads get ... --apply-geoip`). Automatically rejected on BIG-IQ and F5OS.
- **Outbound Corporate & Lab Proxy Support**: Universal support for HTTP, HTTPS, SOCKS5, and SOCKS5h proxies via `--proxy` or standard environment variables (`ALL_PROXY`, `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`). Includes proxy configuration command `myf5 proxy` and connectivity probe `myf5 doctor`.
- **Interactive Case Creation Wizard**: Step-by-step TUI wizard (`myf5 wizard`) and CLI flags (`--from-appliance`, `--from-device`, `--from-bigip`, `--from-bigiq`, `--from-f5os`) with automatic serial and version discovery from live BIG-IP / BIG-IQ / F5OS appliances or offline `.qkview`/`.tgz` files, interactive multiline text buffer (`:u`/`:undo`, `:p`/`:show`, `:e`/`:edit`, `:b`/`:back`), and dry-run safety gates.
- **Machine-Readable `--json` Output**: Structured JSON output across `cases` (`list`, `get`, `comment`, `metadata`), `ihealth` (`list`, `upload`), `info` (`myf5 info`, `myf5 bigip info`, `myf5 bigiq info`, `myf5 f5os info`), `serial` (`myf5 serial`, `myf5 bigip serial`, `myf5 bigiq serial`, `myf5 f5os serial`), `push` (`myf5 push`, `myf5 bigip push`, `myf5 bigiq push`, `myf5 f5os push`), `f5os ls`, and `geoip` (`myf5 geoip`, `myf5 bigip geoip`).
- **Signal Handling & Interruption Safety**: Comprehensive trap for `SIGINT` (Ctrl+C) and `SIGTERM` across all commands; ensures partial `.part` downloads are pruned, active SSH channels and TCP sockets are closed gracefully, and no orphaned processes linger.
- **MyF5 Downloads API Client**: Targets `api.software.downloads.f5.com` over the `/v1/downloads-management/v1/...` gateway route with automatic fallback and HTTP 429 rate-limit backoff.
- **Two-Tier Zero-Secret CLI Security**: Tier 1 (`pkg/auth.CheckNoCLISecrets` on `os.Args[1:]`) blocks all 22 global secret flags with exit code `2` before command dispatch; Tier 2 (`cmd/myf5.rejectSecretFlag`) blocks `--pass`, `-P`, and `--ssh-passphrase` with exit code `1` in appliance flag parsers.
- **SSH `known_hosts` & TLS Hardening**: Pre-authentication OpenSSH `known_hosts` verification (`--known-hosts`, `--push-known-hosts`, `BIGIP_KNOWN_HOSTS`, `BIGIQ_KNOWN_HOSTS`, `F5OS_KNOWN_HOSTS`, `MYF5_SSH_KNOWN_HOSTS`, `MYF5_STRICT_HOST_KEY_CHECKING=1`), PQC hybrid TLS 1.2–1.3 (`X25519MLKEM768`), opt-in BIG-IP/BIG-IQ zero-trust TLS (`--tls-pin`, `--ca-cert`, `--strict-tls`, `--push-tls-pin`, `--push-ca-cert`, `--push-strict-tls`, `BIGIP_TLS_PIN`, `BIGIQ_TLS_PIN`, `BIGIP_CA_CERT`, `BIGIQ_CA_CERT`, `MYF5_STRICT_APPLIANCE_TLS=1` — with default self-signed compatibility when unset and full inheritance across `--ha-peers`), F5OS strict TLS and SSH defaults, and custom root CA bundle loading (`MYF5_CA_BUNDLE`, `SSL_CERT_FILE`).
- **Multiple Credential Formats & Guided Doctor Setup**: Automatically discovers credentials in `F5_CLIENT_ID` / `F5_CLIENT_SECRET` (and dedicated `IHEALTH_CLIENT_ID` / `IHEALTH_CLIENT_SECRET`) environment variables or `~/.f5api_credentials` (both `KEY=VALUE` and `[profile]` INI formats). Guided interactive setup (`myf5 doctor --configure`) securely writes credentials with POSIX `0600` permissions or native Windows protected NTFS DACLs (`icacls`).
- **Interactive Console & REPL**: Menu-driven terminal TUI for catalog exploration (`myf5 downloads browse`), interactive CLI shell (`myf5 interactive` / `myf5 i`), with `NO_COLOR` support for disabling ANSI color sequences.
- **Universal Appliance Connectivity**: Seamlessly supports standard LAN management IPs (`192.0.2.10`), custom management ports (`:8443`), and cloud/UDF access proxies (`https://*.access.udf.f5.com`).

---

## Architecture & Directory Layout

```
myf5-cli/
├── cmd/
│   └── myf5/
│       ├── main.go             # Unified CLI entrypoint, flag parsing, signal handling
│       ├── doctor.go           # 5-stage diagnostic audit & interactive credential setup
│       ├── doctor_api.go       # MyF5, iHealth, and OAuth2 API diagnostic probes
│       ├── f5os.go             # F5OS-A (rSeries) and F5OS-C (VELOS) CLI subcommands
│       ├── ha.go               # Read-only HA cluster peer discovery & fan-out helpers
│       ├── wizard.go           # Interactive case creation wizard & multiline text editor
│       ├── wizard_ha.go        # HA peer selection & metadata integration for case wizard
│       ├── interactive.go      # Interactive console REPL and catalog browser
│       └── selector.go         # Terminal menu selector and download confirmation TUI
├── pkg/
│   ├── auth/                   # OAuth2 authentication, Zero-Secret validator, credentials resolver
│   ├── client/                 # Secure TLS 1.2+ HTTP transport, SOCKS5/HTTP proxy dialer, timeouts
│   ├── downloads/              # Downloads API catalog client and streaming downloader
│   ├── cases/                  # MyF5 Support Case API client & metadata schema
│   ├── ihealth/                # F5 iHealth QKView multipart upload and status client
│   ├── bigip/                  # BIG-IP & BIG-IQ client (iControl REST chunking, bash promotion, native SCP, HA peer detection)
│   │   ├── client.go           # Appliance HTTP client, readiness, QKView automation, REST download
│   │   ├── info.go             # TMOS system, platform, and chassis serial inspection
│   │   ├── upload.go           # iControl REST chunked file transfer & bash promotion
│   │   ├── scp.go              # Native Go SCP streaming (upload & download) over SSH
│   │   ├── geoip.go            # TMOS GeoIP extraction, RPM installation, and reload engine
│   │   ├── ha.go               # Read-only CM device-group / HA peer discovery
│   │   ├── lifecycle.go        # TMOS software (K5903) and hardware (K4309 / K13144) lifecycle evaluation
│   │   └── failover.go         # Dual-protocol REST/SCP transport fallback engine
│   ├── f5os/                   # F5OS-A (rSeries) & F5OS-C (VELOS) RESTCONF & SCP client
│   │   ├── client.go           # F5OS RESTCONF client, auth, and readiness checks
│   │   ├── info.go             # F5OS chassis/platform, software version, and serial inspection
│   │   ├── qkview.go           # F5OS QKView generation, polling, and download
│   │   ├── scp.go              # Native Go SCP streaming for F5OS images and diagnostics
│   │   └── transfer.go         # F5OS image import, transfer, and status polling
│   ├── logger/                 # Structured audit & debug logging with automatic secret scrubbing
│   └── progress/               # Terminal progress bar and spinner rendering
├── scripts/
│   └── gen-sbom.sh             # CycloneDX 1.5 SBOM generator with SPDX license metadata
├── .github/
│   ├── workflows/              # GitHub Actions CI, Release, and Security workflows
│   ├── ISSUE_TEMPLATE/         # Structured Bug Report & Feature Request templates
│   ├── CODEOWNERS              # Repository ownership mappings
│   └── pull_request_template.md
├── docs/
│   ├── how-it-works.html       # Interactive architecture, protocol, and CLI visual reference
│   ├── cli.md                  # Comprehensive CLI reference manual
│   ├── appliance_push.md       # Appliance software deployment, hotfix, and GeoDB push guide
│   ├── downloads.md            # Downloads catalog taxonomy, GeoDB automation & direct push
│   ├── credentials.md          # Zero-Secret policy & credential management
│   └── network_and_firewall.md # Egress firewall rules, proxy routing, and cloud endpoint architecture
├── Makefile                    # Developer build, test, and release automation
├── SECURITY.md                 # Security & vulnerability reporting policy
├── CONTRIBUTING.md             # Developer workflow & coding standards
├── CONTRIBUTING_AI.md          # Rules for AI assistants — this tool writes to live F5 Support
├── LICENSE                     # Apache License 2.0
├── go.mod
└── README.md
```

---

## Installation & Building

### Pre-Compiled Binaries
Download pre-built standalone binaries for Linux (`linux/amd64` `myf5-linux-amd64`, `linux/arm64` `myf5-linux-arm64`), macOS (`darwin/amd64` `myf5-darwin-amd64`, `darwin/arm64` `myf5-darwin-arm64`), and Windows (`windows/amd64` `myf5-windows-amd64.exe`, `windows/arm64` `myf5-windows-arm64.exe`) from the [GitHub Releases page](https://github.com/f5devcentral/myf5-cli/releases).

### Developer Build with GNU Make
```bash
# Clone the repository
git clone https://github.com/f5devcentral/myf5-cli.git
cd myf5-cli

# Build for host OS & architecture
make build

# Run full quality test suite (race detection, formatting, vet)
make test

# Build cross-platform distribution binaries
make cross-compile
```

---

## Credential Configuration

In accordance with the **Zero-Secret CLI Policy**, secret flags are prohibited on the command line. Provide credentials using either method:

> [!IMPORTANT]
> **Don't have a `client_id` and `client_secret` yet?** They are issued from MyF5, but only after your account is granted API Catalog access. In short: log in at [my.f5.com](https://my.f5.com), request API Catalog access from F5 Support, then create an API key once the grant lands. Full steps are in [Obtaining API Credentials](./docs/credentials.md#obtaining-api-credentials).

### 1. `~/.f5api_credentials` (Recommended for Local Dev)
Create `~/.f5api_credentials` with mode `0600`:

```ini
username=your.email@f5.com
client_id=your_oauth2_client_id
client_secret=your_oauth2_client_secret
```

Or with profiles:
```ini
[default]
client_id = your_oauth2_client_id
client_secret = your_oauth2_client_secret

[production]
client_id = prod_oauth2_client_id
client_secret = prod_oauth2_client_secret
```

### 2. Environment Variables (Recommended for CI/CD)
```bash
# MyF5 Cloud API credentials (audience=api://ciam-api-myf5, scope=myf5_scope)
export F5_CLIENT_ID="your_oauth2_client_id"
export F5_CLIENT_SECRET="your_oauth2_client_secret"
export F5_API_KEY="optional_api_usage_key_override"

# Dedicated iHealth API credentials (audience=api://ciam-api-ihealth, empty scope per K000130498)
export IHEALTH_CLIENT_ID="your_ihealth_client_id"
export IHEALTH_CLIENT_SECRET="your_ihealth_client_secret"

# Appliance credentials & host pinning
export BIGIP_USER="admin"
export BIGIP_PASSWORD="YourAppliancePassword"
export BIGIQ_USER="admin"
export BIGIQ_PASSWORD="YourAppliancePassword"

# Optional SSH host-key & TLS verification controls
export MYF5_SSH_KNOWN_HOSTS="$HOME/.ssh/known_hosts"
export MYF5_STRICT_HOST_KEY_CHECKING=1
export MYF5_STRICT_APPLIANCE_TLS=1
export MYF5_CA_BUNDLE="/path/to/custom-ca-bundle.pem"
```

---

## CLI Usage Guide

> **Machine-Readable JSON Output (`--json`):** Structured JSON output is supported across `cases` (`list`, `get`, `comment`, `metadata`), `ihealth` (`list`, `upload`), `info` (`myf5 info`, `myf5 bigip info`, `myf5 bigiq info`), `serial` (`myf5 serial`, `myf5 bigip serial`, `myf5 bigiq serial`), `push` (`myf5 push`, `myf5 bigip push`, `myf5 bigiq push`), and `geoip` (`myf5 geoip`, `myf5 bigip geoip`).

### 1. Diagnostic Doctor
Runs a full end-to-end audit in five stages: credential presence and file permissions, proxy configuration, DNS + TCP 443 egress to all 8 F5 Cloud endpoints, **OAuth2 token acquisition**, and **authenticated read-only probes of the live API endpoints**.

```bash
./bin/myf5 doctor
```

Stages 4 and 5 are what separate a credential problem from a gateway routing problem — reachability alone only proves a host accepted a TCP connection, not that it will honour a token or route a request path. A `401`/`403` means the token was rejected; a `404` means the token was fine and the gateway had no route, and `doctor` says so rather than sending you to re-enter credentials.

Gateway errors are explained rather than dumped as raw JSON. To see every diagnosis `doctor` can report, with its exact message and remediation, without making any network calls:

```bash
./bin/myf5 doctor --explain
```

All probes are read-only `GET`s or token requests, and bearer tokens and API usage keys are never printed.

### 2. MyF5 Software Downloads & Catalog
```bash
# Interactive menu browser (set NO_COLOR=1 to disable ANSI color output)
./bin/myf5 downloads browse

# List available product families
./bin/myf5 downloads families

# List product lines (e.g. big-ip_v17.x)
./bin/myf5 downloads lines BIG-IP

# List release versions and containers
./bin/myf5 downloads versions BIG-IP big-ip_v17.x

# List container categories for a version
./bin/myf5 downloads containers BIG-IP big-ip_v17.x 17.1.1

# List downloadable files for a version
./bin/myf5 downloads files BIG-IP big-ip_v17.x 17.1.1

# Download software image with wire-speed streaming and live progress bar
./bin/myf5 downloads get BIG-IP big-ip_v17.x 17.1.1 "Virtual Edition" BIGIP-17.1.1-0.0.6.ALL.qcow2.zip -o /var/tmp/bigip.qcow2.zip

# Download and push directly to BIG-IP or BIG-IQ appliance in one step
./bin/myf5 downloads get BIG-IP big-ip_v17.x 17.1.1 "Base Software & ISO Releases" BIGIP-17.1.1-0.0.6.iso \
    -o /var/tmp/BIGIP-17.1.1.iso \
    --push 192.0.2.10 \
    --push-target bigip \
    --push-method icontrol \
    --push-dest /shared/images \
    --push-known-hosts ~/.ssh/known_hosts
```

### 3. MyF5 Support Cases
```bash
# List open cases (add --all to include closed ones, --json for machine-readable output)
./bin/myf5 cases list
./bin/myf5 cases list --all --json

# Retrieve case creation schema metadata (products, versions, priorities, timezones)
./bin/myf5 cases metadata --json

# Show one case in full, including contacts and the email thread
./bin/myf5 cases get 01234567
./bin/myf5 cases get 01234567 --json

# Add a note or comment to a case (supports interactive multiline editor with :u/:undo, :p/:show, :e/:edit)
# Case numbers are 8 digits, no prefix - exactly as MyF5 displays them.
./bin/myf5 cases comment 01234567 "Investigating packet captures." --json
# Or launch multiline buffer:
./bin/myf5 cases comment 01234567

# Open a case. The API requires an entitlement identifier validated against F5
# support records: BIG-IP, BIG-IQ, F5OS, and hardware families use --serial; NGINX and Aspen Mesh
# use --subscription. (To open a case without an entitlement identifier, use the
# MyF5 web portal; see docs/cli.md for details.)
# Supports --from-appliance, --from-device, --from-bigip, --from-bigiq, and --from-f5os to auto-populate
# product family, product, version, serial, and hostname from a live device or .qkview/.tgz.
# Use --dry-run first to check the payload without calling the API.
./bin/myf5 cases create --family BIG-IP --product "BIG-IP LTM" \
  --version 17.5.1 --serial ABC1234 \
  --subject "SSL handshake failures" --description "Details here." \
  --priority "4 - General Assistance" --reason "General Problem" \
  --email you@example.com \
  --timezone "(GMT-08:00) Pacific Time (US & Canada)"

# Or auto-populate from a live BIG-IP / BIG-IQ / F5OS or local .qkview/.tgz file:
./bin/myf5 cases create --from-appliance 192.0.2.10 \
  --subject "SSL handshake failures" --description "Details here." \
  --priority "4 - General Assistance" --reason "General Problem" \
  --email you@example.com \
  --timezone "(GMT-08:00) Pacific Time (US & Canada)" --dry-run

# Alternatively, launch the interactive step-by-step case creation wizard.
# Step 1 auto-detects BIG-IP, BIG-IQ, and F5OS from live appliances or .qkview/.tgz archives
# (per live MyF5 schema, both BIG-IQ and F5OS map under productFamily: "BIG-IP" with product: "BIG-IQ" / "F5OS"):
./bin/myf5 cases wizard
# Or top-level shortcut:
./bin/myf5 wizard
```

### 4. F5 iHealth
```bash
# List previously uploaded QKViews
./bin/myf5 ihealth list
./bin/myf5 ihealth list --json

# Upload a local QKView bundle to iHealth, optionally attaching it to a case
./bin/myf5 ihealth upload /path/to/appliance.qkview "01234567" "Initial triage bundle" --json
```

### 5. BIG-IP Appliance Management & Image Transfer (Auto HA Peer Detection)
Works with local management IPs, lab appliances, or cloud/UDF external access proxies with automatic transport fallback between iControl REST (`512 KiB` upload / `1 MiB` download chunks) and verified `64 KiB` SCP.

> **Auto HA Peer Detection.** `qkview` and `push` can operate on every member of a BIG-IP device group. Detection reads `/mgmt/tm/cm/device` and is **strictly read-only**: `myf5` never triggers a failover and never changes any device's active/standby role. Peer management addresses are reported by the appliance and are validated before use, so a misconfigured or compromised appliance cannot redirect a transfer. Fan-out is opt-in via `--ha-peers`, because including a peer means using your credentials against a host you did not name.

```bash
# Check TMOS readiness (exits 0 when READY, 1 when NOT READY or on error)
./bin/myf5 bigip ready 192.0.2.10

# Check TMOS readiness (via UDF or Cloud Access Proxy)
./bin/myf5 bigip ready https://00000000-0000-0000-0000-000000000000.access.udf.f5.com/

# Inspect appliance version, edition, build, and serial (supports live host or offline .qkview)
./bin/myf5 bigip info 192.0.2.10 --user admin --json
./bin/myf5 bigip info /var/tmp/support.qkview --json

# Retrieve chassis/system serial number (supports live host or offline .qkview)
./bin/myf5 bigip serial 192.0.2.10 --user admin --json

# Trigger full, non-truncating QKView generation (-s0) with resilient download
./bin/myf5 bigip qkview 192.0.2.10 --user admin --known-hosts ~/.ssh/known_hosts

# Collect one QKView per HA group member (support usually needs both nodes)
./bin/myf5 bigip qkview 192.0.2.10 --user admin --ha-peers

# Stage the same image on every HA group member (no upgrade, no failover)
./bin/myf5 bigip push 192.0.2.10 /var/tmp/BIGIP-17.1.1.iso --ha-peers

# Push software ISO to BIG-IP /shared/images with automatic transport fallback (default)
./bin/myf5 bigip push 192.0.2.10 /var/tmp/BIGIP-17.1.1.iso --dest /shared/images --json

# Push engineering hotfix via native Go SCP over SSH with known_hosts verification
./bin/myf5 bigip push 192.0.2.10 /var/tmp/Hotfix-BIGIP-17.1.1.1.0.0.2-ENG.iso --method scp -i ~/.ssh/f5_key --known-hosts ~/.ssh/known_hosts

# Pull/download software image or QKView from BIG-IP appliance
./bin/myf5 bigip download 192.0.2.10 /shared/images/BIGIP-17.1.1.iso -o ./BIGIP-17.1.1.iso
./bin/myf5 bigip pull 192.0.2.10 /var/tmp/qkviews/support.qkview -o ./support.qkview

# Push and activate GeoIP database archive in one step (BIG-IP only)
./bin/myf5 bigip push 192.0.2.10 /var/tmp/ip-geolocation-default.zip --apply-geoip --json
# Or invoke direct GeoIP installer
./bin/myf5 bigip geoip 192.0.2.10 /var/tmp/ip-geolocation-default.zip --json
```

### 6. BIG-IQ Systems & Image Transfer
First-class parity with `myf5 bigip` across `ready`, `info`, `serial`, `qkview`, `push`, `pull`, and `download`:
- **Token Authentication**: Authenticates via `POST /mgmt/shared/authn/login` with `{"username":"...","password":"..."}` (omitting `loginProviderName` per BIG-IQ REST API schema, with automatic fallback if required), refreshes tokens within 5 minutes of expiry via `POST /mgmt/shared/authn/exchange`, and stops immediately after 1 failed login attempt (`loginFailedErr`) to prevent appliance account lockout.
- **Readiness Probes**: When `/mgmt/tm/sys/ready` returns `403`/`404` on BIG-IQ, `ready` automatically probes `/mgmt/shared/echo`, `/mgmt/cm/system/machineid-resolver`, and `/mgmt/shared/failover-state` (exiting `0` when `READY` and `1` when `NOT READY` or on error).
- **System Info & Serial**: Queries `/mgmt/shared/identified-devices/config/device-info` and `/mgmt/shared/resolver/device-groups/cm-shared-all-big-iqs/devices`, keeping hardware `ChassisSerialNumber` (`serialNumber`) distinct from UUID `machineId`.
- **Upload, Download & QKView**: Streams `.iso` images to `/mgmt/cm/autodeploy/software-image-uploads/<filename>`, falls back (or routes directly for non-ISO paths like `/var/tmp`) to verified `64 KiB` SCP when `webd` blocks `/mgmt/tm/util/bash` (`403 Forbidden`), supports single-response `200 OK` and `1 MiB` HTTP `Content-Range` downloads from `/mgmt/shared/file-transfer/downloads/`, and routes `qkview` directly to SSH/SCP (`/var/tmp`) when REST QKView endpoints are restricted.

```bash
# Check BIG-IQ management plane readiness (exits 0 when READY, 1 when NOT READY)
./bin/myf5 bigiq ready 192.0.2.50

# Inspect BIG-IQ system version, edition, build, and serial (live host or offline .qkview)
./bin/myf5 bigiq info 192.0.2.50 --user admin --json

# Retrieve BIG-IQ chassis/system serial number (live host or offline .qkview)
./bin/myf5 bigiq serial 192.0.2.50 --user admin --json

# Generate and retrieve diagnostic QKView from BIG-IQ
./bin/myf5 bigiq qkview 192.0.2.50 --user admin --known-hosts ~/.ssh/known_hosts

# Push software ISO to BIG-IQ central repository (automatic transport fallback)
./bin/myf5 bigiq push 192.0.2.50 /var/tmp/BIGIP-17.1.1.iso --dest /shared/images --json

# Pull/download software ISO or QKView from BIG-IQ repository
./bin/myf5 bigiq pull 192.0.2.50 /shared/images/BIGIP-17.1.1.iso -o ./BIGIP-17.1.1.iso
./bin/myf5 bigiq download 192.0.2.50 /shared/images/BIGIP-17.1.1.iso -o ./BIGIP-17.1.1.iso
```

### 7. F5OS Systems (rSeries & VELOS)
Dedicated command suite (`myf5 f5os`) for managing F5OS-A (rSeries) and F5OS-C (VELOS System Controller and Chassis Partition):
- **RESTCONF API & ConfD SSH**: Connects to F5OS RESTCONF on port 8888 (`:8888/restconf/data`) with automatic fallback to port 443 (`:443/api/data` on F5OS 1.8.0+). Obtains and refreshes `X-Auth-Token`. Falls back to ConfD SSH (`ssh -T`) and native Go SCP.
- **Strict Security Defaults**: Enforces strict TLS verification by default (`--tls-pin <sha256>`, `--ca-cert <path>`, `MYF5_CA_BUNDLE`, mTLS `--cert`/`--cert-key`; `--insecure` for labs) and strict SSH `known_hosts` verification by default (`--known-hosts <path>`, `F5OS_KNOWN_HOSTS`, `~/.ssh/known_hosts`).
- **Image Staging & QKViews**: Staging base `.iso` images (`images/staging/`), tenant `.bundle` or `.qcow2.zip` images (`images/tenant/` or `images/`), and generating/retrieving `.tgz` QKViews.

```bash
# Check F5OS management plane readiness
./bin/myf5 f5os ready 192.0.2.100 --tls-pin <sha256>

# Inspect F5OS system information and serial number
./bin/myf5 f5os info 192.0.2.100 --json
./bin/myf5 f5os serial 192.0.2.100

# Push an F5OS base ISO image
./bin/myf5 f5os push 192.0.2.100 /var/tmp/F5OS-A-1.8.0.iso --dest images/staging/

# Push a tenant image bundle
./bin/myf5 f5os push 192.0.2.100 /var/tmp/BIGIP-17.1.1-tenant.bundle --dest images/tenant/

# List remote images on F5OS
./bin/myf5 f5os ls 192.0.2.100 --images --json

# Generate and retrieve an F5OS QKView
./bin/myf5 f5os qkview 192.0.2.100 -o /var/tmp/rseries.tgz
```

### 8. Unified Appliance Commands (`ready`, `info`, `serial`, `qkview`, `push`, `pull`)
Top-level appliance commands automatically detect or accept `--target auto|bigip|bigiq` (accepting `"BIG-IQ"`, `"big-iq"`, `"bigiq"`, `"BIG-IP"`, `"big-ip"`, `"bigip"`, or `"auto"`):
```bash
# Top-level readiness, info, serial, and QKView shortcuts
./bin/myf5 ready 192.0.2.10
./bin/myf5 info 192.0.2.10 --json
./bin/myf5 serial 192.0.2.10 --json
./bin/myf5 qkview 192.0.2.10

# Push file to any appliance with target selection and automatic transport fallback
./bin/myf5 push 192.0.2.10 /var/tmp/BIGIP-17.1.1.iso --target bigip --dest /shared/images --known-hosts ~/.ssh/known_hosts

# Pull .iso or .qkview from /shared/images, /var/config/rest/downloads, /var/tmp, or /shared/tmp
./bin/myf5 pull 192.0.2.10 /var/tmp/qkviews/support.qkview -o ./support.qkview --target auto -i ~/.ssh/id_ed25519 --known-hosts ~/.ssh/known_hosts
```

### 9. Automated GeoIP Deployment Engine (BIG-IP Only)
Automate the end-to-end lifecycle of Digital Envoy GeoIP updates on **BIG-IP** appliances (AskF5 [K11176](https://my.f5.com/manage/s/article/K11176) / [K78974041](https://my.f5.com/manage/s/article/K78974041)). Rejected on BIG-IQ and F5OS because neither hosts TMM GeoIP tables. Stages the `.zip` to `/var/tmp`, unpacks via `unzip -q -o` / `tar -xzf`, installs with `/usr/local/bin/geoip_update_data -f`, and runs `tmsh load sys geoip`:
```bash
# Download latest GeoIP update package and apply to BIG-IP in a single pipeline:
./bin/myf5 downloads get "BIG-IP" "big-ip_v17.x" "17.1.1" "GeoLocationUpdates" \
    "ip-geolocation-default.zip" -o /var/tmp/geoip.zip \
    --push 192.0.2.10 --apply-geoip

# Or apply an already downloaded archive directly to a BIG-IP:
./bin/myf5 geoip 192.0.2.10 /var/tmp/ip-geolocation-default.zip --json
```

### 10. Outbound Corporate & Lab Proxy Support
`myf5` supports outbound HTTP, HTTPS, SOCKS5, and SOCKS5h proxies for corporate networks and isolated lab environments:
```bash
# View active proxy configuration and probe connectivity via doctor:
./bin/myf5 proxy show
./bin/myf5 --proxy socks5://proxy.corp.internal:1080 doctor

# Run commands through proxy via global flag:
./bin/myf5 --proxy socks5://198.51.100.10:1080 doctor
./bin/myf5 --proxy http://198.51.100.10:8080 downloads families

# Or configure via standard environment variables:
export ALL_PROXY="socks5://proxy.corp.internal:1080"
export HTTPS_PROXY="http://proxy.corp.internal:8080"
export NO_PROXY="localhost,127.0.0.1,10.0.0.0/8,.internal"
```

### 11. Interactive Case Creation Wizard
Launch a guided terminal interface that validates input at every step:
```bash
./bin/myf5 wizard
# Or:
./bin/myf5 cases wizard
```
- Step 1 auto-detects serial number, product family, product name, and version from a live **BIG-IP**, **BIG-IQ**, or **F5OS** appliance or local `.qkview`/`.tgz` archive (both BIG-IQ and F5OS map under `productFamily: "BIG-IP"` with `product: "BIG-IQ"` / `"F5OS"` in the live MyF5 schema).
- Non-interactive `myf5 cases create` also supports `--from-appliance`, `--from-device`, `--from-bigip`, `--from-bigiq`, and `--from-f5os`.
- System timezone detection automatically maps to F5's expected string representation.
- Multiline description text buffer (`:m`) supports line-by-line undo (`:u` / `:undo`), buffer preview (`:p` / `:show`), external editor launch (`:e` / `:edit`), and bi-directional step/field back navigation (`:b` / `:back`).
- Pre-submission dry-run safety review ensures you never open an accidental case against production.

### 12. Interactive Console REPL & Tab Completion
Launch an interactive Read-Eval-Print-Loop (REPL) shell with built-in `TAB` autocompletion (for commands, subcommands, and flags), command history, and isolated per-command `Ctrl+C` handling (respects `NO_COLOR` to disable ANSI color codes in interactive selectors):
```bash
./bin/myf5 interactive
# Or shortcut:
./bin/myf5 i
# Or aliases (or invoke `./bin/myf5` with no arguments in a terminal TTY):
./bin/myf5 shell
./bin/myf5 repl
```
Within the interactive shell, run commands directly without the `myf5` prefix and press `TAB` at any prompt to autocomplete commands, subcommands, or flags:
```text
myf5> doctor
myf5> downloads families
myf5> bigip info 192.0.2.10
myf5> exit
```

---

## 🛡️ Memory Safety & Zero-Secret Security Architecture

### 1. Memory Safety & Constant-RAM Streaming
- **Zero CGO (`CGO_ENABLED=0`):** Compiles without `cgo` or dynamic C runtime links, eliminating use-after-free, double-free, and buffer overflow vulnerabilities common in C extensions.
- **Wire-Speed Multi-GB Streaming Pipeline:**
  ```
  HTTP TLS Stream ---> io.TeeReader ---> SHA-256 Hasher
                              |
                              v
                      os.File (Disk Write)
  ```
  Instead of buffering 2.5 GB – 10+ GB BIG-IP ISOs/OVAs into RAM, the streaming engine pipelines chunked HTTP packets directly into disk writes and SHA-256 hashing in a single pass. Memory footprint remains constant at **< 10 MB RAM** regardless of download file size.
- **Atomic Verification & Promotion:** Downloads are written to a `.part` temporary file and verified against authoritative checksums before atomic promotion to the target filename.

### 2. Two-Tier Zero-Secret Defense-in-Depth Architecture
- **Tier 1 Global Pre-Dispatch Rejection (`pkg/auth.CheckNoCLISecrets` on `os.Args[1:]`, Exit Code `2`):** Before command dispatch or flag evaluation, `myf5` scans `os.Args[1:]` and immediately aborts with exit code `2` if any of the 22 global secret flags are present: `--password`, `-password`, `--pw`, `-pw`, `--client-secret`, `-client-secret`, `--clientsecret`, `-clientsecret`, `--secret`, `-secret`, `--token`, `-token`, `--access-token`, `-access-token`, `--api-key`, `-api-key`, `--apikey`, `-apikey`, `--auth-token`, `-auth-token`, `--key`, `-key`.
- **Tier 2 Appliance Subcommand Flag Rejection (`cmd/myf5.rejectSecretFlag`, Exit Code `1`):** Appliance subcommand flag parsers additionally trap and reject `--pass`, `-P`, and `--ssh-passphrase` with exit code `1`.
- **Process Table & Shell History Isolation:** Prevents credentials from appearing in `/proc/$PID/cmdline`, `ps aux`, `~/.bash_history`, `~/.zsh_history`, or host audit logs (Falco, `auditd`).
- **Encrypted SSH Keys via `ssh-agent`:** Private keys specified with `-i` / `--identity` (or `--push-key`) never prompt for a passphrase on the command line; encrypted SSH private keys are supported via `SSH_AUTH_SOCK` (`ssh-agent`).
- **Pre-Authentication SSH `known_hosts` Verification:** Supports `--known-hosts <path>`, `--push-known-hosts <path>`, `BIGIP_KNOWN_HOSTS`, `BIGIQ_KNOWN_HOSTS`, `F5OS_KNOWN_HOSTS`, and `MYF5_SSH_KNOWN_HOSTS`. Setting `MYF5_STRICT_HOST_KEY_CHECKING=1` (`true`/`yes` or F5OS default) enforces strict OpenSSH `known_hosts` verification before sending credentials (rejecting unknown, mismatched, and `@revoked` host keys). In default mode on BIG-IP/BIG-IQ, `~/.ssh/known_hosts` is checked if present and any key mismatch or `@revoked` marker is rejected before credentials are sent, while unknown ephemeral lab hosts are allowed if no entry matches.
- **TLS 1.2–1.3, PQC Hybrid Suites & Custom CA Bundles:** Cloud APIs enforce `pkg/client.SecureTLSConfig` (TLS 1.2–1.3 with post-quantum hybrid `X25519MLKEM768` and 256-bit AEAD cipher suites). Appliance iControl REST clients remain backward-compatible with default self-signed BIG-IP/BIG-IQ management certificates (`SkipTLSVerify: true`) unless opt-in zero-trust TLS is configured via `--tls-pin <sha256>` (`BIGIP_TLS_PIN` / `BIGIQ_TLS_PIN`), `--ca-cert <path>` (`BIGIP_CA_CERT` / `BIGIQ_CA_CERT`), `--strict-tls`, or `MYF5_STRICT_APPLIANCE_TLS=1` (`true`/`yes`) (including `--push-tls-pin`, `--push-ca-cert`, and `--push-strict-tls` on `downloads get --push`; inherited across `--ha-peers`). In contrast, F5OS (`myf5 f5os`) enforces strict TLS verification by default with `--tls-pin` / `--ca-cert` and explicit `--insecure` opt-in. Custom root CA bundles are loaded via `MYF5_CA_BUNDLE` or `SSL_CERT_FILE`.
- **Hierarchical Credential Resolution:**
  ```
  1. OS Environment Variables (F5_CLIENT_ID / F5_CLIENT_SECRET, IHEALTH_CLIENT_ID / IHEALTH_CLIENT_SECRET, BIGIP_PASSWORD / BIGIQ_PASSWORD / F5OS_PASSWORD)
       │ (Not Found)
       ▼
  2. File: ~/.f5api_credentials (Permissions 0600 on POSIX; %USERPROFILE%\.f5api_credentials with protected NTFS DACLs via icacls on Windows)
       │ (Not Found)
       ▼
  3. SSH Keys / Agent (SCP method: -i <key>, ~/.ssh/id_*, $SSH_AUTH_SOCK)
       │ (Not Found)
       ▼
  4. Interactive Masked Terminal Prompt (Echo suppressed via term.ReadPassword; memory zeroed via auth.ZeroBytes)
  ```
- **Masked Diagnostics:** Diagnostic utilities (`myf5 doctor`) mask all secret strings, displaying only non-sensitive metadata. Interactive credential setup (`myf5 doctor --configure`) guides credential configuration and protects files with `0600` / protected NTFS DACLs.

### 3. Interruption Safety & Resource Cleanup (CTRL+C / SIGINT / SIGTERM)
- **Top-Level Signal Trapping:** Global context (`signal.NotifyContext`) traps interruption signals across all CLI operations, ensuring clean cancellation rather than abrupt process termination.
- **Atomic File Cleanup:** Streaming file downloads write to temporary `.part` files. If interrupted via `Ctrl+C`, the `.part` files are immediately removed from disk to prevent corrupt or incomplete files from accumulating.
- **Graceful Network & Session Teardown:** In-flight HTTP request bodies, TLS connection pools, native SSH client sessions, and SCP channels are closed cleanly upon signal receipt, preventing connection hangs and orphaned appliance processes.

---

## Feedback, Bugs & Feature Requests

Have a feature request, encountered unexpected behavior, or want to submit an enhancement?
- File a bug report or feature request using our structured [GitHub Issue Templates](https://github.com/f5devcentral/myf5-cli/issues/new/choose).
- To report security vulnerabilities confidentially, please review [SECURITY.md](SECURITY.md).

---

## 📚 Documentation & Technical Guides

| Guide | Description |
| :--- | :--- |
| **[Interactive Visual Architecture (`docs/how-it-works.html`)](docs/how-it-works.html)** | Interactive visual guide covering OAuth2/CIAM, CloudFront streaming, BIG-IP/BIG-IQ transport fallback, and Zero-Secret enforcement. |
| **[CLI Reference Manual](docs/cli.md)** | Full reference for all commands, subcommands, arguments, and exit codes. |
| **[Appliance Push & Deployment Guide](docs/appliance_push.md)** | Direct streaming of ISOs, hotfixes, and GeoDB updates to BIG-IP, BIG-IQ, and F5OS via REST and SCP. |
| **[MyF5 Downloads & GeoDB Guide](docs/downloads.md)** | Catalog hierarchy, automated GeoDB updates, and end-to-end download & push workflows. |
| **[Zero-Secret Security Architecture](docs/credentials.md)** | Process isolation, credentials file permissions, SSH keys, and environment setup. |
| **[Network, DNS & Firewall Architecture](docs/network_and_firewall.md)** | Egress firewall requirements (TCP 443), proxy routing, and F5 cloud service endpoints. |

### Reference F5 Knowledge Base Articles

| Article | Covers |
| :--- | :--- |
| [K2633](https://my.f5.com/manage/s/article/K2633) | Submitting a support case — priority definitions and response targets |
| [K12878](https://my.f5.com/manage/s/article/K12878) | Generating diagnostic data with the `qkview` utility |
| [K000090853](https://my.f5.com/manage/s/article/K000090853) | Exchanging files with F5 Support |
| [K27404821](https://my.f5.com/manage/s/article/K27404821) | Using F5 iHealth to diagnose vulnerabilities |
| [K11176](https://my.f5.com/manage/s/article/K11176) | Updating the BIG-IP IP geolocation database (Digital Envoy) |
| [K78974041](https://my.f5.com/manage/s/article/K78974041) | Deploying Digital Envoy Pulse geolocation updates on BIG-IP |
| [K15202](https://my.f5.com/manage/s/article/K15202) | IP addresses and FQDNs for F5 hosted cloud services |
| [K000163521](https://my.f5.com/manage/s/article/K000163521) | Network allowlisting for `api.f5.com` and `callhome.f5.com` |
| [K000130498](https://my.f5.com/manage/s/article/K000130498) | MyF5 API authentication — OAuth2 client-credentials flow |

---

## Running Unit Tests

Run the full Go test suite:
```bash
make test
```
Or with code coverage:
```bash
make test-coverage
```
