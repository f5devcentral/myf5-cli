# Command-Line Interface (CLI) Reference

`myf5` is a high-performance, zero-dependency command-line utility built in pure Go for orchestrating F5 cloud services, BIG-IP TMOS appliances, BIG-IQ appliances, and F5OS systems (rSeries & VELOS).

---

## Global Syntax & Policy

```bash
myf5 <command> [subcommand] [arguments...] [options]
```

### Two-Tier Zero-Secret Security Enforcement
In accordance with enterprise DevSecOps standards, **passing credentials or tokens via command-line flags is strictly prohibited**:
- **Tier 1 — Global Pre-Dispatch Rejection (`pkg/auth.CheckNoCLISecrets` on `os.Args[1:]`, Exit Code `2`)**: Trapped before command dispatch across all commands. Rejects all 22 global secret flags: `--password`, `-password`, `--pw`, `-pw`, `--client-secret`, `-client-secret`, `--clientsecret`, `-clientsecret`, `--secret`, `-secret`, `--token`, `-token`, `--access-token`, `-access-token`, `--api-key`, `-api-key`, `--apikey`, `-apikey`, `--auth-token`, `-auth-token`, `--key`, `-key`. (Note that `-p` is *not* trapped — on appliance commands it is the port flag, and `--cert-key` / `--key-file` specifies a TLS client private key file path.)
- **Tier 2 — Appliance Subcommand Flag Rejection (`cmd/myf5.rejectSecretFlag`, Exit Code `1`)**: Appliance subcommand flag parsers additionally block `--pass`, `-P`, and `--ssh-passphrase` with exit code `1`.
- This two-tier defense prevents credentials from leaking into process tables (`/proc/$PID/cmdline`, `ps aux`), system audit logs (auditd, Falco), and shell histories (`.zsh_history`, `.bash_history`).
- Store cloud credentials in `~/.f5api_credentials` (or `%USERPROFILE%\.f5api_credentials` on Windows) or set `F5_CLIENT_ID` / `F5_CLIENT_SECRET` (and dedicated `IHEALTH_CLIENT_ID` / `IHEALTH_CLIENT_SECRET`) in the environment.
- Appliance passwords are provided via environment variables (`BIGIP_PASSWORD`, `BIGIQ_PASSWORD`, `F5OS_PASSWORD`), SSH keys (`-i <path>`) / `ssh-agent` (`SSH_AUTH_SOCK`), or entered interactively at the masked terminal prompt. Encrypted SSH private keys with `-i` are supported via `SSH_AUTH_SOCK` (`ssh-agent`), as the CLI never prompts for an SSH key passphrase on the command line.

### Machine-Readable Output (`--json`) & Terminal Color (`NO_COLOR`)
- **`--json` Output**: Supported across `cases` (`list`, `get`, `comment`, `metadata`), `ihealth` (`list`, `upload`), `info` (`myf5 info`, `myf5 bigip info`, `myf5 bigiq info`, `myf5 f5os info`), `serial` (`myf5 serial`, `myf5 bigip serial`, `myf5 bigiq serial`, `myf5 f5os serial`), `push` (`myf5 push`, `myf5 bigip push`, `myf5 bigiq push`, `myf5 f5os push`), `pull` (`myf5 pull`, `myf5 bigip pull`, `myf5 bigiq pull`, `myf5 f5os pull`), `f5os ls`, and `geoip` (`myf5 geoip`, `myf5 bigip geoip`).
- **`NO_COLOR`**: Setting the standard `NO_COLOR` environment variable (e.g., `export NO_COLOR=1`) disables ANSI color escape sequences in interactive selectors (`myf5 downloads browse`, `myf5 wizard`) and terminal output.

---

## Summary of Commands

| Command | Description |
| :--- | :--- |
| [`downloads`](#1-myf5-downloads) | Browse the MyF5 software catalog and stream multi-GB images |
| [`cases`](#2-myf5-cases) | Inspect, query, create, and comment on MyF5 support cases |
| [`wizard`](#10-myf5-wizard) | Interactive guided support case creation wizard with live BIG-IP / BIG-IQ / F5OS & `.qkview` auto-fill |
| [`ihealth`](#3-myf5-ihealth) | Upload and audit QKView diagnostic bundles on F5 iHealth |
| [`bigip`](#4-myf5-bigip) | Orchestrate BIG-IP TMOS appliances (`ready`, `info`, `serial`, `qkview`, `push`, `pull`, `download`, `geoip`) |
| [`bigiq`](#5-myf5-bigiq) | Orchestrate BIG-IQ appliances (`ready`, `info`, `serial`, `qkview`, `push`, `pull`, `download`) |
| [`f5os`](#51-myf5-f5os) | Orchestrate F5OS rSeries & VELOS systems (`ready`, `info`, `serial`, `qkview`, `push`, `pull`, `ls`) |
| [`push`](#6-myf5-push) | Push downloads or files to appliances via REST or SCP (`--target auto\|bigip\|bigiq`) |
| [`pull`](#7-myf5-pull) | Pull `.iso` or `.qkview` artifacts from appliances via REST or SCP (`--target auto\|bigip\|bigiq`) |
| [`geoip`](#11-myf5-geoip) | Apply GeoIP updates directly to BIG-IP appliances (BIG-IP only; alias: `bigip geoip`) |
| [`proxy`](#12-myf5-proxy) | View or configure HTTP/HTTPS/SOCKS5 outbound egress proxy |
| [`doctor`](#8-myf5-doctor) | Run connectivity, DNS, egress, credential diagnostics, and interactive setup |
| [`interactive`](#13-myf5-interactive-alias-shell-repl-i) | Launch interactive REPL shell with tab completion (`shell`, `repl`, `i`) |
| [`version`](#9-myf5-version) | Display application version and toolchain info |

> **Top-Level Appliance Shortcuts:** `myf5 ready`, `myf5 info`, `myf5 serial`, `myf5 qkview`, `myf5 push`, `myf5 pull`, and `myf5 geoip` can be invoked directly as top-level commands with automatic target detection.

---

## 1. `myf5 downloads`

Browse the MyF5 software image catalog, query releases, and download images (via signed AWS CloudFront `*.cloudfront.net` CDN URLs) with live streaming progress, cryptographic SHA-256 checksum verification, and optional post-download appliance push.

> **Endpoint:** `https://api.software.downloads.f5.com` (gateway prefix `/v1/downloads-management/v1/downloads/...`). Authenticates with an OAuth2 Bearer token (`audience=api://ciam-api-myf5`, `scope=myf5_scope`) with automatic `F5_API_KEY` gateway fallback if required.

### Actions

#### `browse`
Launches an interactive, menu-driven terminal browser for navigating product families, lines, releases, containers, and files (respects `NO_COLOR`).
```bash
myf5 downloads browse
```

#### `families`
Lists all available F5 product families (e.g., `BIG-IP`, `NGINX`, `BIG-IQ`).
```bash
myf5 downloads families
```

#### `lines <family>`
Lists all product lines associated with a product family.
```bash
myf5 downloads lines BIG-IP
```

#### `versions <family> <line>`
Lists release versions, release dates, and container counts for a given product line.
```bash
myf5 downloads versions BIG-IP big-ip_v17.x
```

#### `containers <family> <line> [version]`
Lists container categories (e.g., `Virtual Edition`, `GeoLocationUpdates`, `Hotfix`) for a given version.
```bash
myf5 downloads containers BIG-IP big-ip_v17.x 17.1.1
```

#### `files <family> <line> [version] [container]`
Lists downloadable files, formatted sizes, and containers.
```bash
myf5 downloads files BIG-IP big-ip_v17.x 17.1.1 "Virtual Edition"
```

#### `get <family> <line> <version> <container> <file> [-o <path>] [push-options...]`
Streams the specified software image directly to disk. Uses constant RAM (<10 MB) via `io.TeeReader` and validates SHA-256 integrity upon completion. If post-download push options are provided, pushes the verified image directly to the target appliance.

```bash
# Standard local download
myf5 downloads get BIG-IP big-ip_v17.x 17.1.1 "Virtual Edition" BIGIP-17.1.1-0.0.6.ALL.qcow2.zip -o /var/tmp/bigip.qcow2.zip

# Download and push directly to BIG-IP or BIG-IQ appliance
myf5 downloads get BIG-IP big-ip_v17.x 17.1.1 "Base Software & ISO Releases" BIGIP-17.1.1-0.0.6.iso \
    -o /var/tmp/BIGIP-17.1.1.iso \
    --push 192.0.2.10 \
    --push-target bigip \
    --push-method icontrol \
    --push-dest /shared/images \
    --push-known-hosts ~/.ssh/known_hosts
```

### Options
- `-o, --output <path>`: Destination file path for downloaded image (default: `~/Downloads/<filename>`).
- `--profile <name>`: Select credentials profile from `~/.f5api_credentials` (default: `"default"`).
- `--push <host>`: Target appliance host IP, FQDN, or URL to push to immediately following download verification.
- `--push-method <auto|icontrol|scp>`: Appliance transfer method (`auto`, `icontrol`, or `scp`, default: `auto`).
- `--push-dest <path>`: Destination directory on appliance (e.g., `/shared/images` or `/var/tmp`).
- `--push-target <auto|bigip|bigiq>`: Appliance operating system type (accepts `"BIG-IQ"`, `"big-iq"`, `"bigiq"`, `"BIG-IP"`, `"big-ip"`, `"bigip"`, or `"auto"`, default: `BIG-IP`).
- `--push-user <user>`: Appliance administrative user (default: `$BIGIP_USER` / `$BIGIQ_USER` or `"admin"`).
- `--push-port <port>`: Appliance HTTPS or SSH port (default: 443 for iControl REST, 22 for SCP).
- `--push-key <key>`: Path to SSH private key for SCP transfer authentication (encrypted keys supported via `SSH_AUTH_SOCK`).
- `--push-known-hosts <path>`: Path to OpenSSH `known_hosts` file for host-key verification before sending credentials.
- `--push-ca-cert <path>`: PEM CA certificate bundle for pushed appliance HTTPS verification (or `BIGIP_CA_CERT` / `BIGIQ_CA_CERT`).
- `--push-tls-pin <sha256>`: Exact leaf certificate SHA-256 fingerprint for pushed appliance HTTPS verification (or `BIGIP_TLS_PIN` / `BIGIQ_TLS_PIN`).
- `--push-strict-tls`: Enforce strict TLS verification when pushing to appliance (disables default self-signed skip; or `MYF5_STRICT_APPLIANCE_TLS=1`).
- `--push-cert <path>` / `--push-cert-key <path>`: TLS client certificate and private key for mTLS.
- `--apply-geoip` / `--keep-extracted`: Automatically unpack and apply GeoIP RPMs on BIG-IP after upload.

---

## 2. `myf5 cases`

Manage and inspect MyF5 technical support cases via the Support Case API
(`https://support.apis.f5.com`, endpoint prefix `/case-management/v1/cases`).

> **Case Number Format:** Case numbers are 8 digits with no letter prefix (for example, `01234567`), matching the format displayed in the MyF5 portal.

### Actions

#### `list [--all] [--json]`
Lists support cases for the authenticated account, displaying case number,
status, priority, and subject. Open cases only by default; `--all` includes
closed ones, and `--json` emits the raw JSON response.
```bash
myf5 cases list
myf5 cases list --all
myf5 cases list --all --json
```

#### `metadata [--json]`
Retrieves the authoritative schema metadata and valid taxonomy values for case creation from the live MyF5 API.
```bash
myf5 cases metadata
myf5 cases metadata --json
```

Returns the full taxonomy schema containing 10 categories: `prodFamilies` (with nested `products` and supported `versions`), `priorities`, `reasonsForContact`, `preferredContactMethods`, `timeZones`, `accounts`, `cloudProviders`, `linuxDistributions`, `nginxPlusVersions`, and `status`.

#### `comment <case-number> [note] [--json]`
Appends a status comment or investigation update to an open support case. If `[note]` is omitted, launches an interactive multiline text buffer supporting line-by-line undo (`:u` / `:undo`), buffer preview (`:p` / `:show`), external editor launch (`:e` / `:edit`), clear (`:c` / `:clear`), and cancel/back (`:b` / `:back`).
```bash
# Pass comment directly (with optional --json output)
myf5 cases comment 01234567 "Uploaded new diagnostic packet captures." --json

# Launch interactive multiline editor
myf5 cases comment 01234567
```

> The API reports failure in the response body (`isError`) as well as by HTTP status code; `myf5` validates both before reporting success.

#### `get <case-number> [--json]`
Shows one case in full: status, priority, product, version, opened timestamp (`dateOpened`),
account, contacts, the description, and a list of the messages on the email thread. Pass `--json` for machine-readable JSON output.
```bash
myf5 cases get 01234567
myf5 cases get 01234567 --json
```

#### `create [flags]`
Opens a support case. Run with no flags for the full list (or to launch the interactive wizard when connected to a terminal).
Supports `--from-appliance <host|file.qkview>`, `--from-device <host|file.qkview>`, `--from-bigip <host|file.qkview>`, and `--from-bigiq <host|file.qkview>` to auto-populate `productFamily`, `product`, `version`, `serialNumber`, and `hostName` from a live BIG-IP / BIG-IQ appliance or local `.qkview` archive.
```bash
myf5 cases create \
  --family BIG-IP --product "BIG-IP LTM" --version 17.5.1 \
  --serial ABC1234 \
  --subject "SSL handshake failures after upgrade" \
  --description "Full description of the problem." \
  --priority "4 - General Assistance" \
  --reason "General Problem" \
  --email you@example.com \
  --timezone "(GMT -5:00) US/Eastern - Eastern Standard Time"

# Or auto-populate from a live BIG-IP / BIG-IQ host or offline .qkview:
myf5 cases create --from-bigiq 192.0.2.50 \
  --subject "BIG-IQ device discovery timeout" \
  --description "Full description of the problem." \
  --priority "3 - Performance Degraded" \
  --reason "General Problem" \
  --email you@example.com \
  --timezone "(GMT -5:00) US/Eastern - Eastern Standard Time" --dry-run
```

Use `--dry-run` to print the payload and validate required fields locally without contacting the API.

> **Entitlement Identifier Requirements:**
> - **BIG-IP, BIG-IQ, F5OS, and hardware families** require `--serial` (chassis serial number or the last 7 characters of a registration key).
> - **NGINX and Aspen Mesh** require `--subscription` (for example, `A-S00038458`).
> - `myf5` validates the family-specific identifier locally before sending the request. If the identifier is unrecognized or not covered by an active support contract, the API returns `403 Forbidden` (a data validation error rather than a credentials error).
> - **Opening a case without an entitlement identifier:** The public Support Case API requires an entitlement identifier on creation, whereas the [MyF5 web portal](https://my.f5.com) allows opening a case without one. If you do not have a serial number or subscription ID available, open the case in the MyF5 web portal first and then use `myf5 cases comment` or `myf5 ihealth upload` with the assigned case number.
> - **Pre-Sales Cases:** `--reason "Pre Sales"` is restricted to F5 Systems Engineers; customer accounts should use `"General Problem"` or another reason from `myf5 cases metadata`.

#### `wizard` (or top-level `myf5 wizard`)
Launches the interactive, step-by-step Support Case Creation Wizard with appliance auto-detection and dry-run safety gates.
```bash
myf5 cases wizard
# or simply:
myf5 wizard
# or via flag:
myf5 cases create --wizard
```

The wizard guides you through:
1. **Appliance & Diagnostic Auto-Detection**: Step 1 prompts to select your platform (**BIG-IP / BIG-IQ** or **F5OS rSeries / VELOS**), or inspect an offline `.qkview`/`.tgz` diagnostic archive. Connects via Password or SSH private key (with an optional `--tls-pin` prompt for F5OS). Auto-extracts software version, chassis serial number / registration key, and hostname. Per the live MyF5 schema (`GET /case-management/v1/cases/metadata`), both BIG-IQ and F5OS map under `productFamily: "BIG-IP"` with `product: "BIG-IQ"` / `"F5OS"`.
2. **Product & Entitlement Selection**: Enforces strict MyF5 metadata schema defaults discovered dynamically via `GET /case-management/v1/cases/metadata` (never suggests invalid hardware model strings like `BIG-IP Z100` or unlisted versions). Enforces serial numbers for appliances or subscriptions for NGINX.
3. **Priority & Problem Description**: Guided selection of case priority (`1 - Site Down` to `4 - General Assistance`) and schema-validated reason for contact.
4. **Contact & Environment**: Validates contact preferences against allowed schema values (`Email`, `Mobile`, `Phone`; no `Web`). Supports `MYF5_EMAIL`. Automatically detects local system timezone matching live MyF5 schema format (e.g. `(GMT -5:00) EST - Eastern Standard Time`).
5. **Review & Dry-Run Safety Gate**: Displays a formatted review box and prompts with `[d] Dry Run`, `[s] Submit`, or `[c] Cancel` (default). In dry-run mode, validates all required fields without submitting any data to F5 Support.

---

## 3. `myf5 ihealth`

Interact with the F5 iHealth API (`ihealth-api.f5.com` / `ihealth2-api.f5.com`) for diagnostic QKView bundle processing. Uses dedicated `IHEALTH_CLIENT_ID` / `IHEALTH_CLIENT_SECRET` credentials (`audience=api://ciam-api-ihealth`, empty `scope=""` per K000130498).

### Actions

#### `list [--json]`
Lists recent QKView uploads and processing statuses associated with the account.
```bash
myf5 ihealth list
myf5 ihealth list --json
```

#### `upload <file.qkview> [case-number] [description] [--json]`
Uploads a local diagnostic QKView bundle to iHealth with a real-time progress bar.
```bash
myf5 ihealth upload /path/to/appliance.qkview "01234567" "Initial triage bundle"
myf5 ihealth upload /path/to/appliance.qkview "01234567" "Initial triage bundle" --json
```

---

## 4. `myf5 bigip`

Automate BIG-IP TMOS appliances over iControl REST or native Go SCP over SSH. Supports direct IP addressing, custom ports, and cloud/UDF external access proxies. Top-level commands (`myf5 ready`, `myf5 info`, `myf5 serial`, `myf5 qkview`, `myf5 push`, `myf5 pull`, `myf5 geoip`) provide direct shortcuts and accept the same appliance flags (`--ca-cert`, `--tls-pin`, `--strict-tls`, `--cert`, `--cert-key`, `--known-hosts`, etc.).

### Actions

#### `ready <host> [--user <user>] [--port <port>] [--ca-cert <path>] [--tls-pin <sha256>] [--strict-tls] [--cert <cert>] [--cert-key <key>]`
Verifies management plane availability against `/mgmt/tm/sys/ready` (with fallback to `/mgmt/shared/echo`). Exits `0` when `READY` and `1` when `NOT READY` or on error.
```bash
# Direct appliance IP
myf5 bigip ready 192.0.2.10

# Via UDF or Cloud External Access Proxy
myf5 bigip ready https://00000000-0000-0000-0000-000000000000.access.udf.f5.com/
```

#### `info <host | file.qkview> [--json] [--method auto|icontrol|ssh] [--known-hosts <path>] [--ca-cert <path>] [--tls-pin <sha256>] [--strict-tls]`
Inspects a live BIG-IP appliance (with automatic REST-to-SSH fallback) or local `.qkview` archive (`pkg/bigip.InspectQKView`) to extract TMOS version, build, chassis/platform model, base registration key, and chassis serial number.
```bash
# Query live appliance
myf5 bigip info 192.0.2.10 --user admin --json

# Query offline QKView diagnostic archive
myf5 bigip info /path/to/diagnostic.qkview --json
```

#### `serial <host | file.qkview> [--json] [--method auto|icontrol|ssh] [--known-hosts <path>] [--ca-cert <path>] [--tls-pin <sha256>] [--strict-tls]`
Quickly extracts and prints the hardware chassis serial number (or registration key fallback) from a live appliance or offline `.qkview`.
```bash
myf5 bigip serial 192.0.2.10 --json
myf5 bigip serial /path/to/diagnostic.qkview
```

#### `qkview <host> [--ha-peers] [--dest <path>] [--keep-remote] [--method auto|icontrol|scp] [--user <user>] [--port <port>] [-i <key>] [--known-hosts <path>] [--ca-cert <path>] [--tls-pin <sha256>] [--strict-tls]`
Generates a complete, non-truncating (`-s0`) diagnostic QKView archive on the BIG-IP appliance via `/mgmt/tm/util/qkview` or `/mgmt/cm/autodeploy/qkview` with live spinner status updates, then downloads it directly to local disk (falling back to verified native Go SCP if autodeploy download is unavailable) and cleans up the remote temporary file unless `--keep-remote` is specified.

With `--ha-peers`, a QKView is collected from **every member** of the device group, which is what F5 Support generally needs for an HA pair: one bundle per node, captured together. Per-device filenames are forced when fanning out, so a shared `--dest` filename cannot have one node overwrite another's bundle.
```bash
myf5 bigip qkview 192.0.2.10 --user admin --known-hosts ~/.ssh/known_hosts

# Collect one QKView per HA group member
myf5 bigip qkview 192.0.2.10 --user admin --ha-peers
```

#### `push <host> <file> [--ha-peers] [--method auto|icontrol|scp] [--dest <path>] [--apply-geoip] [--keep-extracted] [--user <user>] [--port <port>] [-i <key>] [--known-hosts <path>] [--ca-cert <path>] [--tls-pin <sha256>] [--strict-tls] [--cert <cert>] [--cert-key <key>] [--json]`
Pushes a local software image, engineering hotfix, or GeoDB archive to the BIG-IP appliance with automatic seamless fallback between iControl REST (`512 KiB` `DefaultUploadChunkSize` `Content-Range` chunks to `/mgmt/shared/file-transfer/uploads/<filename>` followed by `/mgmt/tm/util/bash` promotion) and verified `64 KiB` SCP.

With `--ha-peers`, the image is staged on **every member** of the device group so both nodes hold it before any operator-run upgrade. No upgrade and no failover is performed.
```bash
# Push ISO to /shared/images with automatic transport fallback (default)
myf5 bigip push 192.0.2.10 /var/tmp/BIGIP-17.1.1.iso --dest /shared/images --json

# Stage the same image on every HA group member
myf5 bigip push 192.0.2.10 /var/tmp/BIGIP-17.1.1.iso --ha-peers

# Push hotfix explicitly via native Go SCP with known_hosts verification
myf5 bigip push 192.0.2.10 /var/tmp/Hotfix-BIGIP-17.1.1.1.0.0.2-ENG.iso --method scp -i ~/.ssh/f5_key --known-hosts ~/.ssh/known_hosts

# Push GeoDB update archive and immediately extract & activate in TMM
myf5 bigip push 192.0.2.10 /var/tmp/ip-geolocation-default.zip --apply-geoip --json
```

#### `geoip <host> <zip-path> [--keep-extracted] [--method auto|icontrol|scp] [--known-hosts <path>] [--ca-cert <path>] [--tls-pin <sha256>] [--strict-tls] [--json]`
**BIG-IP only.** Stages the GeoIP `.zip` archive to `/var/tmp`, unpacks via `unzip -q -o` (or `tar -xzf`), installs Digital Envoy RPMs with `/usr/local/bin/geoip_update_data -f`, reloads via `tmsh load sys geoip`, and verifies with `geoip_lookup 8.8.8.8` (per K11176). Rejected on BIG-IQ and F5OS because neither hosts TMM GeoIP tables.
```bash
myf5 bigip geoip 192.0.2.10 /var/tmp/ip-geolocation-default.zip --json
```

#### `download <host> <remote-file> [-o <dest>]` / `pull <host> <remote-file> [-o <dest>]`
Validates that `<remote-file>` is an `.iso` or `.qkview` and contains no path traversal elements (`ValidateApplianceDownloadPath`). F5 iControl REST serves files from `/shared/images/*.iso`, `/var/config/rest/downloads/*.{iso,qkview}`, and (BIG-IP only) `/var/tmp/qkviews/*.qkview`, streaming in `1 MiB` chunks using HTTP `Content-Range`, and automatically falls back to verified `64 KiB` SCP for other valid paths or when REST returns 404/is unavailable.
```bash
# Download software image from /shared/images/ (attempts 1 MiB REST Content-Range chunks, falls back to SCP)
myf5 bigip download 192.0.2.10 /shared/images/BIGIP-17.1.1.iso -o ./BIGIP-17.1.1.iso

# Pull diagnostic QKView from /var/tmp/qkviews/ via SCP with known_hosts verification
myf5 bigip pull 192.0.2.10 /var/tmp/qkviews/diagnostic.qkview -o ./diagnostic.qkview --method scp -u root -i ~/.ssh/id_ed25519 --known-hosts ~/.ssh/known_hosts
```

### Options
- `-u, --user <username>`: Administrative user (default: `$BIGIP_USER` or `"admin"` for REST, `"root"`/`"admin"` for SCP). Note: on TMOS, accounts restricted to `tmsh` shell can only SCP to whitelisted paths (`/var/tmp`); direct SCP to `/shared/images` requires Advanced Shell (`bash`) access or `root`.
- `-p, --port <port>`: HTTPS port for iControl (default: 443) or SSH port for SCP (default: 22).
- `-m, --method <auto|icontrol|scp>`: Transfer protocol with automatic transport fallback (default: `auto`).
- `-d, --dest <path>`: Destination directory on appliance for uploads (e.g., `/shared/images` or `/var/tmp`).
- `-o, --output <path>`: Local destination path for downloads (default: OS-aware download directory, e.g. `~/Downloads/<filename>` on Unix or `%USERPROFILE%\Downloads\<filename>` on Windows).
- `-i, --identity <path>`: Private key path for SSH authentication during SCP transfers (encrypted keys are supported via `SSH_AUTH_SOCK`).
- `--known-hosts <path>`: OpenSSH `known_hosts` file for host-key verification before sending credentials (also configured via `BIGIP_KNOWN_HOSTS`, `MYF5_SSH_KNOWN_HOSTS`, and `MYF5_STRICT_HOST_KEY_CHECKING=1`).
- `--ca-cert <path>`: PEM CA certificate bundle for appliance HTTPS verification (or `BIGIP_CA_CERT`). Enables strict TLS verification against the supplied CA bundle + system CAs.
- `--tls-pin <sha256>`: Exact leaf certificate SHA-256 fingerprint for constant-time certificate pinning (or `BIGIP_TLS_PIN`). Enforces strict TLS pinning even against self-signed management certificates.
- `--strict-tls`: Enforce strict TLS verification and disable the default self-signed skip (or `MYF5_STRICT_APPLIANCE_TLS=1`).
- `--cert <path>` / `--cert-key <path>` (`--key-file <path>`): Client TLS certificate and private key for mTLS (`BIGIP_CERT` / `BIGIP_KEY`). Note: Appliance iControl REST clients default to `SkipTLSVerify: true` for self-signed management certificates unless `--strict-tls`, `--ca-cert`, `--tls-pin`, or `MYF5_STRICT_APPLIANCE_TLS=1` (`true`/`yes`) is explicitly configured (even when mTLS is enabled).
- `--json`: Output machine-readable JSON (for `info`, `serial`, `push`, and `geoip`).
- **Authentication & TLS**: Set via `BIGIP_PASSWORD`, SSH key / `ssh-agent`, or interactive masked prompt. Appliance REST clients default to `SkipTLSVerify: true` for self-signed management certificates unless `--strict-tls`, `--ca-cert`, `--tls-pin`, or `MYF5_STRICT_APPLIANCE_TLS=1` is set; custom root CAs can also be loaded via `MYF5_CA_BUNDLE` or `SSL_CERT_FILE`. When `--ha-peers` is enabled, peer connections inherit the same strict TLS, `--ca-cert`, and `--tls-pin` settings.

---

## 5. `myf5 bigiq`

Manage and orchestrate BIG-IQ appliances with full command parity (`ready`, `info`, `serial`, `qkview`, `push`, `pull`, `download`):
- **Token Authentication**: Authenticates via `POST /mgmt/shared/authn/login` with `{"username":"...","password":"..."}` (omitting `loginProviderName` per BIG-IQ REST API schema, with automatic fallback if required), refreshes tokens within 5 minutes of expiry via `POST /mgmt/shared/authn/exchange`, and stops immediately after 1 failed login attempt (`loginFailedErr`) to prevent appliance account lockout.
- **Readiness Probes**: When `/mgmt/tm/sys/ready` returns `403`/`404` on BIG-IQ, `ready` probes `/mgmt/shared/echo`, `/mgmt/cm/system/machineid-resolver`, and `/mgmt/shared/failover-state` (exiting `0` when `READY` and `1` when `NOT READY` or on error).
- **System Info & Serial**: `GetSystemInfo` queries `/mgmt/shared/identified-devices/config/device-info` and `/mgmt/shared/resolver/device-groups/cm-shared-all-big-iqs/devices`, keeping hardware `ChassisSerialNumber` (`serialNumber`) distinct from UUID `machineId`.

### Actions

#### `ready <host> [--user <user>] [--port <port>] [--cert <cert>] [--cert-key <key>]`
Checks BIG-IQ management plane availability and exits `0` when `READY` or `1` when `NOT READY` / on error.
```bash
myf5 bigiq ready 192.0.2.50
```

#### `info <host | file.qkview> [--user <user>] [--port <port>] [--known-hosts <path>] [--json]`
Inspects a live BIG-IQ appliance (with REST-to-SSH fallback) or offline `.qkview` archive (`pkg/bigip.InspectQKView`) to extract system version, edition, build, platform model, and `ChassisSerialNumber` (kept distinct from UUID `machineId`).
```bash
myf5 bigiq info 192.0.2.50 --user admin --json
myf5 bigiq info /path/to/bigiq_support.qkview --json
```

#### `serial <host | file.qkview> [--user <user>] [--port <port>] [--known-hosts <path>] [--json]`
Retrieves and prints the BIG-IQ hardware serial number (or registration key) from a live BIG-IQ host or offline `.qkview`.
```bash
myf5 bigiq serial 192.0.2.50 --user admin --json
```

#### `qkview <host> [--dest <path>] [--keep-remote] [--method auto|icontrol|scp] [--user <user>] [--port <port>] [-i <key>] [--known-hosts <path>]`
Generates and downloads a diagnostic QKView from BIG-IQ. When BIG-IQ REST `/mgmt/tm/util/qkview` or `/mgmt/tm/util/bash` is restricted (`403 Forbidden`), automatically routes directly to SSH/SCP (`/var/tmp` QKView generation and verified SCP retrieval).
```bash
myf5 bigiq qkview 192.0.2.50 --user admin --known-hosts ~/.ssh/known_hosts
```

#### `push <host> <file> [--method auto|icontrol|scp] [--dest <path>] [--user <user>] [--port <port>] [-i <key>] [--known-hosts <path>] [--json]`
Uploads software images, hotfixes, or files to BIG-IQ with automatic transport fallback. Streams `512 KiB` `Content-Range` chunks to `/mgmt/cm/autodeploy/software-image-uploads/<filename>` (for `.iso` images) or `/mgmt/shared/file-transfer/uploads/<filename>`, and automatically falls back (or routes directly when targeting non-ISO paths like `/var/tmp`) to verified `64 KiB` SCP when `webd` blocks `/mgmt/tm/util/bash` (`403 Forbidden`).
```bash
# Push to BIG-IQ central image repository via automatic transport fallback
myf5 bigiq push 192.0.2.50 /var/tmp/BIGIP-17.1.1.iso --dest /shared/images --json

# Push via native SCP with identity key and known_hosts verification
myf5 bigiq push 192.0.2.50 /var/tmp/BIGIP-17.1.1.iso --method scp -i ~/.ssh/id_ed25519 --known-hosts ~/.ssh/known_hosts
```

#### `download <host> <remote-file> [-o <dest>]` / `pull <host> <remote-file> [-o <dest>]`
Validates that `<remote-file>` is an `.iso` or `.qkview` and contains no path traversal elements (`ValidateApplianceDownloadPath`), downloads via `1 MiB` HTTP `Content-Range` chunks or single-response `200 OK` on BIG-IQ `/mgmt/shared/file-transfer/downloads/`, and falls back to verified `64 KiB` SCP.
```bash
myf5 bigiq download 192.0.2.50 /shared/images/BIGIP-17.1.1.iso -o ./BIGIP-17.1.1.iso
myf5 bigiq pull 192.0.2.50 /var/tmp/qkviews/bigiq.qkview -o ./bigiq.qkview --known-hosts ~/.ssh/known_hosts
```

### Options
- `-u, --user <username>`: Administrative user (default: `$BIGIQ_USER`, `$BIGIP_USER`, or `"admin"`).
- `-p, --port <port>`: Management HTTPS / SSH port.
- `-m, --method <auto|icontrol|scp>`: Transfer protocol with automatic transport fallback (default: `auto`).
- `-d, --dest <path>`: Remote directory on appliance.
- `-o, --output <path>`: Local destination file path.
- `-i, --identity <path>`: SSH private key for SCP transfer (encrypted keys supported via `SSH_AUTH_SOCK`).
- `--known-hosts <path>`: OpenSSH `known_hosts` file for host-key verification (`BIGIQ_KNOWN_HOSTS`, `BIGIP_KNOWN_HOSTS`, `MYF5_SSH_KNOWN_HOSTS`, `MYF5_STRICT_HOST_KEY_CHECKING=1`).
- `--ca-cert <path>`: PEM CA certificate bundle for appliance HTTPS verification (`BIGIQ_CA_CERT` or `BIGIP_CA_CERT`).
- `--tls-pin <sha256>`: Exact leaf certificate SHA-256 fingerprint for constant-time certificate pinning (`BIGIQ_TLS_PIN` or `BIGIP_TLS_PIN`).
- `--strict-tls`: Enforce strict TLS verification and disable the default self-signed skip (`MYF5_STRICT_APPLIANCE_TLS=1`).
- `--cert <path>` / `--cert-key <path>` (`--key-file <path>`): Client TLS certificate and private key for mTLS (`BIGIQ_CERT` / `BIGIQ_KEY`).
- `--json`: Output machine-readable JSON (for `info`, `serial`, and `push`).
- **Authentication**: Set via `BIGIQ_PASSWORD` (or `BIGIP_PASSWORD`), SSH key / agent, or enter interactively at the masked terminal prompt.

---

## 5.1 `myf5 f5os`

Manage and orchestrate F5OS systems (rSeries appliances, VELOS System Controllers, and VELOS Chassis Partitions) via RESTCONF and ConfD SSH:
- **RESTCONF API & ConfD SSH**: Connects to the F5OS RESTCONF API on port 8888 (`:8888/restconf/data`) with automatic fallback to port 443 (`:443/api/data` on F5OS 1.8.0+). Obtains and refreshes `X-Auth-Token`. Falls back to ConfD SSH (`ssh -T`) and native Go SCP.
- **Strict Security Defaults**: Enforces strict TLS verification by default (`--tls-pin <sha256>`, `--ca-cert <path>`, `MYF5_CA_BUNDLE`, mTLS `--cert`/`--cert-key`; `--insecure` for labs) and strict SSH `known_hosts` verification by default (`--known-hosts <path>`, `F5OS_KNOWN_HOSTS`, `~/.ssh/known_hosts`).
- **Environment Variables**: `F5OS_USER`, `F5OS_PASSWORD`, `F5OS_PORT`, `F5OS_SSH_PORT`, `F5OS_KEY`, `F5OS_KNOWN_HOSTS`, `F5OS_CA_CERT`, `F5OS_TLS_PIN`, `F5OS_CERT`, `F5OS_CERT_KEY`.

### Actions

#### `ready <host> [--port <port>] [--tls-pin <pin>] [--ca-cert <path>] [--insecure]`
Checks F5OS management plane readiness.
```bash
myf5 f5os ready 192.0.2.100 --tls-pin <sha256>
```

#### `info <host> [--json]` / `sysinfo` / `system-info`
Queries F5OS system information, platform model, version, and running status.
```bash
myf5 f5os info 192.0.2.100 --json
```

#### `serial <host> [--json]` / `sn` / `serialnumber`
Retrieves the chassis serial number from the F5OS system.
```bash
myf5 f5os serial 192.0.2.100
```

#### `qkview <host> [-o <dest>] [--filename <name>] [--exclude-cores] [--max-file-size <mb>] [--keep-remote] [--list] [--method auto|rest|scp] [--json]`
Generates and downloads an F5OS diagnostic QKView (`.tgz`).
```bash
myf5 f5os qkview 192.0.2.100 -o /var/tmp/rseries_diag.tgz
```

#### `push <host> <file> [--dest <path>] [--method auto|rest|scp] [--json]` / `upload`
Uploads `.iso` base images (to `images/staging/`), tenant `.bundle` or `.qcow2.zip` images (to `images/tenant/` or `images/`), using 2-step SHA-512 `start-upload` + `upload-image`, or legacy SCP fallback (uppercase `IMAGES`).
```bash
myf5 f5os push 192.0.2.100 /var/tmp/F5OS-A-1.8.0.iso --dest images/staging/
```

#### `pull <host> <remote-file> [-o <dest>] [--method auto|rest|scp] [--json]` / `download` / `fetch`
Downloads images or QKViews from F5OS via `start-download` multipart streams or native SCP.
```bash
myf5 f5os pull 192.0.2.100 diags/shared/qkview/diag.tgz -o ./diag.tgz
```

#### `ls <host> [--images] [--json]` / `list`
Lists images and files stored on the F5OS system.
```bash
myf5 f5os ls 192.0.2.100 --images --json
```

---

## 6. `myf5 push`

Unified command to push software downloads, hotfixes, or packages to any BIG-IP or BIG-IQ instance with automatic transport fallback.
- `--target auto|bigip|bigiq` accepts `"BIG-IQ"`, `"big-iq"`, `"bigiq"`, `"BIG-IP"`, `"big-ip"`, `"bigip"`, or `"auto"` (default: `auto`).
- Streams `512 KiB` (`DefaultUploadChunkSize`) `Content-Range` chunks to `/mgmt/shared/file-transfer/uploads/<filename>` (or `/mgmt/cm/autodeploy/software-image-uploads/<filename>` for `.iso` images on BIG-IQ), promotes via `/mgmt/tm/util/bash`, and automatically falls back (or routes directly when `--target bigiq` targets non-ISO paths like `/var/tmp`) to verified `64 KiB` SCP when `webd` blocks `/mgmt/tm/util/bash` (`403 Forbidden`).

### Syntax
```bash
myf5 push <host> <file> [--ha-peers] [--method auto|icontrol|scp] [--dest <path>] [--target auto|bigip|bigiq] [--apply-geoip] [--keep-extracted] [--user <user>] [--port <port>] [-i <key>] [--known-hosts <path>] [--ca-cert <path>] [--tls-pin <sha256>] [--strict-tls] [--cert <cert>] [--cert-key <key>] [--json]
```

### Examples
```bash
# Push software image to BIG-IP with automatic transport fallback
myf5 push 192.0.2.10 /var/tmp/BIGIP-17.1.1.iso --target bigip --dest /shared/images --json

# Push software image to BIG-IQ repository via SCP with known_hosts verification
myf5 push 192.0.2.50 /var/tmp/BIGIP-17.1.1.iso --target bigiq --method scp --dest /shared/images --known-hosts ~/.ssh/known_hosts

# Push using specific SSH key to /var/tmp
myf5 push 192.0.2.10 /var/tmp/ip-geolocation-default.zip --dest /var/tmp -i ~/.ssh/f5_deploy
```

---

## 7. `myf5 pull`

Unified command to download `.iso` software images or `.qkview` diagnostic archives from any BIG-IP or BIG-IQ appliance with automatic transport fallback.
- Validates that `<remote-file>` is an `.iso` or `.qkview` and contains no path traversal elements (`ValidateApplianceDownloadPath`). F5 iControl REST serves files from `/shared/images/*.iso`, `/var/config/rest/downloads/*.{iso,qkview}`, and (BIG-IP only) `/var/tmp/qkviews/*.qkview`, streaming in `1 MiB` chunks using HTTP `Content-Range` (or single-response `200 OK` on BIG-IQ `/mgmt/shared/file-transfer/downloads/`), and automatically falls back to verified `64 KiB` SCP for other valid paths or when REST returns 404/is unavailable.
- Downloads via `1 MiB` HTTP `Content-Range` chunks (or single-response `200 OK` on BIG-IQ `/mgmt/shared/file-transfer/downloads/`), and automatically falls back to verified `64 KiB` SCP.
- `--target auto|bigip|bigiq` accepts `"BIG-IQ"`, `"big-iq"`, `"bigiq"`, `"BIG-IP"`, `"big-ip"`, `"bigip"`, or `"auto"` (default: `auto`).

### Syntax
```bash
myf5 pull <host> <remote-file> [-o <dest>] [--method auto|icontrol|scp] [--target auto|bigip|bigiq] [--user <user>] [--port <port>] [-i <key>] [--known-hosts <path>] [--ca-cert <path>] [--tls-pin <sha256>] [--strict-tls] [--cert <cert>] [--cert-key <key>]
```

### Examples
```bash
# Pull software image from BIG-IP (attempts 1 MiB REST Content-Range chunks, falls back to SCP)
myf5 pull 192.0.2.10 /shared/images/BIGIP-17.1.1.iso -o ./BIGIP-17.1.1.iso

# Pull diagnostic QKView from BIG-IP via SCP with known_hosts verification
myf5 pull 192.0.2.10 /var/tmp/qkviews/support.qkview -o ./support.qkview --method scp -u root -i ~/.ssh/id_ed25519 --known-hosts ~/.ssh/known_hosts

# Pull image from BIG-IQ central repository
myf5 pull 192.0.2.50 /shared/images/BIGIP-17.1.1.iso --target bigiq
```

---

## 8. `myf5 doctor`

Pre-flight diagnostic audit and guided credential configuration utility.

```bash
myf5 doctor [--proxy <url>] [--no-prompt]
myf5 doctor --configure [--profile <name>]
myf5 doctor --explain
```

### Diagnostic Audit
Audits:
1. `~/.f5api_credentials` or environment credentials (redacted output), including file permissions.
2. Active outbound proxy and `NO_PROXY` configuration.
3. Outbound TCP 443 connectivity to Auth0, Okta, Downloads API, Support Case API, iHealth (`ihealth-api` & `ihealth2-api`), Callhome, and Cloud Gateway.
4. **OAuth2 token acquisition** — a real client-credentials exchange for MyF5 and, separately, for iHealth. iHealth uses its own audience (K000130498), so a working MyF5 pair proves nothing about it and it is probed independently.
5. **Authenticated API endpoint probes** — one read-only `GET` per API surface, against the same paths the real clients use: the downloads catalog, support cases, and the iHealth QKView API.

Stages 4 and 5 distinguish an authentication failure from a routing failure. A `401`/`403` means the token was rejected; a `404` means the token was accepted and the gateway had no route for the path, which `doctor` reports as a routing problem rather than directing you to re-enter credentials. When the downloads primary host fails, the legacy fallback host is probed explicitly so you can see which host actually served the request.

Error payloads are translated into plain language rather than printed raw. An API gateway fault such as `{"fault":{"faultstring":"Unable to identify proxy for host: ..."}}` is reported as *"the API gateway has no route registered for this host and path, so the request never reached the service"*. Apigee envelopes, `{"message": ...}`, OAuth `error_description`, rate-limit arrays, and HTML error pages are all handled; unrecognised bodies are collapsed and truncated.

**Security:** every probe is a read-only `GET` or a token request, so running `doctor` cannot change server-side state. Response bodies are scrubbed of the bearer token before display, and the `k` usage key never appears in printed output.

### Diagnostic Reference (`--explain`)
Prints every scenario `doctor` can report, with its exact message and remediation, **making no network calls**. Use it to see what a given failure will look like before you hit it. It renders through the same classifier the live probes use, so the reference cannot drift from real behaviour.

### Interactive Credential Setup (`--configure`)
When credentials are missing or when invoked directly via `--configure` (aliases: `--init`, `--setup`, `init`, `configure`, `setup`), `myf5 doctor` interactively prompts for MyF5 (`client_id`, `client_secret`) and optional iHealth (`ihealth_client_id`, `ihealth_client_secret`) credentials, saving them directly to `~/.f5api_credentials` (`%USERPROFILE%\.f5api_credentials` on Windows).
- **Masked Password Input:** Terminal echo is suppressed via `term.ReadPassword` and secrets are cleared from memory immediately with `auth.ZeroBytes`.
- **Profiles:** Accepts `--profile <name>` to configure non-default credential profiles while preserving all other sections and keys.
- **Non-Interactive Override:** `--no-prompt` forces non-interactive read-only audit mode even when running on an interactive TTY.
- **Filesystem Permissions:** Saved atomically with mode `0600` on macOS/Linux and locked down with native NTFS protected DACLs (`icacls`) on Windows.

---

## 9. `myf5 version`

Prints the compiled application version and target architecture.
```bash
myf5 version
```

---

## 10. `myf5 wizard`

Top-level alias for `myf5 cases wizard`. Launches an interactive, multi-step terminal wizard to guide you through creating an F5 Support Case with zero memorization of product schema strings:

```bash
myf5 wizard
```

### Features:
- **Automatic Environment Detection**: Reads local machine timezone and maps it to valid F5 Salesforce timezone strings automatically (e.g. `(GMT-08:00) Pacific Time (US & Canada)`).
- **Live Appliance Device Autofill**: Step 1 prompts to select your platform (**BIG-IP / BIG-IQ** or **F5OS rSeries / VELOS**) with Password vs SSH key authentication, or parses an offline `.qkview` / `.tgz` file (`pkg/bigip.InspectQKView`) to extract chassis serial number, software version, and hostname automatically. In the live MyF5 schema (`GET /case-management/v1/cases/metadata`), both BIG-IQ and F5OS map under `productFamily: "BIG-IP"` with `product: "BIG-IQ"` / `"F5OS"`. Non-interactive `myf5 cases create` also accepts `--from-appliance`, `--from-device`, `--from-bigip`, `--from-bigiq`, and `--from-f5os`.
- **Multiline Text Buffer with Undo & External Editor**: The description step supports entering `:m` for an interactive multiline text buffer with line-by-line undo (`:u` / `:undo`), buffer preview (`:p` / `:show`), external `$EDITOR` launch (`:e` / `:edit`), and clear (`:c` / `:clear`).
- **Bidirectional Step & Field Navigation**: Type `:b`, `:back`, `back`, or `b` at any prompt to re-visit previous fields or steps and adjust earlier selections.
- **Safety Dry-Run Gate**: Displays the full JSON payload before making any network write. Requests explicit final confirmation before sending to the live API.

---

## 11. `myf5 geoip`

Top-level alias for `myf5 bigip geoip`. **BIG-IP only** (rejected on BIG-IQ and F5OS because neither hosts TMM GeoIP tables). Uploads, unpacks, installs, and reloads F5 GeoIP database packages directly on a BIG-IP appliance in a single automated command:

```bash
myf5 geoip <host> <zip-path> [--keep-extracted] [--method auto|icontrol|scp] [--known-hosts <path>] [--ca-cert <path>] [--tls-pin <sha256>] [--strict-tls] [--json]
```

### Actions (per AskF5 K11176):
1. Rejects BIG-IQ and F5OS targets immediately before transfer.
2. Stages the `.zip` archive to `/var/tmp` on the BIG-IP appliance via iControl REST or verified SCP.
3. Unpacks the internal `.rpm` packages via `unzip -q -o` (or `tar -xzf`) and installs with `/usr/local/bin/geoip_update_data -f`.
4. Executes `tmsh load sys geoip` to reload the geolocation database into TMM memory without traffic disruption, and verifies with `geoip_lookup 8.8.8.8`.
5. Cleans up temporary staging files on the appliance (unless `--keep-extracted` is specified).

---

## 12. `myf5 proxy`

Manage outbound HTTP, HTTPS, and SOCKS5 proxy settings for routing API traffic through corporate forward proxies, bastion hosts, or air-gapped jump boxes.

```bash
myf5 proxy show            # Display active egress proxy configuration
myf5 proxy set <url>       # Proxy for the current process only (e.g. interactive mode); use MYF5_PROXY or --proxy for other commands
myf5 proxy clear           # Clear the proxy for the current process only
myf5 --proxy <url> <cmd>   # Specify proxy for a single command invocation
```

### Supported Schemes:
- `http://[user:pass@]host:port`: Standard HTTP CONNECT proxy.
- `https://[user:pass@]host:port`: TLS CONNECT proxy.
- `socks5://[user:pass@]host:port`: RFC 1928 SOCKS5 proxy (local DNS resolution).
- `socks5h://[user:pass@]host:port`: SOCKS5 proxy with remote DNS resolution on the proxy server.

### Environment Variable Fallback:
If no `--proxy` flag is passed, `myf5` respects `MYF5_PROXY`, `F5_PROXY`, `ALL_PROXY`, `HTTPS_PROXY`, and `HTTP_PROXY`. Proxy bypass rules can be specified via `NO_PROXY`.

---

## 13. `myf5 interactive` (alias: `shell`, `repl`, `i`)

Launches an interactive Read-Eval-Print-Loop (REPL) shell environment with built-in `TAB` autocompletion, command history, and session state (also launched automatically when invoking `myf5` with no arguments in an interactive terminal TTY; respects `NO_COLOR`):

```bash
myf5 interactive
# Or shortcuts:
myf5 shell
myf5 repl
myf5 i
```

### Interactive Features:
- **Built-In `TAB` Autocompletion**: Press `TAB` at the `myf5>` prompt to autocomplete primary commands (`downloads`, `cases`, `wizard`, `ihealth`, `bigip`, `bigiq`, `f5os`, `push`, `pull`, `geoip`, `proxy`, `doctor`, `interactive`, `version`, `help`, `clear`, `exit`, `quit`), subcommands, and command-specific flags.
- **In-Process Command Isolation**: Failed commands or `Ctrl+C` interrupts cancel only the active command and return cleanly to the `myf5>` prompt without terminating your interactive session.
- **Built-In Shell Commands**: Type `clear` / `cls` to clear the terminal screen, or `exit` / `quit` / `q` (or `Ctrl+D`) to exit.

Within the interactive shell, execute commands directly without the `myf5` prefix:
```
myf5> doctor
myf5> downloads families
myf5> cases list
myf5> bigip info 192.0.2.10
myf5> exit
```

---

## 14. Signal Handling & Interruption Safety (CTRL+C)

All long-running network connections, streaming file transfers, and appliance operations in `myf5-cli` implement robust interrupt and cancellation handling:
- **Clean Signal Traps**: Intercepts `SIGINT` (Ctrl+C) and `SIGTERM` via isolated command contexts (`signal.NotifyContext`).
- **Safe Connection Teardown**: Immediately aborts in-flight HTTP requests, closes SOCKS5 proxy tunnels, and gracefully closes SSH/SCP channels without socket leaks or hanging child processes.
- **Atomic Partial File Cleanup**: Streaming file downloads automatically scrub and remove temporary `.part` files on disk upon interrupt, preventing corrupted or incomplete downloads from being mistaken for valid files.
- **Exit Code 130**: Returns standard POSIX exit code `130` (`128 + SIGINT`) on cancellation.

---

## 15. Process Exit Codes

`myf5` returns standard POSIX exit codes to support reliable shell script branching and CI/CD pipelines:

| Exit Code | Classification | Description |
| :--- | :--- | :--- |
| `0` | **Success** | Operation completed successfully and verified (including `ready` when appliance is `READY`). |
| `1` | **General / Tier-2 Error** | Command syntax error, invalid arguments, `ready` when appliance is `NOT READY`, network failure, missing credentials in non-interactive environment, or Tier 2 appliance secret flag rejection (`--pass`, `-P`, `--ssh-passphrase`). |
| `2` | **Tier-1 Zero-Secret Violation** | Security error triggered before command dispatch when any of the 22 global secret flags (`--password`, `--client-secret`, `--token`, `--key`, etc.) are supplied in `os.Args[1:]`. |
| `130` | **Cancelled / Interrupted** | Execution aborted by user via `SIGINT` (Ctrl+C) or `SIGTERM`. |

