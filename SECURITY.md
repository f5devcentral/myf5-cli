# Security & Vulnerability Policy

**Maintainer:** Greg Robinson  
**License:** Apache License 2.0

---

## 1. Vulnerability Reporting & Responsible Disclosure

To protect users of `myf5-cli`, please report issues and vulnerabilities through the repository:

1. **GitHub Issues:**
   - For bugs, operational issues, or feature requests, please submit an issue at: [https://github.com/f5devcentral/myf5-cli/issues](https://github.com/f5devcentral/myf5-cli/issues)
2. **Confidential Vulnerability Reporting:**
   - Report security vulnerabilities, memory safety concerns, or credential exposure vectors in `myf5-cli` confidentially via GitHub Security Advisories ([Private Vulnerability Reporting](https://github.com/f5devcentral/myf5-cli/security/advisories/new)).
3. **Upstream F5 Product Vulnerabilities:**
   - For official F5 product or upstream cloud service vulnerabilities, report directly to the F5 Product Security Incident Response Team (F5 SIRT):
     - **Email:** [f5sirt@f5.com](mailto:f5sirt@f5.com) or [security@f5.com](mailto:security@f5.com)
     - **Security Portal:** [https://www.f5.com/company/policies/security-vulnerability-response-policy](https://www.f5.com/company/policies/security-vulnerability-response-policy)

---

## 2. Zero-Secret CLI Security Architecture

`myf5-cli` strictly adheres to an enterprise **Zero-Secret CLI Policy** designed to eliminate credential leakage vectors in automated, multi-tenant, and interactive environments.

### Why Secret Flags Are Forbidden
Passing sensitive credentials (passwords, OAuth2 client secrets, private tokens) via command-line arguments creates severe security exposures:
- **Process Table Snooping (`ps aux`, `/proc/$PID/cmdline`):** On shared bastions, CI runners, and multi-tenant systems, any local user can view argument strings passed to running processes.
- **Shell History Leaks:** Plaintext secrets persist indefinitely in `~/.bash_history`, `~/.zsh_history`, and system syslog/audit logs.
- **CI/CD Console Logs:** Automated pipelines frequently print the exact command line invocation, exposing secrets to pipeline viewers.

### Two-Tier Enforcement Architecture
1. **Tier 1 — Global Pre-Dispatch Rejection (`pkg/auth.CheckNoCLISecrets` on `os.Args[1:]`, Exit Code `2` before command dispatch)**:
   Before command dispatch or flag parsing begins, `auth.CheckNoCLISecrets` inspects `os.Args[1:]` and immediately aborts with exit code `2` if any of the **22 global secret flags** are present:
   - `--password`, `-password`, `--pw`, `-pw`
   - `--client-secret`, `-client-secret`, `--clientsecret`, `-clientsecret`
   - `--secret`, `-secret`
   - `--token`, `-token`, `--access-token`, `-access-token`, `--auth-token`, `-auth-token`
   - `--api-key`, `-api-key`, `--apikey`, `-apikey`
   - `--key`, `-key`
2. **Tier 2 — Appliance Subcommand Flag Rejection (`cmd/myf5.rejectSecretFlag`, Exit Code `1` in appliance subcommand flag parsers)**:
   Appliance subcommand flag parsers additionally trap and reject `--pass`, `-P`, and `--ssh-passphrase` with exit code `1`.

### Approved Credential Channels
Credentials must be supplied exclusively through secure channels:
1. **Protected File (Recommended for Local Dev):**
   - **POSIX (macOS / Linux):** Store in `~/.f5api_credentials` with filesystem permissions set to `0600` (`chmod 600 ~/.f5api_credentials`). World-writable permissions (`perm & 0002 != 0`) are strictly rejected.
   - **Windows:** Store in `%USERPROFILE%\.f5api_credentials` (or `%APPDATA%\f5\credentials`). Automated writes via `myf5 doctor --configure` apply an exclusive, native NTFS protected DACL (`PROTECTED_DACL_SECURITY_INFORMATION`) granting `GENERIC_READ | GENERIC_WRITE` only to the current user's SID (manual equivalent: `icacls "%USERPROFILE%\.f5api_credentials" /inheritance:r /grant:r "%USERNAME%:(R,W)"`).
   - Supports key-value pairs or multi-account `[profile]` INI blocks.
2. **Environment Variables (Recommended for CI/CD & Automation):**
   - Cloud APIs: `F5_CLIENT_ID`, `F5_CLIENT_SECRET`, `F5_API_KEY`, `IHEALTH_CLIENT_ID`, `IHEALTH_CLIENT_SECRET`
   - BIG-IP & BIG-IQ: `BIGIP_PASSWORD`, `BIGIQ_PASSWORD`, `BIGIP_USER`, `BIGIQ_USER`, `BIGIP_CA_CERT`, `BIGIQ_CA_CERT`, `BIGIP_TLS_PIN`, `BIGIQ_TLS_PIN`, `MYF5_STRICT_APPLIANCE_TLS`
   - F5OS (rSeries & VELOS): `F5OS_PASSWORD`, `F5OS_USER`, `F5OS_PORT`, `F5OS_SSH_PORT`, `F5OS_KEY`, `F5OS_KNOWN_HOSTS`, `F5OS_CA_CERT`, `F5OS_TLS_PIN`, `F5OS_CERT`, `F5OS_CERT_KEY`
3. **SSH Key Identities & SSH Agent:**
   - Pre-authorized identity files (`-i / --identity ~/.ssh/id_ed25519`) or `SSH_AUTH_SOCK` agent forwarding. Passphrases are never prompted on the command line.
4. **Interactive Masked Terminal Input:**
   - When managing appliances or configuring credentials interactively (`myf5 doctor --configure`), passwords and secrets are prompted with terminal echo disabled (`term.ReadPassword`) and immediately zeroed in memory with `auth.ZeroBytes`.

---

## 3. Cryptographic, Memory & Appliance Security

- **In-Memory Secret Scrubbing:** Sensitive byte slices from terminal password prompts and temporary cryptographic buffers are immediately overwritten with zeros via `auth.ZeroBytes` backed by `runtime.KeepAlive` to prevent compiler dead-store optimization and lingering heap persistence.
- **Appliance Shell & Path Traversal Neutralization:** Remote TMOS and F5OS appliance paths are strictly sanitized with `ValidateRemoteAppliancePath` before invoking bash utility scripts or remote `scp` execution, blocking path traversal (`..`) and shell metacharacter injections.
- **Bounded HTTP Stream Safety:** All API JSON responses are constrained via `io.LimitReader` (1 MB for authentication and error diagnostics, 10 MB for metadata catalogs and iHealth API payloads, and bounded streaming for F5OS RESTCONF responses) to prevent memory exhaustion DoS attacks against the Go runtime.
- **Secure Redirect Policy:** HTTP client redirect evaluation enforces `SecureRedirectPolicy`, stripping sensitive credentials, authorization headers, and F5OS session tokens (`X-Auth-Token`) if an HTTP redirect targets a different domain or protocol scheme.
- **Constant RAM Multi-GB Streaming:** Multi-gigabyte image downloads use streaming `io.TeeReader` pipelines to keep memory overhead bounded (< 10 MB RAM) regardless of artifact size.
- **TLS Transport Standard & Post-Quantum Cryptography (PQC):** All outbound HTTPS connections enforce TLS 1.2 minimum with modern AEAD cipher suites (`ECDHE-ECDSA-AES128-GCM-SHA256`, `ECDHE-RSA-AES128-GCM-SHA256`, `ECDHE-ECDSA-AES256-GCM-SHA384`, `ECDHE-RSA-AES256-GCM-SHA384`, `CHACHA20-POLY1305`) and post-quantum hybrid key exchange (`X25519MLKEM768`), along with socket-level `ResponseHeaderTimeout` and `ExpectContinueTimeout`. Custom corporate or lab CA certificates are loaded via `MYF5_CA_BUNDLE` or `SSL_CERT_FILE`.
- **Appliance TLS & SSH Defaults:**
  - **F5OS Systems (`myf5 f5os`):** Enforces **strict TLS verification by default** with support for `--tls-pin <sha256>`, `--ca-cert <path>`, and mTLS (`--cert`/`--cert-key`). Insecure TLS requires explicit `--insecure` opt-in. Enforces **strict SSH `known_hosts` verification by default** (`--known-hosts`, `F5OS_KNOWN_HOSTS`, `MYF5_SSH_KNOWN_HOSTS`, `~/.ssh/known_hosts`).
  - **BIG-IP & BIG-IQ Appliances:** Remain backward-compatible with self-signed management certificates (`SkipTLSVerify: true`) by default unless opt-in zero-trust TLS is configured via `--tls-pin <sha256>` (constant-time SHA-256 leaf certificate pinning; or `BIGIP_TLS_PIN` / `BIGIQ_TLS_PIN`), `--ca-cert <path>` (custom PEM CA bundle; or `BIGIP_CA_CERT` / `BIGIQ_CA_CERT`), `--strict-tls`, or `MYF5_STRICT_APPLIANCE_TLS=1` (`true`/`yes`) (including `--push-tls-pin`, `--push-ca-cert`, and `--push-strict-tls` on `downloads get --push`). When `--ha-peers` or HA peer detection is enabled, peer connections inherit the same strict TLS, custom CA, and TLS pinning settings.
- **Diagnostic Masking:** The `doctor` command and all diagnostic logs automatically mask sensitive token IDs and client secrets.

---

## 4. Supply Chain & Continuous Security Scanning

- **Automated Dependency Auditing:** GitHub Dependabot scans module dependencies weekly.
- **Vulnerability Scanning:** Automated CI runs `govulncheck` to detect known CVEs in the Go standard library and module dependencies.
- **Secret Scanning:** Repository commits and pull requests are validated using `gitleaks` to prevent accidental credential commits.
- **Static Analysis:** Automated CI runs `golangci-lint` (including `gosec`, `staticcheck`, `govet`, and `errcheck`).
