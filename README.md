<div align="center">

<img src="https://raw.githubusercontent.com/mangrisano/certinspect/main/docs/logo.svg" alt="certinspect" width="440">

[![CI](https://github.com/mangrisano/certinspect/actions/workflows/ci.yml/badge.svg)](https://github.com/mangrisano/certinspect/actions/workflows/ci.yml)
[![Performance](https://github.com/mangrisano/certinspect/actions/workflows/performance.yml/badge.svg)](https://github.com/mangrisano/certinspect/actions/workflows/performance.yml)
[![PyPI](https://img.shields.io/pypi/v/certinspect.svg?cacheSeconds=3600)](https://pypi.org/project/certinspect/)
[![Python](https://img.shields.io/pypi/pyversions/certinspect.svg?cacheSeconds=3600)](https://pypi.org/project/certinspect/)
[![Downloads](https://static.pepy.tech/badge/certinspect)](https://pepy.tech/project/certinspect)
[![License: MIT](https://img.shields.io/pypi/l/certinspect.svg)](LICENSE)

**Catch expiring certificates, broken chains, and revoked certs across your fleet before they cause an outage — with CI-ready exit codes and a built-in Prometheus exporter.**

[Install](#quick-start) · [Run in CI](#run-in-ci-github-actions) · [Prometheus Exporter](#standalone-prometheus-exporter---serve-metrics) · [Exit codes](#exit-codes) · [CLI Reference](https://github.com/mangrisano/certinspect/blob/main/docs/reference.md)

</div>

```bash
pip install certinspect        # requires Python >= 3.12
certinspect example.com
```

```console
=== example.com ===
Subject:        CN=example.com
Status:         VALID
Days to expiry: 64
Signature:      ecdsa-with-SHA256
Key size:       256 bit (EC)
TLS version:    TLSv1.3
Cipher:         TLS_AES_256_GCM_SHA384
Hostname match: True
...
$ echo $?   # 0 = healthy, 3 = expiring, 4 = expired, 6 = untrusted/revoked, ...
0
```

<div align="center">
<img src="https://raw.githubusercontent.com/mangrisano/certinspect/main/docs/demo.gif" alt="certinspect demo" width="760">
</div>

> One runtime dependency (`cryptography`), zero telemetry, and predictable
> machine-readable output (JSON, CSV, SARIF, Nagios, Prometheus) for humans,
> CI pipelines, and monitoring stacks.

## Why `certinspect`?

| Tool | Best fit | Where `certinspect` differs |
| --- | --- | --- |
| **`certinspect`** | **Fleet expiry, PKI trust/revocation, policy & CI/Prometheus automation** | Built-in exit codes, parallel batching, OCSP/CRL, STARTTLS (`postgres`, `ldap`, mail), and standalone `/metrics` exporter in one CLI. |
| `openssl s_client` | Low-level ad-hoc debugging | Manual piping to parse dates/SANs; no batching, no exit codes, no revocation or policy checks out of the box. |
| `testssl.sh` / `sslscan` | Deep TLS protocol & cipher-suite auditing | Focused on exhaustive security scanning rather than fast fleet monitoring, CI policy gates, or Prometheus export. |
| `blackbox_exporter` | Always-on HTTP/TCP/TLS availability probing | Great for generic probes; does not enforce X.509 policies, diagnose broken chains, inspect local `.pem`/`.p12` files, or run as a CI gate. |

## Highlights

- **Deep X.509 & TLS checks** — validity, expiry, SANs, SHA-256 fingerprint, key type/size, weak-crypto warnings, negotiated TLS version/cipher/ALPN, legacy TLS probing (`--check-legacy-tls`), CT SCTs, OCSP Must-Staple.
- **Trust & revocation on by default** — verifies against the system trust store or private PKI (`--cafile`/`--capath`), checks OCSP/CRL revocation, diagnoses broken chains, warns on expiring intermediates, and validates local PEM/DER/PKCS#12 files offline (`--file`).
- **Policy enforcement** — opt-in checks (`--cab-forum`, `--not-after-max`, `--min-key-size`, `--fail-weak`, `--min-tls-version`, `--require-sct`, `--require-must-staple`, `--require-revocation-check`) or one-flag bundles (`--profile lenient|standard|strict`).
- **Built for fleets & automation** — parallel batching (`--input`, `--inventory` per-target TOML, `--concurrency`), all-IP backend inspection (`--all-ips`, `--servername`), mTLS (`--client-cert`/`--client-key`), offline CRL revocation (`--crl-file`), HTTP CONNECT proxy (`--proxy`, `HTTPS_PROXY`/`NO_PROXY`), STARTTLS (`smtp`, `imap`, `pop3`, `ftp`, `postgres`, `ldap`, `mysql`), and CT discovery (`--discover`).
- **Every output format you need** — plain text, JSON (`--json`, schema v2/v1), CSV, Markdown, SARIF, single-field TSV (`--field`), Nagios/Icinga, Prometheus textfile, and a built-in Prometheus HTTP exporter (`--serve-metrics`).

## Quick start

Requires **Python >= 3.12**.

```bash
pip install certinspect
```

<details>
<summary>Docker, source install, and shell completion</summary>

```bash
# Docker
docker build -t certinspect .
docker run --rm certinspect example.com

# From source
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# Shell completion
certinspect --print-completion bash | sudo tee /etc/bash_completion.d/certinspect
certinspect --print-completion zsh > "${fpath[1]}/_certinspect"
```

</details>

## Run in CI (GitHub Actions)

Drop a daily certificate check into any repository — fails the job on expiry, untrusted chains, or revoked certificates:

```yaml
name: TLS certificate check
on:
  schedule: [{ cron: "0 7 * * *" }]
  workflow_dispatch:
jobs:
  tls:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: pip install certinspect
      - run: certinspect --input hosts.txt --concurrency 10 --days 14 --quiet
```

## Common workflows

### Fleet checks, triage & CI gating

```bash
# Inspect a fleet in parallel, sorted by soonest expiry, with a one-line tally
certinspect --input hosts.txt --concurrency 20 --sort expiry --summary

# Fail a CI build if any cert expires within 14 days (exit 3) or worse
certinspect --input hosts.txt --days 14 --quiet

# Separate warning (30d -> exit 3) and critical (7d -> exit 4) windows
certinspect --input hosts.txt --days 30 --critical-days 7

# Only emit alerts when a target's status changes since the previous run
certinspect --input hosts.txt --state-file /var/lib/certinspect/state.json --only-changed
```

### Local files, pinning & deployment gates

```bash
# Validate a local PEM/DER/PKCS#12 certificate before deploying
certinspect --file ./new-cert.pem --expect-san example.com --expect-san api.example.com
CERT_PASS=secret certinspect --file ./bundle.p12 --password-env CERT_PASS

# Inspect a specific backend IP behind a load balancer, or every resolved IP
certinspect 10.0.0.5 --servername api.example.com
certinspect api.example.com --all-ips

# Pin a certificate SHA-256 fingerprint (exit 7 on mismatch)
certinspect example.com --pin AB:CD:EF:...

# Verify against an internal/private CA and show the full chain
certinspect internal.corp --cafile /etc/ssl/corp-ca.pem --chain
```

### STARTTLS, ALPN, policy & CT discovery

```bash
# STARTTLS (smtp=587, imap=143, pop3=110, ftp=21, postgres=5432, ldap=389, mysql=3306)
certinspect db.internal --starttls postgres
certinspect mysql.internal --starttls mysql
certinspect ldap.internal --starttls ldap
certinspect smtp.example.com --starttls smtp

# Offer ALPN protocols and inspect the negotiated protocol (e.g. h2)
certinspect example.com --alpn h2,http/1.1

# Enforce a hardening profile (exit 9 on policy violation)
certinspect example.com --profile strict

# Discover hostnames from Certificate Transparency (crt.sh) and audit issuers
certinspect --discover example.com --discover-only --expect-issuer "Let's Encrypt"
```

### Machine-readable output & scripting

```bash
certinspect example.com --json                    # versioned JSON (schema 2)
certinspect --input hosts.txt --csv > audit.csv   # spreadsheet export
certinspect --input hosts.txt --markdown          # Markdown summary table
certinspect --input hosts.txt --sarif             # SARIF for GitHub Code Scanning
certinspect example.com --field days_to_expire    # single-field TSV for shell scripts
```

Defaults can also live in `~/.config/certinspect/config.toml` (or `--config PATH`); CLI flags always override config values. Run `certinspect --help` or see the full [CLI Reference](https://github.com/mangrisano/certinspect/blob/main/docs/reference.md) for every flag and worked example.

## Monitoring

### Nagios / Icinga & Prometheus textfile

```bash
# Nagios/Icinga plugin output (exits 0=OK, 1=WARNING, 2=CRITICAL)
certinspect example.com expired.example.com --exporter nagios

# Prometheus textfile metrics (e.g. for node_exporter cron)
certinspect --input hosts.txt --concurrency 20 --exporter prometheus \
  > /var/lib/node_exporter/textfile/certinspect.prom
```

Emitted metrics per target:
- Always: `certinspect_up`, `certinspect_cert_expiry_days`, `certinspect_cert_not_after_timestamp_seconds`, `certinspect_cert_valid`, `certinspect_cert_info` (value `1`, carrying `subject`, `issuer`, `fingerprint_sha256`, `key_type`, `tls_version` labels).
- Conditional (only when the check ran): `certinspect_hostname_match`, `certinspect_chain_trusted`, `certinspect_chain_min_expiry_days`, `certinspect_cert_revoked`, `certinspect_policy_ok`.

### Standalone Prometheus exporter (`--serve-metrics`)

Run `certinspect` as a long-lived HTTP exporter without cron or `node_exporter`:

```bash
certinspect --inventory inventory.toml --concurrency 10 --serve-metrics 0.0.0.0:9117 --interval 300 --log-format json
```

Ready-to-use manifests are included in [`deploy/`](https://github.com/mangrisano/certinspect/tree/main/deploy) (Kubernetes `Deployment`/`Service`/`ServiceMonitor` using `ghcr.io/mangrisano/certinspect` and a hardened `systemd` unit).

- **Bind address**: `9117` or `:9117` binds `127.0.0.1` by default; pass `0.0.0.0:9117` explicitly in Docker/Kubernetes. IPv6 uses brackets (`[::1]:9117`).
- **Endpoints** (`GET` and `HEAD`): `/metrics` (with `gzip` when `Accept-Encoding: gzip` is sent), `/healthz` (liveness, `200`), `/readyz` (readiness: `503` until initial collection succeeds, then `200`), and `/`.
- **Background refresh & resilience**: refreshes every `--interval` seconds in the background so scrapes never block; transient refresh errors keep serving the last good snapshot while incrementing `certinspect_scrape_errors_total`.
- **Exporter meta-metrics**: `certinspect_scrape_duration_seconds`, `certinspect_last_success_timestamp_seconds`, `certinspect_scrape_errors_total`.
- **Zero-downtime reload**: send `SIGHUP` (`kill -HUP <pid>` or `systemctl reload`) to re-read `--input` and trigger an immediate refresh.

<details>
<summary>Kubernetes probes & PrometheusRule alert examples</summary>

```yaml
livenessProbe:
  httpGet: { path: /healthz, port: 9117 }
readinessProbe:
  httpGet: { path: /readyz, port: 9117 }
```

```yaml
groups:
  - name: certinspect
    rules:
      - alert: TLSCertificateExpiringSoon
        expr: |
          (certinspect_cert_expiry_days < 14)
          * on(target) group_left(issuer, fingerprint_sha256) certinspect_cert_info
        for: 15m
        labels: { severity: warning }
        annotations:
          summary: "TLS cert for {{ $labels.target }} expires in {{ $value }}d (issuer: {{ $labels.issuer }})"
      - alert: TLSIntermediateExpiringSoon
        expr: certinspect_chain_min_expiry_days < 30
        for: 15m
        labels: { severity: warning }
      - alert: TLSCertificateUntrustedOrRevoked
        expr: certinspect_chain_trusted == 0 or certinspect_cert_revoked == 1
        for: 5m
        labels: { severity: critical }
      - alert: CertinspectExporterStale
        expr: time() - certinspect_last_success_timestamp_seconds > 900
        for: 5m
        labels: { severity: warning }
```

</details>

## Exit codes

In batch mode or when a certificate has multiple issues, the **most severe** code wins:
`6` → `7` → `4` → `5` → `1` → `8` → `9` → `3` → `0`.
(`--exporter nagios` uses Nagios codes; `--exit-zero` always exits `0`.)

| Code | Meaning |
| ---- | ------- |
| `0`  | Valid certificate |
| `1`  | Runtime error (network, file, parse) |
| `2`  | Command-line usage error |
| `3`  | Expiring within `--days` (default 30) |
| `4`  | Expired, not yet valid, invalid dates, or within `--critical-days` |
| `5`  | Hostname mismatch |
| `6`  | Chain untrusted or certificate revoked |
| `7`  | Fingerprint mismatch (`--pin`) |
| `8`  | Expected SAN missing (`--expect-san`) |
| `9`  | Policy violation (`--profile` / policy flags) or unexpected CT issuer |

## Development

```bash
pytest
ruff check src tests
mypy src
```

## Changelog & License

- Release history: [CHANGELOG.md](CHANGELOG.md)
- Full per-flag reference & examples: [docs/reference.md](https://github.com/mangrisano/certinspect/blob/main/docs/reference.md)
- License: MIT — see [LICENSE](LICENSE)
