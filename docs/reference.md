# certinspect — CLI Reference

Complete option reference and worked examples. For quick start, monitoring, and exit codes, see [README.md](../README.md).

## Options

| Option                                | Description                                                                                                                                                                                                                                                                    |
| ------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `target...`                           | One or more domains, URLs or `host:port` to inspect. Omit when using `--file`.                                                                                                                                                                                                 |
| `--config PATH`                       | Load default option values from a TOML file (keys use the argparse destination name); an explicit flag always overrides it. Auto-discovered at `~/.config/certinspect/config.toml` when omitted.                                                                               |
| `--file PATH`                         | Inspect a local certificate (PEM or DER) instead of a host. Use `-` to read from standard input. Repeatable to inspect several files in one run; cannot be combined with host targets.                                                                                         |
| `--port N`                            | TCP port to connect to (default: 443).                                                                                                                                                                                                                                         |
| `--timeout N`                         | Connection timeout in seconds (default: 5). Used for both connect and read unless the two below are set.                                                                                                                                                                       |
| `--connect-timeout N`                 | TCP connect timeout in seconds (default: `--timeout`).                                                                                                                                                                                                                         |
| `--read-timeout N`                    | Handshake/read timeout in seconds (default: `--timeout`).                                                                                                                                                                                                                      |
| `--retries N`                         | Retry transient connection failures (timeouts, refused/reset, DNS) this many times (default: 0).                                                                                                                                                                               |
| `--json`                              | Print the result as JSON instead of human-readable text.                                                                                                                                                                                                                       |
| `--csv`                               | Print the results as CSV (one row per target, with a header).                                                                                                                                                                                                                  |
| `--csv-delimiter SEP`                 | Field separator for `--csv` (default `,`). Use `;` for Numbers/Excel in locales that expect it.                                                                                                                                                                                |
| `--quiet`                             | Only print certificates that have a problem.                                                                                                                                                                                                                                   |
| `--schema {1,2}`                      | JSON schema version for `--json` (default `2`, the nested/versioned document). `--schema 1` is the legacy flat array.                                                                                                                                                          |
| `--verify`                            | Force chain verification (already the default). A verified handshake plus OCSP/CRL revocation for a host, or the bundle validated offline for `--file`.                                                                                                                        |
| `--no-verify`                         | Skip chain verification (and revocation for hosts); only inspect the certificate itself.                                                                                                                                                                                       |
| `--cafile PATH`                       | Verify the chain against this CA bundle (PEM) instead of the system trust store; for internal/private PKI. Incompatible with `--no-verify`.                                                                                                                                    |
| `--capath DIR`                        | Verify the chain against the hashed CA certificates in this directory (OpenSSL `c_rehash` layout). Incompatible with `--no-verify`; may be combined with `--cafile`.                                                                                                           |
| `--chain`                             | Show the certificate chain: presented by the server for a host, or every certificate in the bundle for `--file`.                                                                                                                                                               |
| `--client-cert PATH`                  | Present a client certificate (PEM) for mutual-TLS endpoints (host targets only). Use `--client-key` when the key is stored separately.                                                                                                                                         |
| `--client-key PATH`                   | Private key (PEM) for `--client-cert` when stored separately from the certificate.                                                                                                                                                                                             |
| `--proxy URL`                         | Tunnel the connection through an HTTP CONNECT proxy, e.g. `http://proxy:8080` or `http://user:pass@proxy:8080` (host targets only); OCSP/CRL/CA-Issuer/CT-log requests use it too. Without it, the environment proxy (`HTTPS_PROXY`, honouring `NO_PROXY`) is used, like curl. |
| `--no-proxy`                          | Force direct connections (OCSP/CRL requests included), ignoring any proxy set in the environment. Mutually exclusive with `--proxy`.                                                                                                                                           |
| `--pin SHA256`                        | Fail (exit 7) unless the SHA-256 fingerprint matches (colons/case ignored).                                                                                                                                                                                                    |
| `--servername NAME`                   | Override the SNI hostname sent in the handshake (hosts only); the hostname match is checked against `NAME`. For reaching a backend by IP behind a load balancer.                                                                                                               |
| `--expect-san NAME`                   | Assert the certificate's SAN covers `NAME` (wildcards honored); exit 8 if missing. Repeatable; works for host and `--file` targets.                                                                                                                                            |
| `--not-after-max N`                   | Fail (exit 9) when the total validity exceeds N days (use 398 for the CA/Browser Forum maximum). Opt-in; works for host and `--file` targets.                                                                                                                                  |
| `--cab-forum`                         | Fail (exit 9) when the total validity exceeds the CA/Browser Forum maximum in effect today (398 days now, then 200, 100 and 47 on 2026/2027/2029-03-15). Date-aware shorthand for `--not-after-max`; mutually exclusive with it.                                               |
| `--min-key-size N`                    | Fail (exit 9) when an RSA/DSA public key is smaller than N bits (e.g. 2048). EC/EdDSA keys are not size-checked. Opt-in.                                                                                                                                                       |
| `--fail-weak`                         | Turn the weak-crypto warnings (small key, SHA-1/MD5 signature) into a hard failure (exit 9) instead of a mere warning.                                                                                                                                                         |
| `--require-sct`                       | Fail (exit 9) when the certificate embeds no Signed Certificate Timestamps (Certificate Transparency). Checks embedded SCTs only, not those from the TLS handshake or OCSP. Opt-in.                                                                                            |
| `--require-must-staple`               | Fail (exit 9) when the certificate lacks the OCSP Must-Staple extension (RFC 7633 TLS Feature `status_request`). Opt-in.                                                                                                                                                       |
| `--require-revocation-check`          | Fail (exit 9) unless OCSP or CRL returns a definitive `GOOD` revocation verdict. Host targets only; incompatible with `--no-verify`. Opt-in.                                                                                                                                   |
| `--min-tls-version VER`               | Fail (exit 9) when the connection negotiates a TLS version older than `VER` (`TLSv1`, `TLSv1.1`, `TLSv1.2`, `TLSv1.3`). Host targets only; opt-in.                                                                                                                             |
| `--profile {lenient,standard,strict}` | Apply a named bundle of the opt-in policy checks in one go (exit 9 on violation). Intensity ladder, not an official standard; explicit flags override it. See [Policy profiles](#policy-profiles).                                                                             |
| `--input PATH`                        | Read extra targets from a file, one per line ('-' for stdin).                                                                                                                                                                                                                  |
| `--discover DOMAIN`                   | Discover hostnames from Certificate Transparency logs (crt.sh) for DOMAIN and inspect each one, surfacing forgotten or shadow certificates. Repeatable (queried concurrently per `--concurrency`); host targets only.                                                          |
| `--discover-only`                     | With `--discover`, list the CT inventory (expiry, issuer, hostnames, soonest expiry first, wildcards included) for the domain(s) without connecting, then exit. Good for a fast audit or spotting a certificate from an unexpected CA. Supports `--json`/`--csv`.              |
| `--expect-issuer SUBSTRING`           | With `--discover-only`, flag any certificate whose issuer matches none of these substrings (case-insensitive) and exit 9 — a Certificate Transparency mis-issuance check. Repeatable.                                                                                          |
| `--discover-timeout N`                | Timeout in seconds for the `--discover` crt.sh query (default: 30), separate from `--timeout` since a log search can be slower than a handshake.                                                                                                                               |
| `--days N`                            | Warn if the certificate expires within N days (default: 30).                                                                                                                                                                                                                   |
| `--critical-days N`                   | Escalate to CRITICAL (exit code 4) when the certificate expires within N days. Must be `<= --days`; feeds Nagios CRITICAL and the `--summary` `critical` count.                                                                                                                |
| `--max-days N`                        | Only show certificates expiring within N days (expired ones always shown; filters display only).                                                                                                                                                                               |
| `--sort host\|expiry`                 | Sort the output by host (alphabetical) or by soonest expiry (display only; does not affect exit code).                                                                                                                                                                         |
| `--summary`                           | Print a one-line tally (valid/expiring/expired/errors) to stderr; counts every target before filtering.                                                                                                                                                                        |
| `--field NAME`                        | Print only the given field(s), one tab-separated line per target (repeatable; `target` for the host). For scripting without a JSON tool.                                                                                                                                       |
| `--exit-zero`                         | Always exit 0, even on problems or fetch errors. Report-only mode for dashboards/CI that read the output, not the exit code.                                                                                                                                                   |
| `--export PATH`                       | Save the inspected certificate as a PEM file at PATH. Single target only.                                                                                                                                                                                                      |
| `--export-chain PATH`                 | Rebuild the chain of the `--file` certificate (missing issuers fetched via AIA) and save it as PEM. Add `--include-root` to include the root. Single `--file` only. |
| `--starttls {smtp,imap,pop3,ftp,postgres,ldap}` | Upgrade a plaintext connection to TLS before inspecting (standard port unless `--port` is given).                                                                                                                                                                    |
| `--alpn PROTO[,PROTO...]`             | Comma-separated ALPN protocols to offer during the TLS handshake (e.g. `h2,http/1.1`; host targets only).                                                                                                                                                                      |
| `--exporter {nagios,prometheus}`      | Emit machine-readable monitoring output (ignores `--quiet`).                                                                                                                                                                                                                   |
| `--concurrency N`                     | Inspect up to N hosts in parallel in batch mode (default: 1; order is preserved). Also governs `--discover`'s per-domain concurrency.                                                                                                                                          |
| `--state-file PATH`                   | Persist each host target's status across runs at PATH (JSON) and compare against the previous run. Host targets only.                                                                                                                                                          |
| `--only-changed`                      | Show only targets whose status differs from the previous `--state-file` run (a first-seen target counts as changed). Requires `--state-file`; display only.                                                                                                                    |
| `--print-completion {bash,zsh}`       | Print a shell completion script for bash or zsh to stdout, then exit. Generated from the parser, so it always matches the installed flags.                                                                                                                                     |
| `--version`                           | Print the version and exit.                                                                                                                                                                                                                                                    |

## Options in action

Worked examples with real output for every option. Long values (fingerprints,
issuer names) are trimmed with `...`; `$?` is the process exit code.

### `target` — inspect a host

```console
$ certinspect example.com
=== example.com ===
Subject:        CN=example.com
Status:         VALID

Issuer:         CN=Cloudflare TLS Issuing ECC CA 3,O=SSL Corporation,C=US
Valid from:     2026-05-31 21:39:12+00:00
Valid until:    2026-08-29 21:41:26+00:00
Days to expiry: 64
Total validity: 90 days

Serial number:  35428337808578903465180920265426569102
Signature:      ecdsa-with-SHA256
Key size:       256 bit (EC)
Fingerprint:    BE:AB:14:CF:39:67:8F:DA:0E:F1:60:6E:ED:B8:18:C2:...
CA:             False
Self-Signed:    False
TLS version:    TLSv1.3
Cipher:         TLS_AES_256_GCM_SHA384
Key usage:      digital_signature
Ext. key usage: serverAuth
Hostname match: True
Chain trusted:  True
Revocation:     GOOD

SAN:
  - example.com
  - *.example.com
```

Passing several hosts prints one `=== host ===` block per target (batch mode).
A target on a non-default port is labelled `host:port` (e.g.
`=== example.com:8443 ===`) there and in every other output, the
`--state-file` and the Prometheus `target` label, so several services on the
same host stay apart.

### `--file PATH` — inspect a local certificate

No live handshake, so there is no `=== host ===` header, no TLS version/cipher
and no hostname match.

```console
$ certinspect --file ./fetched.pem
Subject:        CN=example.com
Status:         VALID

Issuer:         CN=Cloudflare TLS Issuing ECC CA 3,O=SSL Corporation,C=US
Valid from:     2026-05-31 21:39:12+00:00
Valid until:    2026-08-29 21:41:26+00:00
...
```

When the file is a bundle carrying the whole chain (leaf, intermediates and
root — for example a PEM exported from a PKCS#12), `--verify` validates that
chain **offline** and `--chain` lists every certificate in it (see
[`--verify`](#--verify----cafile-path----capath-dir) and [`--chain`](#--chain)).

Repeat `--file` to inspect several local certificates in one run; each result
is then labelled with its path (like a host target's `=== host ===` header) so
you can tell them apart. `--file` cannot be combined with host targets.

```console
$ certinspect --file leaf.pem --file expired.pem --no-verify
=== leaf.pem ===
Subject:        CN=example.com
Status:         VALID
...

=== expired.pem ===
Subject:        CN=old.example.com
Status:         EXPIRED
...
```

### `--port N` / `--timeout N` — connection tuning

The report is identical to a plain inspection; only how/where certinspect
connects changes. Split the single `--timeout` into `--connect-timeout` and
`--read-timeout` to fail fast on dead hosts while still allowing a slow
handshake (requests-style), and add `--retries` to ride out transient network
blips instead of reporting a false failure. The read timeout bounds each whole
server reply (TLS handshake, each STARTTLS reply, the proxy `CONNECT` answer),
not a single read, so a server sending one byte at a time cannot stall a run;
OCSP/CRL/CA-Issuer downloads have an overall 60-second limit.

```console
$ certinspect example.com --connect-timeout 3 --read-timeout 10 --retries 2
=== example.com ===
Subject:        CN=example.com
Status:         VALID
...
```

### `--json`

The JSON output is a versioned document: an envelope with `schema_version`,
the producing `certinspect_version`, and a `results` array (one object per
target). Fields are grouped by domain, dates are ISO 8601 and the serial
number is a string to avoid precision loss. Since verification is on by
default, `chain` and `revocation` appear unless you pass `--no-verify`.

```console
$ certinspect example.com --json
{
  "schema_version": 2,
  "certinspect_version": "2.0.0",
  "results": [
    {
      "target": "example.com",
      "status": "VALID",
      "subject": "CN=example.com",
      "issuer": "CN=Cloudflare TLS Issuing ECC CA 3,O=SSL Corporation,C=US",
      "serial_number": "35428337808578903465180920265426569102",
      "fingerprint_sha256": "BE:AB:14:CF:39:67:8F:DA:...",
      "self_signed": false,
      "is_ca": false,
      "san": ["example.com", "*.example.com"],
      "key": {
        "type": "EC",
        "size": 256,
        "signature_algorithm": "ecdsa-with-SHA256",
        "usage": ["digital_signature"],
        "extended_usage": ["serverAuth"],
        "weak": []
      },
      "validity": {
        "not_before": "2026-05-31T21:39:12+00:00",
        "not_after": "2026-08-29T21:41:26+00:00",
        "days_to_expiry": 64,
        "total_days": 90
      },
      "sct_count": 2,
      "must_staple": false,
      "hostname_match": true,
      "connection": {"tls_version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384"},
      "chain": {"trusted": true, "error": null, "diagnosis": null, "warnings": []},
      "revocation": {"status": "GOOD", "detail": null}
    }
  ]
}
```

The `status` field mirrors the human report's `Status` line (`VALID`,
`EXPIRING`, `CRITICAL`, `EXPIRED`, `NOT YET VALID` or `INVALID DATES`) and
honors `--days` / `--critical-days`, so a JSON consumer gets the verdict
without re-deriving it from the dates.

`key.type` is the key family (`RSA`, `EC`, `DSA`, `Ed25519` or `Ed448`).
EdDSA keys have a fixed size, so for them `key.size` is `null` (`n/a` in the
text report).

Need the pre-2.0 flat array (no envelope, dates via `str()`, integer serial)?
Pass `--schema 1`:

```console
$ certinspect example.com --json --schema 1
[
  {
    "subject": "CN=example.com",
    "not_valid_before": "2026-05-31 21:39:12+00:00",
    "status": "VALID"
  }
]
```

### `--csv` / `--csv-delimiter SEP`

```console
$ certinspect example.com github.com --csv
target,common_name,status,days_to_expire,valid_from,valid_until,issuer,hostname_match
example.com,example.com,VALID,64,2026-05-31 21:39:12+00:00,2026-08-29 21:41:26+00:00,Cloudflare TLS Issuing ECC CA 3,True
github.com,github.com,VALID,37,2026-05-05 00:00:00+00:00,2026-08-02 23:59:59+00:00,Sectigo Public Server Authentication CA DV E36,True

$ certinspect example.com --csv --csv-delimiter ';'
target;common_name;status;days_to_expire;valid_from;valid_until;issuer;hostname_match
example.com;example.com;VALID;64;2026-05-31 21:39:12+00:00;2026-08-29 21:41:26+00:00;Cloudflare TLS Issuing ECC CA 3;True
```

### `--quiet`

Healthy certificates produce no output; only problem targets (and fetch
errors) are printed.

```console
$ certinspect example.com github.com --quiet
$ echo $?
0
```

### `--verify` / `--no-verify` (+ `--cafile PATH` / `--capath DIR`)

Verification is on by default: a plain inspection already reports `Chain
trusted` and `Revocation` (see [`target`](#target--inspect-a-host) above). Pass
`--no-verify` to skip it and inspect only the certificate itself — the two rows
disappear:

```console
$ certinspect example.com --no-verify
...
Hostname match: True

SAN:
  - example.com
  - *.example.com
```

Verify against a specific CA bundle instead of the system trust store (useful
behind an internal/private PKI):

```console
$ certinspect example.com --verify --cafile /path/to/ca-bundle.pem
...
Chain trusted:  True
Revocation:     GOOD
```

With `--file`, `--verify` validates the chain contained in the bundle
**offline** (no network): the leaf is checked against the system trust store —
or `--cafile`/`--capath` for an internal PKI — using the bundle's own
intermediates, exactly like `openssl verify`. Revocation is not queried offline.

```console
$ certinspect --file ./bundle.pem --verify
...
Chain trusted:  True
```

For a host, revocation is checked over OCSP first, falling back to the CRL. An
answer only counts when it is authentic: the OCSP response must be about this
certificate and signed by its issuer (or by a responder the issuer delegated
with the OCSP Signing EKU); the CRL must be signed by the issuer, name it and
cover this kind of certificate. The issuer itself, taken from the verified
chain or downloaded from the certificate's AIA URL, must have signed the leaf.
Anything else is reported as `UNAVAILABLE` — a browser-like soft-fail that
leaves the exit code alone; add
[`--require-revocation-check`](#--require-revocation-check) to make it fail.
The OCSP, CRL and issuer URLs come from the certificate, so certinspect
refuses to fetch loopback, link-local (cloud metadata) or other internal
addresses — also after an HTTP redirect — and caps each response at 16 MB.

### `--chain`

```console
$ certinspect example.com --chain
...
Certificate chain:
  [0] CN=example.com
      issuer:  CN=Cloudflare TLS Issuing ECC CA 3,O=SSL Corporation,C=US
      expires: 2026-08-29 21:41:26+00:00
      CA:      False
  [1] CN=Cloudflare TLS Issuing ECC CA 3,O=SSL Corporation,C=US
      issuer:  CN=SSL.com TLS Transit ECC CA R2,O=SSL Corporation,C=US
      expires: 2035-05-27 19:49:44+00:00
      CA:      True
  [2] CN=SSL.com TLS Transit ECC CA R2,O=SSL Corporation,C=US
      issuer:  CN=SSL.com TLS ECC Root CA 2022,O=SSL Corporation,C=US
      expires: 2037-10-17 17:02:22+00:00
      CA:      True
```

### `--pin SHA256`

```console
$ certinspect example.com --pin BE:AB:14:CF:39:67:8F:DA:...
...
Pin match:      True

$ certinspect example.com --pin AA:BB:CC
...
Pin match:      False
WARNING: fingerprint does not match the expected pin
$ echo $?
7
```

### `--servername NAME`

Reach a specific server by IP (or an internal DNS name) while presenting the
virtual host a load balancer routes on. The SNI hostname sent in the handshake
becomes `NAME`, and the hostname match is checked against it instead of the
connection target — handy for testing one node behind a round-robin DNS or an
ingress before it is publicly resolvable.

```console
$ certinspect 10.0.0.5 --servername api.example.com
=== 10.0.0.5 ===
Subject:        CN=api.example.com
Status:         VALID
...
Hostname match: True

SAN:
  - api.example.com
```

### `--client-cert PATH` / `--client-key PATH`

Present a client certificate so certinspect can complete the handshake with a
mutual-TLS (mTLS) endpoint — internal service meshes, API gateways or admin
ports that require client authentication. Point `--client-cert` at a PEM file;
add `--client-key` when the private key lives in a separate file.

```console
$ certinspect gateway.internal --client-cert ./client.pem --client-key ./client.key
=== gateway.internal ===
Subject:        CN=gateway.internal
Status:         VALID
...
```

### `--proxy URL` / `--no-proxy`

Tunnel the TLS connection through an HTTP `CONNECT` proxy, so a host reachable
only through a corporate/cloud egress proxy can still be inspected. Basic proxy
auth is supported via `user:pass@`. The OCSP, CRL, CA-Issuer and CT-log
(`--discover`) requests use the same proxy, so revocation still works where
only the proxy reaches the Internet. Their host names are still resolved
locally for the internal-address check.

Like curl, certinspect also uses the environment proxy automatically when
`--proxy` is not given: it reads `HTTPS_PROXY`/`HTTP_PROXY` (and the system
proxy on macOS/Windows) and honours `NO_PROXY`. Use `--no-proxy` to force
direct connections, for the OCSP/CRL requests too, regardless of the
environment.

```console
$ certinspect example.com --proxy http://proxy.corp:8080   # explicit
$ HTTPS_PROXY=http://proxy.corp:8080 certinspect example.com  # from the env
$ certinspect example.com --no-proxy                       # ignore the env proxy
```

### `--expect-san NAME`

Assert that the certificate's SAN covers one or more names, independently of
the host you connected to. A missing name adds a warning and yields exit code 8. The flag is repeatable and honors wildcards (`*.example.com` covers
`api.example.com`). IP-address SANs are covered too, so `--expect-san 10.0.0.5`
works for certificates issued to an IP. It also works with `--file`, so you can
gate a certificate before deploying it.

```console
$ certinspect example.com --expect-san www.example.com
...
Hostname match: True
Expected SAN:   ok

$ certinspect example.com --expect-san api.example.com
...
Expected SAN:   MISSING
WARNING: SAN does not cover 'api.example.com'
$ echo $?
8
```

### `--not-after-max N`

Enforce a maximum total validity: a certificate whose lifetime exceeds N days
fails with exit code 9. Use `398` to match the current CA/Browser Forum limit
for publicly trusted certificates. Opt-in — without the flag the validity is
only reported, never enforced. Works with `--file` too, so you can gate a
certificate before deploying it.

```console
$ certinspect example.com --not-after-max 398
...
Total validity: 501 days
...
Policy:         FAIL
WARNING: policy violation (total validity 501 days exceeds the 398-day maximum)
$ echo $?
9
```

### `--cab-forum`

Same enforcement as `--not-after-max`, but the limit tracks the CA/Browser
Forum schedule automatically based on today's date, so you never have to update
the number as the cap shortens. The maximum lifetime drops on fixed dates:

| In effect from | Maximum validity |
| -------------- | ---------------- |
| today          | 398 days         |
| 2026-03-15     | 200 days         |
| 2027-03-15     | 100 days         |
| 2029-03-15     | 47 days          |

Mutually exclusive with `--not-after-max`. Works with `--file` too.

```console
$ certinspect example.com --cab-forum
...
Total validity: 501 days
...
Policy:         FAIL
WARNING: policy violation (total validity 501 days exceeds the 200-day maximum)
$ echo $?
9
```

### `--min-key-size N`

Fail (exit code 9) when an RSA or DSA public key is smaller than N bits — e.g.
reject any RSA key below 2048 bit. EC and EdDSA keys are not compared against
N (their bit lengths are on a different scale: a 256-bit EC key is roughly as
strong as 3072-bit RSA); `--fail-weak` still flags an EC key below 256 bit.
Opt-in.

```console
$ certinspect example.com --min-key-size 2048
...
Key size:       1024 bit (RSA)
...
Policy:         FAIL
WARNING: policy violation (key size 1024 bit is below the 2048-bit minimum)
$ echo $?
9
```

### `--fail-weak`

Promote the weak-crypto warnings certinspect already emits (small key,
SHA-1/MD5 signature) to a hard failure with exit code 9, so a pipeline stops on
weak certificates instead of merely printing a warning.

```console
$ certinspect example.com --fail-weak
...
WARNING: Weak key (1024 bit)
Policy:         FAIL
WARNING: policy violation (Weak key (1024 bit))
$ echo $?
9
```

### `--require-sct`

Fail (exit code 9) when the certificate embeds no Signed Certificate
Timestamps. Publicly-trusted certificates must be logged in Certificate
Transparency logs and carry SCTs, or browsers such as Chrome distrust them.
Only the SCTs embedded in the certificate are checked, not those a server may
deliver over the TLS handshake or OCSP. The embedded SCT count is always shown
as the `SCTs` row.

```console
$ certinspect internal.example.com --require-sct
...
SCTs:           none (no Certificate Transparency)
Policy:         FAIL
WARNING: policy violation (no embedded Signed Certificate Timestamps (Certificate Transparency))
$ echo $?
9
```

### `--require-must-staple`

Fail (exit code 9) when the certificate lacks the OCSP Must-Staple extension
(RFC 7633). A Must-Staple certificate forces clients to reject the connection
unless the server presents a stapled OCSP response, closing the OCSP soft-fail
hole. Whether the extension is present is always shown as the `Must-Staple`
row.

```console
$ certinspect example.com --require-must-staple
...
Must-Staple:    False
Policy:         FAIL
WARNING: policy violation (missing OCSP Must-Staple extension)
$ echo $?
9
```

### `--require-revocation-check`

Fail (exit code 9) unless OCSP or CRL returns a definitive `GOOD` revocation
verdict. By default certinspect keeps browser-like soft-fail behavior: if
responders are unavailable, malformed, stale or do not know the certificate,
the revocation row is reported but the exit code is not changed. This option
turns that uncertainty into a policy failure for stricter CI or audit jobs.

```console
$ certinspect example.com --require-revocation-check
...
Revocation:     UNAVAILABLE
Policy:         FAIL
WARNING: policy violation (revocation check did not return GOOD (UNAVAILABLE: OCSP request failed))
$ echo $?
9
```

### `--min-tls-version VER`

Fail (exit code 9) when the TLS handshake negotiates a version older than
`VER`, so a pipeline can reject servers still speaking legacy TLS. Host targets
only, as it needs a live handshake. The negotiated version is always shown as
the `TLS version` row.

```console
$ certinspect legacy.example.com --min-tls-version TLSv1.2
...
TLS version:    TLSv1.1
Policy:         FAIL
WARNING: policy violation (TLS version TLSv1.1 is below the required TLSv1.2)
$ echo $?
9
```

### `--profile {lenient,standard,strict}`

A profile turns on a whole bundle of the opt-in policy checks with a single
flag, so a common hardening level is one option away instead of a long list of
flags. A violation of any bundled check fails with exit code 9, exactly as if
you had passed the flags yourself.

> **These names are an intensity ladder, not an official standard.** They are
> hand-picked presets chosen by this project, and passing one is **not** a
> compliance attestation (PCI DSS, Mozilla, NIST, ...). certinspect only sees
> the certificate and the TLS handshake, so a profile can never cover the parts
> of any standard that concern server configuration or the wider environment.
> The choices are _informed_ by widely used guidance — the CA/Browser Forum
> Baseline Requirements (validity cap), Certificate Transparency (SCTs), and
> the common "no early TLS / strong crypto" baseline echoed by PCI DSS and the
> Mozilla server-side TLS guidelines — but the exact mapping below is ours.

Each stricter tier is a superset of the one below it:

| Check (flag)                                  | `lenient` |     `standard`     |      `strict`      |
| --------------------------------------------- | :-------: | :----------------: | :----------------: |
| Minimum TLS version (`--min-tls-version`)     |  TLSv1.2  |      TLSv1.2       |    **TLSv1.3**     |
| Fail on weak crypto (`--fail-weak`)           |    yes    |        yes         |        yes         |
| Minimum key size (`--min-key-size`)           |     —     | 2048 bit (RSA/DSA) | 2048 bit (RSA/DSA) |
| Require CT SCTs (`--require-sct`)             |     —     |         —          |        yes         |
| CA/Browser Forum validity cap (`--cab-forum`) |     —     |         —          |        yes         |

Precedence and edge cases a sysadmin should know:

- **Explicit flags always win.** A profile only fills in options you left at
  their default, so `--profile strict --min-key-size 3072` keeps your 3072-bit
  floor.
- **`--file` targets skip the TLS-version check** (there is no live handshake
  to measure); every other bundled check still applies to a local certificate.
- **`strict` implies `--cab-forum`.** If you also pass an explicit
  `--not-after-max N`, your value takes precedence and the two stay mutually
  exclusive.
- **No profile is applied by default** — without `--profile` none of these
  checks run and the exit code is unaffected.

```console
$ certinspect example.com --profile standard
...
Key size:       1024 bit (RSA)
TLS version:    TLSv1.3
Policy:         FAIL
WARNING: policy violation (key size 1024 bit is below the 2048-bit minimum)
WARNING: policy violation (Weak key (1024 bit))
$ echo $?
9
```

### `--input PATH`

Read targets from a file (`#` comments allowed, `-` for stdin).

```console
$ cat hosts.txt
example.com
# a comment
github.com
$ certinspect --input hosts.txt --csv
target,common_name,status,days_to_expire,valid_from,valid_until,issuer,hostname_match
example.com,example.com,VALID,64,2026-05-31 21:39:12+00:00,2026-08-29 21:41:26+00:00,Cloudflare TLS Issuing ECC CA 3,True
github.com,github.com,VALID,37,2026-05-05 00:00:00+00:00,2026-08-02 23:59:59+00:00,Sectigo Public Server Authentication CA DV E36,True
```

### `--days N`

Tighten or relax the expiry warning window (`EXPIRING`, exit 3).

```console
$ certinspect example.com --days 90
...
Status:         EXPIRING
...
WARNING: certificate expires in 64 days
$ echo $?
3
```

### `--critical-days N`

Two-tier threshold; near-expiry escalates to `CRITICAL` (exit 4).

```console
$ certinspect example.com --days 90 --critical-days 70
...
Status:         CRITICAL
...
CRITICAL: certificate expires in 64 days
$ echo $?
4
```

### `--max-days N`

Show only certificates expiring within N days (display filter; the exit code
still reflects every target).

```console
$ certinspect example.com github.com --max-days 50 --csv
target,common_name,status,days_to_expire,valid_from,valid_until,issuer,hostname_match
github.com,github.com,VALID,37,2026-05-05 00:00:00+00:00,2026-08-02 23:59:59+00:00,Sectigo Public Server Authentication CA DV E36,True
```

### `--sort host|expiry`

Reorder the output (soonest expiry first shown here).

```console
$ certinspect example.com github.com --sort expiry --csv
target,common_name,status,days_to_expire,valid_from,valid_until,issuer,hostname_match
github.com,github.com,VALID,37,2026-05-05 00:00:00+00:00,2026-08-02 23:59:59+00:00,Sectigo Public Server Authentication CA DV E36,True
example.com,example.com,VALID,64,2026-05-31 21:39:12+00:00,2026-08-29 21:41:26+00:00,Cloudflare TLS Issuing ECC CA 3,True
```

### `--summary`

One-line tally on stderr, counting every target before filtering.

```console
$ certinspect example.com doesnotexist.invalid --summary --csv
error: doesnotexist.invalid: [Errno 8] nodename nor servname provided, or not known
target,common_name,status,days_to_expire,valid_from,valid_until,issuer,hostname_match
example.com,example.com,VALID,64,2026-05-31 21:39:12+00:00,2026-08-29 21:41:26+00:00,Cloudflare TLS Issuing ECC CA 3,True
summary: 1 valid · 0 expiring · 0 expired · 1 error (2 targets)
```

### `--field NAME`

Print only the fields you ask for, one tab-separated line per target, so you
can pull values straight into a script without a JSON tool. Repeat `--field`
for several columns; the pseudo-field `target` is the inspected host and list
fields (like `san`) are comma-joined. Any key of the `--json --schema 1`
output is a valid name (e.g. `issuer`, `key_type`, `key_size`,
`revocation_status`).

```console
$ certinspect example.com github.com --field target --field days_to_expire --field status
example.com	64	VALID
github.com	37	VALID

$ certinspect example.com --field days_to_expire
64
```

### `--exit-zero`

Run every check and print the report as usual, but always exit 0 — even for
expired certs or unreachable hosts. Useful when a dashboard or CI step reads
the output and you don't want the process to fail.

```console
$ certinspect expired.example.com --exit-zero
=== expired.example.com ===
Subject:        CN=expired.example.com
Status:         EXPIRED
...
$ echo $?
0
```

### `--export PATH`

Save the fetched certificate as PEM and still print the report. It takes a
single target; with several (hosts, `--file`s or a `--discover` result) the
command stops with a usage error rather than overwriting the same file.

```console
$ certinspect example.com --export ./fetched.pem
=== example.com ===
Subject:        CN=example.com
Status:         VALID
...
$ head -1 ./fetched.pem
-----BEGIN CERTIFICATE-----
```

### `--export-chain PATH`

Rebuild the chain of a certificate file that holds only the leaf (or a partial
bundle) and save it as PEM, leaf first. Missing issuers are downloaded from the
certificate's AIA "CA Issuers" URL and kept only if they really signed the
previous certificate. The self-signed root is left out (clients already trust
it); add `--include-root` to write it too. If an issuer cannot be found, the
chain built so far is still written and a warning goes to stderr. It takes a
single `--file`.

With verification on (the default), the chain that was just built is the one
verified, so `Chain trusted` and exit code 6 describe what you are saving
rather than the incomplete input file.

```console
$ certinspect --file ./cert.pem --export-chain ./fullchain.pem
...
Chain trusted:  True
$ grep -c BEGIN ./fullchain.pem
2
```

### `--starttls {smtp,imap,pop3,ftp}`

Upgrade a plaintext protocol to TLS before inspecting (the protocol's standard
port is used unless `--port` is given).

```console
$ certinspect smtp.gmail.com --starttls smtp
=== smtp.gmail.com ===
Subject:        CN=smtp.gmail.com
Status:         VALID

Issuer:         CN=WE2,O=Google Trust Services,C=US
Valid from:     2026-06-08 08:38:06+00:00
Valid until:    2026-08-31 08:38:05+00:00
Days to expiry: 65
...
```

### `--concurrency N`

Inspect hosts in parallel in batch mode; the output is identical to the
sequential run (order is preserved), only faster. The speedup grows with the
number of hosts and their latency. Measured here on a 20-host list (the normal
per-host report is sent to `/dev/null` to focus on wall-clock time):

```console
$ cat hosts.txt
example.com
github.com
pypi.org
wikipedia.org
cloudflare.com
mozilla.org
python.org
djangoproject.com
debian.org
archlinux.org
rust-lang.org
nodejs.org
gitlab.com
stackoverflow.com
reddit.com
apache.org
postgresql.org
docker.com
kubernetes.io
php.net

$ time certinspect --input hosts.txt >/dev/null            # sequential (default)
real 1.35

$ time certinspect --input hosts.txt --concurrency 20 >/dev/null
real 0.32
```

Same 20 certificates, ~4× faster. Without the redirect you still get the usual
`=== host ===` report for every target, in the original input order.

### `--exporter {nagios,prometheus}`

Machine-readable monitoring output (full examples in
[Monitoring](#monitoring)).

```console
$ certinspect example.com --exporter nagios
OK: example.com certificate VALID (64 days to expiry) | days=64;30:;0:
```

### `--version`

```console
$ certinspect --version
certinspect 1.0.1
```

### `--config PATH`

Set defaults for a repeated invocation instead of a long, repeated command
line. Keys use the argparse destination name (a flag's name with `-`
replaced by `_`, e.g. `not-after-max` → `not_after_max`); an explicit
command-line flag always overrides the config value.

```console
$ cat certinspect.toml
days = 14
verify = false

$ certinspect example.com --config certinspect.toml
# same as: certinspect example.com --days 14 --no-verify

$ certinspect example.com --config certinspect.toml --days 30
# --days 30 on the command line wins over the config's --days 14
```

Without `--config`, `~/.config/certinspect/config.toml` is loaded
automatically if it exists — handy for a machine-wide default (e.g. a house
`--profile` or `--cafile`) without wrapping the binary in a shell alias. A key
that is not a real option, or that collides with another inside the same
mutually exclusive group (e.g. setting both `json` and `csv`), is rejected at
startup rather than silently ignored.

A commented [`certinspect.example.toml`](certinspect.example.toml) ships in
the repository with the most commonly-set options — copy the ones you want.

### `--state-file PATH` / `--only-changed`

For a recurring job (cron, CI) where you only care when something _changes_ —
not being reminded every run that a certificate is still fine. `--state-file`
records each host's status in a small JSON file; `--only-changed` then limits
the report to targets whose status differs from the previous run (a target
seen for the first time counts as changed). The exit code still reflects
every target, `--only-changed` affects the display only.

```console
$ certinspect example.com other.com --state-file /var/lib/certinspect/state.json --only-changed
=== other.com ===
Status:         EXPIRING
...
# example.com is still VALID since the last run, so it is left out here.
```

The state file is always brought up to date, whether or not `--only-changed`
is given, so the next run has a fresh baseline to compare against. A target
that cannot be reached keeps its last known status, so a transient outage is
reported as an error on that run (exit code 1) but not as a change once the
host is back; a target removed from the list is dropped from the file.

### `--print-completion {bash,zsh}`

Generated straight from the argument parser, so it always matches the
installed version's flags.

```console
$ certinspect --print-completion bash | sudo tee /etc/bash_completion.d/certinspect
$ certinspect --print-completion zsh > "${fpath[1]}/_certinspect"
```

### Fetch error (`exit 1`)

An unreachable target prints an `error:` line to stderr and yields exit code 1;
in batch mode the other targets are still inspected.

```console
$ certinspect doesnotexist.invalid
error: doesnotexist.invalid: [Errno 8] nodename nor servname provided, or not known
$ echo $?
1
```

