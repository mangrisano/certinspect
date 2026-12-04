"""Present the analysis results to the user.

Take the dict produced by parser.analyze() and render it either as
human-readable text or as JSON. This module only PRESENTS data; all the
analysis logic lives in parser.py.
"""

import csv
import io
import json
from collections.abc import Sequence

from cryptography import x509

from certinspect.discover import DiscoveredCert
from certinspect.exit_codes import ExitCode, RevocationStatus, Status
from certinspect.models import CertificateInfo, InspectionResult
from certinspect.parser import certificate_status, common_name

LABEL_WIDTH = 16


def _status_of(
    info: CertificateInfo, warn_days: int, critical_days: int | None = None
) -> str:
    """Return the status set during inspection, or derive it for a bare analyze()."""
    return info.get("status") or certificate_status(info, warn_days, critical_days)


def format_human(
    info: CertificateInfo, warn_days: int = 30, critical_days: int | None = None
) -> str:
    """Return a human-readable text representation."""
    status = _status_of(info, warn_days, critical_days)
    sections = (
        _summary_lines(info, status),
        _extension_lines(info),
        _check_lines(info),
        _expiry_lines(info, status, warn_days),
        _san_lines(info),
        _chain_lines(info),
    )
    return "\n".join(line for section in sections for line in section)


def _row(label: str, value: object) -> str:
    return f"{label + ':':<{LABEL_WIDTH}}{value}"


def _summary_lines(info: CertificateInfo, status: str) -> list[str]:
    """Identity, validity dates and key facts, always present."""
    return [
        _row("Subject", info["subject"]),
        _row("Status", status),
        "",
        _row("Issuer", info["issuer"]),
        _row("Valid from", info["not_valid_before"]),
        _row("Valid until", info["not_valid_after"]),
        _row("Days to expiry", info["days_to_expire"]),
        _row("Total validity", f"{info['validity_days']} days"),
        "",
        _row("Serial number", info["serial_number"]),
        _row("Signature", info["signature_algorithm"]),
        _row("Key size", _key_size_text(info)),
        _row("Fingerprint", info["fingerprint_sha256"]),
        _row("CA", info["is_ca"]),
        _row("Self-Signed", info["self_signed"]),
    ]


def _extension_lines(info: CertificateInfo) -> list[str]:
    """Connection parameters, key usages, CT/Must-Staple and weak-crypto warnings."""
    lines = []
    if info.get("tls_version"):
        lines.append(_row("TLS version", info["tls_version"]))
    if info.get("cipher"):
        lines.append(_row("Cipher", info["cipher"]))
    if info.get("alpn"):
        lines.append(_row("ALPN", info["alpn"]))
    if "legacy_tls_accepted" in info:
        accepted = info["legacy_tls_accepted"]
        lines.append(
            _row("Legacy TLS", ", ".join(accepted) if accepted else "disabled")
        )
    if info["key_usage"]:
        lines.append(_row("Key usage", ", ".join(info["key_usage"])))
    if info["extended_key_usage"]:
        lines.append(_row("Ext. key usage", ", ".join(info["extended_key_usage"])))
    if "sct_count" in info:
        count = info["sct_count"]
        lines.append(
            _row("SCTs", count if count else "none (no Certificate Transparency)")
        )
    if "must_staple" in info:
        lines.append(_row("Must-Staple", info["must_staple"]))
    if info["weak"]:
        lines.append("")
        lines.extend(f"WARNING: {reason}" for reason in info["weak"])
    return lines


def _check_lines(info: CertificateInfo) -> list[str]:
    """The outcome of every check that ran: hostname, SAN, policy, chain, pin."""
    lines = []
    if info.get("hostname_match") is not None:
        lines.append(_row("Hostname match", info["hostname_match"]))

    if "expected_san_missing" in info:
        missing = info["expected_san_missing"]
        lines.append(_row("Expected SAN", "ok" if not missing else "MISSING"))
        lines.extend(f"WARNING: SAN does not cover '{name}'" for name in missing)

    if "policy_violations" in info:
        violations = info["policy_violations"]
        lines.append(_row("Policy", "ok" if not violations else "FAIL"))
        lines.extend(f"WARNING: policy violation ({reason})" for reason in violations)

    if "chain_trusted" in info:
        lines.append(_row("Chain trusted", info["chain_trusted"]))
        if not info["chain_trusted"] and info.get("chain_error"):
            lines.append(f"WARNING: chain not trusted ({info['chain_error']})")
        diagnosis = info.get("chain_diagnosis")
        if diagnosis:
            lines.append(_row("Chain diagnosis", diagnosis["code"]))
            lines.append(f"  -> {diagnosis['detail']}")

    lines.extend(f"WARNING: {warning}" for warning in info.get("chain_warnings", ()))

    if info.get("revocation_status"):
        lines.append(_row("Revocation", info["revocation_status"]))
        if info["revocation_status"] == RevocationStatus.REVOKED and info.get(
            "revocation_detail"
        ):
            lines.append(f"WARNING: certificate revoked ({info['revocation_detail']})")

    if "pin_match" in info:
        lines.append(_row("Pin match", info["pin_match"]))
        if not info["pin_match"]:
            lines.append("WARNING: fingerprint does not match the expected pin")
    return lines


def _expiry_lines(info: CertificateInfo, status: str, warn_days: int) -> list[str]:
    days = info["days_to_expire"]
    if status == Status.CRITICAL:
        return ["", f"CRITICAL: certificate expires in {days} days"]
    if status == Status.NOT_YET_VALID:
        return [
            "",
            f"WARNING: certificate is not valid until {info['not_valid_before']}",
        ]
    if 0 <= days < warn_days:
        return ["", f"WARNING: certificate expires in {days} days"]
    return []


def _san_lines(info: CertificateInfo) -> list[str]:
    san = info["san"]
    if not san:
        return ["", _row("SAN", "(none)")]
    return ["", "SAN:", *(f"  - {name}" for name in san)]


def _chain_lines(info: CertificateInfo) -> list[str]:
    """The presented chain, when --chain asked for it."""
    if not info.get("chain"):
        return []
    lines = ["", "Certificate chain:"]
    for i, link in enumerate(info["chain"]):
        lines.append(f"  [{i}] {link['subject']}")
        lines.append(f"      issuer:  {link['issuer']}")
        lines.append(f"      expires: {link['not_valid_after']}")
        lines.append(f"      CA:      {link['is_ca']}")
    return lines


def _key_size_text(info: CertificateInfo) -> str:
    """Render the key size with its type, e.g. '2048 bit (RSA)' or 'n/a (Ed25519)'."""
    size = info["key_size"]
    if size is None:
        return f"n/a ({info['key_type']})"
    return f"{size} bit ({info['key_type']})"


def format_json(data: dict | list) -> str:
    """Return an indented JSON representation of an analyzed result.

    Accepts either a single ``info`` dict or a list of them (batch mode);
    datetime and other non-JSON values are rendered via ``default=str``. This
    is the legacy schema (version 1): a flat array with no envelope.
    """
    return json.dumps(data, indent=2, default=str, ensure_ascii=False)


def _chain_certificate_v2(link: dict) -> dict:
    """Shape one chain-summary entry for the version-2 schema."""
    return {
        "subject": link["subject"],
        "issuer": link["issuer"],
        "not_after": link["not_valid_after"].isoformat(),
        "serial_number": str(link["serial_number"]),
        "is_ca": link["is_ca"],
    }


def _result_to_v2(target: str | None, info: CertificateInfo) -> dict:
    """Transform an analyzed ``info`` dict into a version-2 result object.

    Groups related fields (``validity``, ``key``, ``connection``, ``chain``,
    ``revocation``, ``policy``), renders dates as ISO 8601, stringifies the
    serial number to avoid precision loss, and adds the inspected ``target``.
    Optional sections appear only when the corresponding check ran.
    """
    result: dict = {
        "target": target,
        "status": info.get("status"),
        "subject": info["subject"],
        "issuer": info["issuer"],
        "serial_number": str(info["serial_number"]),
        "fingerprint_sha256": info["fingerprint_sha256"],
        "self_signed": info["self_signed"],
        "is_ca": info["is_ca"],
        "san": info["san"],
        "key": {
            "type": info["key_type"],
            "size": info["key_size"],
            "signature_algorithm": info["signature_algorithm"],
            "usage": info["key_usage"],
            "extended_usage": info["extended_key_usage"],
            "weak": info["weak"],
        },
        "validity": {
            "not_before": info["not_valid_before"].isoformat(),
            "not_after": info["not_valid_after"].isoformat(),
            "days_to_expiry": info["days_to_expire"],
            "total_days": info["validity_days"],
        },
        "sct_count": info.get("sct_count"),
        "must_staple": info.get("must_staple"),
        "hostname_match": info.get("hostname_match"),
    }
    if info.get("tls_version"):
        conn_section: dict = {
            "tls_version": info.get("tls_version"),
            "cipher": info.get("cipher"),
        }
        if info.get("alpn") is not None:
            conn_section["alpn"] = info["alpn"]
        if "legacy_tls_accepted" in info:
            conn_section["legacy_tls_accepted"] = info["legacy_tls_accepted"]
        result["connection"] = conn_section
    if "chain_trusted" in info or "chain" in info or "chain_warnings" in info:
        chain: dict = {}
        if "chain_trusted" in info:
            chain["trusted"] = info["chain_trusted"]
            chain["error"] = info.get("chain_error")
            chain["diagnosis"] = info.get("chain_diagnosis")
        chain["warnings"] = info.get("chain_warnings", [])
        if "chain" in info:
            chain["certificates"] = [_chain_certificate_v2(c) for c in info["chain"]]
        result["chain"] = chain
    if info.get("revocation_status"):
        result["revocation"] = {
            "status": info["revocation_status"],
            "detail": info.get("revocation_detail"),
        }
    if "policy_violations" in info:
        result["policy"] = {"violations": info["policy_violations"]}
    if "pin_match" in info:
        result["pin_match"] = info["pin_match"]
    if "expected_san_missing" in info:
        result["expected_san_missing"] = info["expected_san_missing"]
    return result


def format_json_v2(results: list[InspectionResult], *, version: str) -> str:
    """Return the version-2 JSON document for a batch of results.

    Wraps the per-target results in a versioned envelope
    (``{"schema_version": 2, "certinspect_version": ..., "results": [...]}``)
    so consumers can detect the schema and evolve safely.
    """
    document = {
        "schema_version": 2,
        "certinspect_version": version,
        "results": [_result_to_v2(target, info) for target, info, _ in results],
    }
    return json.dumps(document, indent=2, default=str, ensure_ascii=False)


def _sanitize_tsv(value: str) -> str:
    """Replace tabs and newlines so an untrusted field cannot split TSV columns/rows."""
    return value.replace("\t", " ").replace("\r", " ").replace("\n", " ")


def _sanitize_csv_cell(value: object) -> object:
    """Neutralize spreadsheet formula injection on string cells."""
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return f"'{value}"
    return value


def _sanitize_nagios(value: str) -> str:
    """Keep Nagios plugin text single-line and free of injected perfdata pipes."""
    return value.replace("\r", " ").replace("\n", " ").replace("|", " ")


def _field_value(target: str | None, info: CertificateInfo, name: str) -> str:
    """Render one selected field of a result as a single string.

    The pseudo-field 'target' exposes the inspected host. Missing or None
    values render as an empty string; lists are comma-joined.
    """
    value = (target or "") if name == "target" else info.get(name)
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return _sanitize_tsv(",".join(str(item) for item in value))
    return _sanitize_tsv(str(value))


def format_fields(results: list[InspectionResult], fields: list[str]) -> str:
    """Render selected fields, one tab-separated line per target.

    Each name in ``fields`` selects an ``info`` key (plus the pseudo-field
    'target'); unknown or absent fields render empty. Handy for scripting
    without piping ``--json`` through a JSON tool.
    """
    lines = [
        "\t".join(_field_value(target, info, name) for name in fields)
        for target, info, _ in results
    ]
    return "\n".join(lines)


# Columns emitted by format_csv, in order. The first element is the header
# label; the second pulls the value out of a (target, info, status) triple. The
# columns
# are deliberately lean (CN only, no full DN, serial or fingerprint) so the
# file opens cleanly in a spreadsheet; a name that itself contains a comma is
# quoted by the csv writer. The dropped fields remain available via --json.
_CSV_COLUMNS = (
    ("target", lambda target, info, status: target or ""),
    ("common_name", lambda target, info, status: _common_name(info["subject"])),
    ("status", lambda target, info, status: status),
    ("days_to_expire", lambda target, info, status: info["days_to_expire"]),
    ("valid_from", lambda target, info, status: info["not_valid_before"]),
    ("valid_until", lambda target, info, status: info["not_valid_after"]),
    ("issuer", lambda target, info, status: _common_name(info["issuer"])),
    ("hostname_match", lambda target, info, status: info.get("hostname_match")),
)


def _common_name(dn: str) -> str:
    """Return the CN from an RFC 4514 distinguished name, or the whole DN.

    The DN is parsed rather than split on commas: a value may contain an
    escaped comma, and even a fake ``CN=`` smuggled into another attribute.
    """
    try:
        return common_name(x509.Name.from_rfc4514_string(dn))
    except ValueError:
        return dn


def format_csv(
    results: list[InspectionResult],
    warn_days: int = 30,
    delimiter: str = ",",
    critical_days: int | None = None,
) -> str:
    """Render results as CSV with a header row, one line per target.

    Returns the whole CSV document (trailing newline included). The status
    column reuses certificate_status() so it matches the other output modes.
    ``delimiter`` selects the field separator (use ';' for spreadsheets in
    locales that expect it, e.g. Numbers/Excel in Italian).
    """
    buffer = io.StringIO()
    writer = csv.writer(buffer, delimiter=delimiter, lineterminator="\n")
    writer.writerow([label for label, _ in _CSV_COLUMNS])
    for target, info, _ in results:
        status = _status_of(info, warn_days, critical_days)
        writer.writerow(
            [
                _sanitize_csv_cell(getter(target, info, status))
                for _, getter in _CSV_COLUMNS
            ]
        )
    return buffer.getvalue()


def format_ct_inventory(
    rows: list[tuple[str, DiscoveredCert, bool]],
    *,
    as_json: bool = False,
    as_csv: bool = False,
    delimiter: str = ",",
    flag_issuer: bool = False,
) -> str:
    """Render the --discover-only inventory, trailing newline included.

    ``rows`` are ``(domain, cert, unexpected)``; ``flag_issuer`` (set with
    --expect-issuer) adds the unexpected-issuer mark to every format. Text is
    one tab-separated line per certificate (expiry, issuer, hostnames).
    """
    if as_json:
        payload = []
        for domain, cert, unexpected in rows:
            record: dict[str, str | list[str] | bool] = {
                "domain": domain,
                "hostnames": list(cert.hostnames),
                "issuer": cert.issuer,
                "not_before": cert.not_before,
                "not_after": cert.not_after,
            }
            if flag_issuer:
                record["unexpected_issuer"] = unexpected
            payload.append(record)
        return format_json(payload) + "\n"
    if as_csv:
        buffer = io.StringIO()
        writer = csv.writer(buffer, delimiter=delimiter, lineterminator="\n")
        header = ["domain", "hostnames", "issuer", "not_before", "not_after"]
        if flag_issuer:
            header.append("unexpected_issuer")
        writer.writerow(header)
        for domain, cert, unexpected in rows:
            fields: list[object] = [
                domain,
                " ".join(cert.hostnames),
                cert.issuer,
                cert.not_before,
                cert.not_after,
            ]
            if flag_issuer:
                fields.append("yes" if unexpected else "no")
            writer.writerow([_sanitize_csv_cell(field) for field in fields])
        return buffer.getvalue()
    lines = []
    for _, cert, unexpected in rows:
        issuer = _sanitize_tsv(cert.issuer)
        hosts = _sanitize_tsv(", ".join(cert.hostnames))
        not_after = _sanitize_tsv(cert.not_after)
        line = f"{not_after}\t{issuer}\t{hosts}"
        lines.append(f"{line}\tUNEXPECTED\n" if unexpected else f"{line}\n")
    return "".join(lines)


# Summary categories in display order. valid/expiring/expired are always
# shown; 'critical' appears when a --critical-days threshold is set; the
# problem categories appear only when their count is non-zero.
_SUMMARY_ORDER = (
    "valid",
    "expiring",
    "critical",
    "not-yet-valid",
    "expired",
    "mismatch",
    "untrusted",
    "pin-mismatch",
    "san-mismatch",
    "policy",
)
_SUMMARY_BY_CODE: dict[int, str] = {
    ExitCode.OK: "valid",
    ExitCode.EXPIRING: "expiring",
    ExitCode.HOSTNAME_MISMATCH: "mismatch",
    ExitCode.UNTRUSTED_OR_REVOKED: "untrusted",
    ExitCode.PIN_MISMATCH: "pin-mismatch",
    ExitCode.SAN_MISMATCH: "san-mismatch",
    ExitCode.POLICY: "policy",
}


def format_summary(
    results: list[InspectionResult],
    errors: Sequence[tuple[str | None, str]] = (),
    warn_days: int = 30,
    critical_days: int | None = None,
) -> str:
    """Return a one-line tally of the inspected targets.

    Counts come from each target's exit code, so the line reflects the worst
    state found per host (e.g. an expired cert counts as 'expired'). Exit
    code 4 is split by status into 'critical', 'not-yet-valid' or 'expired'.
    Failed fetches are counted separately as errors. valid/expiring/expired
    are always shown; the rest only when non-zero (plus 'critical' whenever a
    critical threshold is in effect).
    """
    counts: dict[str, int] = dict.fromkeys(_SUMMARY_ORDER, 0)
    for _, info, code in results:
        if code == ExitCode.INVALID:
            status = _status_of(info, warn_days, critical_days)
            if status == Status.CRITICAL:
                counts["critical"] += 1
            elif status == Status.NOT_YET_VALID:
                counts["not-yet-valid"] += 1
            else:
                counts["expired"] += 1
        else:
            counts[_SUMMARY_BY_CODE[code]] += 1

    always = {"valid", "expiring", "expired"}
    if critical_days is not None:
        always = always | {"critical"}
    parts = [
        f"{counts[name]} {name}"
        for name in _SUMMARY_ORDER
        if name in always or counts[name]
    ]
    n_err = len(errors)
    if n_err:
        parts.append(f"{n_err} error{'s' if n_err != 1 else ''}")
    total = len(results) + n_err
    return f"summary: {' · '.join(parts)} ({total} target{'s' if total != 1 else ''})"


# Nagios/Icinga plugin exit codes.
NAGIOS_OK = 0
NAGIOS_WARNING = 1
NAGIOS_CRITICAL = 2
NAGIOS_UNKNOWN = 3

_NAGIOS_LABELS = {
    NAGIOS_OK: "OK",
    NAGIOS_WARNING: "WARNING",
    NAGIOS_CRITICAL: "CRITICAL",
    NAGIOS_UNKNOWN: "UNKNOWN",
}


def _nagios_severity(code: int) -> int:
    """Map a certinspect exit code to a Nagios plugin severity.

    0 (VALID) maps to OK, 3 (EXPIRING) to WARNING; every other problem
    (expired, hostname mismatch, untrusted chain, revoked, pin mismatch)
    maps to CRITICAL.
    """
    if code == ExitCode.OK:
        return NAGIOS_OK
    if code == ExitCode.EXPIRING:
        return NAGIOS_WARNING
    return NAGIOS_CRITICAL


def format_nagios(
    results: list[InspectionResult],
    errors: Sequence[tuple[str | None, str]] = (),
    warn_days: int = 30,
    critical_days: int | None = None,
) -> tuple[str, int]:
    """Render results as Nagios/Icinga plugin output.

    Emits one line per target and returns ``(text, exit_code)`` where the
    exit code is the worst severity across all targets. Targets that could
    not be inspected (``errors``) are reported as CRITICAL.
    """
    lines = []
    worst = NAGIOS_OK

    for target, info, code in results:
        severity = _nagios_severity(code)
        worst = max(worst, severity)
        name = _sanitize_nagios(target or info["subject"])
        status = _status_of(info, warn_days, critical_days)
        days = info["days_to_expire"]
        # "N:" alerts below N; a bare "N" would alert above it (plugin range rules).
        critical = critical_days if critical_days is not None else 0
        perfdata = f"days={days};{warn_days}:;{critical}:"
        lines.append(
            f"{_NAGIOS_LABELS[severity]}: {name} certificate {status} "
            f"({days} days to expiry) | {perfdata}"
        )

    for target, message in errors:
        worst = max(worst, NAGIOS_CRITICAL)
        name = _sanitize_nagios(target or "target")
        clean_msg = _sanitize_nagios(message)
        lines.append(
            f"{_NAGIOS_LABELS[NAGIOS_CRITICAL]}: {name} unreachable ({clean_msg})"
        )

    if not lines:
        return f"{_NAGIOS_LABELS[NAGIOS_UNKNOWN]}: no targets inspected", NAGIOS_UNKNOWN
    return "\n".join(lines), worst


def _prometheus_label(value: str) -> str:
    """Escape a string for use as a Prometheus label value."""
    return (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
    )


def format_prometheus(
    results: list[InspectionResult],
    errors: Sequence[tuple[str | None, str]] = (),
    warn_days: int = 30,
) -> str:
    """Render results as Prometheus textfile-collector metrics.

    Exposes one ``certinspect_up`` series per target (1 when inspected, 0
    when unreachable) plus ``certinspect_cert_expiry_days``,
    ``certinspect_cert_not_after_timestamp_seconds``, ``certinspect_cert_valid``,
    and ``certinspect_cert_info`` for the targets that could be inspected.

    Conditional gauges are emitted only for the targets whose check actually
    ran, so a scrape never carries a misleading 0 for a check that was not
    requested: ``certinspect_hostname_match`` (host targets),
    ``certinspect_chain_min_expiry_days`` (when intermediate/root chain certs
    are available), and — when ``--verify`` is used — ``certinspect_chain_trusted``
    and ``certinspect_cert_revoked`` (the latter only when OCSP/CRL gave a
    definitive GOOD/REVOKED answer). ``certinspect_policy_ok`` is emitted only
    when policy checks were requested (1 when the target passed them, 0 when it
    violated at least one).
    """
    up, expiry, not_after, valid, cert_info = [], [], [], [], []
    hostname_match, chain_trusted, chain_min_expiry, revoked = [], [], [], []
    policy_ok = []

    for target, info, _ in results:
        label = _prometheus_label(target or info["subject"])
        days = info["days_to_expire"]
        not_after_ts = int(info["not_valid_after"].timestamp())
        is_valid = (
            0
            if _status_of(info, warn_days)
            in (Status.EXPIRED, Status.INVALID_DATES, Status.NOT_YET_VALID)
            else 1
        )
        up.append(f'certinspect_up{{target="{label}"}} 1')
        expiry.append(f'certinspect_cert_expiry_days{{target="{label}"}} {days}')
        not_after.append(
            f'certinspect_cert_not_after_timestamp_seconds{{target="{label}"}} {not_after_ts}'
        )
        valid.append(f'certinspect_cert_valid{{target="{label}"}} {is_valid}')
        cert_info.append(
            "certinspect_cert_info{"
            f'target="{label}",'
            f'subject="{_prometheus_label(info["subject"])}",'
            f'issuer="{_prometheus_label(info["issuer"])}",'
            f'fingerprint_sha256="{_prometheus_label(info["fingerprint_sha256"])}",'
            f'key_type="{_prometheus_label(info["key_type"])}",'
            f'tls_version="{_prometheus_label(info.get("tls_version") or "")}"'
            "} 1"
        )

        if info.get("hostname_match") is not None:
            hit = 1 if info["hostname_match"] else 0
            hostname_match.append(
                f'certinspect_hostname_match{{target="{label}"}} {hit}'
            )
        if "chain_trusted" in info:
            hit = 1 if info["chain_trusted"] else 0
            chain_trusted.append(f'certinspect_chain_trusted{{target="{label}"}} {hit}')
        if info.get("chain_min_expiry_days") is not None:
            chain_min_expiry.append(
                f'certinspect_chain_min_expiry_days{{target="{label}"}} '
                f"{info['chain_min_expiry_days']}"
            )
        if info.get("revocation_status") in (
            RevocationStatus.GOOD,
            RevocationStatus.REVOKED,
        ):
            hit = 1 if info["revocation_status"] == RevocationStatus.REVOKED else 0
            revoked.append(f'certinspect_cert_revoked{{target="{label}"}} {hit}')
        if "policy_violations" in info:
            hit = 0 if info["policy_violations"] else 1
            policy_ok.append(f'certinspect_policy_ok{{target="{label}"}} {hit}')

    for target, _ in errors:
        label = _prometheus_label(target or "")
        up.append(f'certinspect_up{{target="{label}"}} 0')

    lines = [
        "# HELP certinspect_up Whether the target could be inspected (1) or not (0).",
        "# TYPE certinspect_up gauge",
        *up,
        "# HELP certinspect_cert_expiry_days Days until the certificate expires.",
        "# TYPE certinspect_cert_expiry_days gauge",
        *expiry,
        "# HELP certinspect_cert_not_after_timestamp_seconds Unix timestamp when the certificate expires.",
        "# TYPE certinspect_cert_not_after_timestamp_seconds gauge",
        *not_after,
        "# HELP certinspect_cert_valid Whether the certificate is within its validity window (1) or not (0).",
        "# TYPE certinspect_cert_valid gauge",
        *valid,
        "# HELP certinspect_cert_info Static metadata about the inspected certificate (always 1).",
        "# TYPE certinspect_cert_info gauge",
        *cert_info,
    ]
    # The conditional gauges are appended only when at least one target
    # produced a value, so scrapes stay free of metrics for checks that were
    # never requested.
    if hostname_match:
        lines += [
            "# HELP certinspect_hostname_match Whether the hostname is covered by the certificate SAN (1) or not (0).",
            "# TYPE certinspect_hostname_match gauge",
            *hostname_match,
        ]
    if chain_trusted:
        lines += [
            "# HELP certinspect_chain_trusted Whether the certificate chain is trusted (1) or not (0).",
            "# TYPE certinspect_chain_trusted gauge",
            *chain_trusted,
        ]
    if chain_min_expiry:
        lines += [
            "# HELP certinspect_chain_min_expiry_days Minimum days to expiry among non-leaf certificates in the chain.",
            "# TYPE certinspect_chain_min_expiry_days gauge",
            *chain_min_expiry,
        ]
    if revoked:
        lines += [
            "# HELP certinspect_cert_revoked Whether the certificate is revoked (1) or not (0).",
            "# TYPE certinspect_cert_revoked gauge",
            *revoked,
        ]
    if policy_ok:
        lines += [
            "# HELP certinspect_policy_ok Whether the certificate passed the requested policy checks (1) or not (0).",
            "# TYPE certinspect_policy_ok gauge",
            *policy_ok,
        ]
    return "\n".join(lines)


def _sanitize_md(value: object) -> str:
    """Escape pipes and collapse newlines so a cell cannot break a Markdown table."""
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def _result_issues(info: CertificateInfo) -> list[str]:
    """Collect short human-readable issue descriptions for summary tables."""
    issues: list[str] = []
    if info.get("hostname_match") is False:
        issues.append("hostname mismatch")
    if info.get("chain_trusted") is False:
        err = info.get("chain_error")
        issues.append(f"untrusted chain ({err})" if err else "untrusted chain")
    if info.get("revocation_status") == RevocationStatus.REVOKED:
        issues.append("revoked")
    if info.get("pin_match") is False:
        issues.append("pin mismatch")
    missing_san = info.get("expected_san_missing") or []
    if missing_san:
        issues.append(f"missing SAN: {', '.join(missing_san)}")
    for violation in info.get("policy_violations") or []:
        issues.append(f"policy: {violation}")
    for weak in info.get("weak") or []:
        issues.append(weak)
    return issues


def format_markdown(
    results: list[InspectionResult],
    errors: Sequence[tuple[str | None, str]] = (),
    warn_days: int = 30,
    critical_days: int | None = None,
) -> str:
    """Render results as a GitHub-Flavored Markdown table."""
    lines = [
        "| Target | Status | Days | Valid Until | Issuer | Issues |",
        "| --- | --- | ---: | --- | --- | --- |",
    ]
    for target, info, _ in results:
        status = _status_of(info, warn_days, critical_days)
        label = _sanitize_md(target or _common_name(info["subject"]))
        issuer = _sanitize_md(_common_name(info["issuer"]))
        valid_until = info["not_valid_after"].strftime("%Y-%m-%d")
        issues = _sanitize_md("; ".join(_result_issues(info)) or "-")
        lines.append(
            f"| {label} | {_sanitize_md(status)} | {info['days_to_expire']} "
            f"| {valid_until} | {issuer} | {issues} |"
        )
    for target, message in errors:
        label = _sanitize_md(target or "target")
        lines.append(f"| {label} | ERROR | - | - | - | {_sanitize_md(message)} |")
    return "\n".join(lines)


_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

_SARIF_RULES: tuple[tuple[str, str, str], ...] = (
    ("CERT001", "CertificateInvalid", "Certificate is expired, critical, or not valid"),
    ("CERT002", "CertificateExpiring", "Certificate is approaching expiration"),
    ("CERT003", "HostnameMismatch", "Certificate SAN does not cover target hostname"),
    ("CERT004", "UntrustedChain", "Certificate chain is not trusted"),
    ("CERT005", "CertificateRevoked", "Certificate has been revoked"),
    ("CERT006", "PinMismatch", "Certificate fingerprint does not match expected pin"),
    ("CERT007", "SanMismatch", "Certificate is missing one or more expected SANs"),
    ("CERT008", "PolicyViolation", "Certificate violates an enabled policy rule"),
    ("CERT009", "WeakCryptography", "Certificate uses weak cryptographic parameters"),
    ("CERT010", "InspectionError", "Target could not be inspected"),
)


def _sarif_finding(rule_id: str, level: str, uri: str, message: str) -> dict:
    return {
        "ruleId": rule_id,
        "level": level,
        "message": {"text": message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                }
            }
        ],
    }


def format_sarif(
    results: list[InspectionResult],
    errors: Sequence[tuple[str | None, str]] = (),
    *,
    version: str,
    warn_days: int = 30,
    critical_days: int | None = None,
) -> str:
    """Render certificate findings as a SARIF 2.1.0 JSON document."""
    findings: list[dict] = []
    for target, info, _ in results:
        uri = target or _common_name(info["subject"])
        status = _status_of(info, warn_days, critical_days)
        days = info["days_to_expire"]
        if status in (
            Status.EXPIRED,
            Status.INVALID_DATES,
            Status.NOT_YET_VALID,
            Status.CRITICAL,
        ):
            findings.append(
                _sarif_finding(
                    "CERT001",
                    "error",
                    uri,
                    f"{uri}: certificate status is {status} ({days} days to expiry)",
                )
            )
        elif status == Status.EXPIRING:
            findings.append(
                _sarif_finding(
                    "CERT002",
                    "warning",
                    uri,
                    f"{uri}: certificate expires in {days} days",
                )
            )
        if info.get("hostname_match") is False:
            findings.append(
                _sarif_finding(
                    "CERT003", "error", uri, f"{uri}: hostname does not match SAN"
                )
            )
        if info.get("chain_trusted") is False:
            reason = info.get("chain_error") or "chain verification failed"
            findings.append(_sarif_finding("CERT004", "error", uri, f"{uri}: {reason}"))
        if info.get("revocation_status") == RevocationStatus.REVOKED:
            detail = info.get("revocation_detail") or "revoked"
            findings.append(_sarif_finding("CERT005", "error", uri, f"{uri}: {detail}"))
        if info.get("pin_match") is False:
            findings.append(
                _sarif_finding(
                    "CERT006",
                    "error",
                    uri,
                    f"{uri}: fingerprint does not match expected pin",
                )
            )
        for missing in info.get("expected_san_missing") or []:
            findings.append(
                _sarif_finding(
                    "CERT007",
                    "error",
                    uri,
                    f"{uri}: expected SAN {missing!r} is missing",
                )
            )
        for violation in info.get("policy_violations") or []:
            findings.append(
                _sarif_finding(
                    "CERT008", "error", uri, f"{uri}: policy violation: {violation}"
                )
            )
        for weak in info.get("weak") or []:
            findings.append(_sarif_finding("CERT009", "warning", uri, f"{uri}: {weak}"))

    for target, message in errors:
        uri = target or "target"
        findings.append(_sarif_finding("CERT010", "error", uri, f"{uri}: {message}"))

    document = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "certinspect",
                        "version": version,
                        "rules": [
                            {
                                "id": rule_id,
                                "name": name,
                                "shortDescription": {"text": desc},
                            }
                            for rule_id, name, desc in _SARIF_RULES
                        ],
                    }
                },
                "results": findings,
            }
        ],
    }
    return json.dumps(document, indent=2, ensure_ascii=False)
