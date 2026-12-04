"""Tests for the formatter module: format_human and format_json."""

import csv
import io
import json

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from certinspect.formatter import (
    NAGIOS_CRITICAL,
    NAGIOS_OK,
    NAGIOS_UNKNOWN,
    NAGIOS_WARNING,
    format_csv,
    format_fields,
    format_human,
    format_json,
    format_nagios,
    format_prometheus,
    format_summary,
)
from certinspect.parser import analyze, load_certificate


def _info(cert_bytes):
    return analyze(load_certificate(cert_bytes))


def test_format_json_is_valid_json(der_cert):
    text = format_json(_info(der_cert))
    data = json.loads(text)
    assert data["subject"] == "CN=example.com"
    assert data["key_size"] == 2048


def test_format_json_serializes_dates_as_strings(der_cert):
    data = json.loads(format_json(_info(der_cert)))
    # datetime objects are rendered via default=str, i.e. as strings.
    assert isinstance(data["not_valid_before"], str)
    assert isinstance(data["not_valid_after"], str)


def test_format_json_san_is_list(der_cert):
    data = json.loads(format_json(_info(der_cert)))
    assert data["san"] == ["example.com", "www.example.com"]


def test_format_json_accepts_a_list_of_results(der_cert, make_cert):
    # Batch mode serializes a list of info dicts through the same helper.
    results = [_info(der_cert), _info(make_cert(san=["a.example.com"]))]
    data = json.loads(format_json(results))
    assert isinstance(data, list)
    assert len(data) == 2
    assert data[0]["subject"] == "CN=example.com"


def test_format_json_keeps_non_ascii_unescaped():
    # Non-ASCII characters are emitted as readable UTF-8 rather than \uXXXX
    # escapes, so downstream tools that don't decode \u still parse the output.
    text = format_json({"subject": "CN=Napol\u00e9on"})
    assert "Napol\u00e9on" in text
    assert "\\u" not in text


def test_format_human_valid_status(make_cert):
    text = format_human(_info(make_cert(days_valid=90)))
    assert "Status:" in text
    assert "VALID" in text
    assert "EXPIRED" not in text


def test_format_human_expired_status(make_cert):
    text = format_human(_info(make_cert(days_valid=-5, days_ago_start=365)))
    assert "EXPIRED" in text


def test_format_human_warning_when_expiring_soon(make_cert):
    text = format_human(_info(make_cert(days_valid=10)))
    assert "WARNING" in text


def test_format_human_no_warning_when_far_from_expiry(make_cert):
    text = format_human(_info(make_cert(days_valid=200)))
    assert "WARNING" not in text


def test_format_human_expected_san_ok(make_cert):
    info = _info(make_cert(san=["example.com"]))
    info["expected_san_missing"] = []
    text = format_human(info)
    assert "Expected SAN:" in text
    assert "ok" in text
    assert "does not cover" not in text


def test_format_human_expected_san_missing_warns(make_cert):
    info = _info(make_cert(san=["example.com"]))
    info["expected_san_missing"] = ["api.example.com"]
    text = format_human(info)
    assert "Expected SAN:" in text
    assert "MISSING" in text
    assert "WARNING: SAN does not cover 'api.example.com'" in text


def test_format_human_policy_ok(make_cert):
    info = _info(make_cert(san=["example.com"]))
    info["policy_violations"] = []
    text = format_human(info)
    assert "Policy:" in text
    assert "ok" in text
    assert "policy violation" not in text


def test_format_human_policy_fail_warns(make_cert):
    info = _info(make_cert(san=["example.com"]))
    info["policy_violations"] = ["total validity 400 days exceeds the 398-day maximum"]
    text = format_human(info)
    assert "Policy:" in text
    assert "FAIL" in text
    assert "WARNING: policy violation (total validity 400 days" in text


def test_format_human_lists_san(make_cert):
    text = format_human(_info(make_cert(san=["a.example.com", "b.example.com"])))
    assert "a.example.com" in text
    assert "b.example.com" in text


def test_format_human_handles_missing_san(make_cert):
    text = format_human(_info(make_cert(san=None)))
    assert "(none)" in text


def test_format_human_shows_fingerprint(der_cert):
    info = _info(der_cert)
    text = format_human(info)
    assert "Fingerprint:" in text
    assert info["fingerprint_sha256"] in text


def test_format_human_shows_ca_flag(make_cert):
    text = format_human(_info(make_cert(ca=True)))
    assert "CA:" in text
    assert "True" in text


def test_format_human_shows_self_signed(make_cert):
    text = format_human(_info(make_cert()))
    assert "Self-Signed:" in text


def test_format_human_shows_sct_none_without_transparency(make_cert):
    text = format_human(_info(make_cert()))
    assert "SCTs:" in text
    assert "no Certificate Transparency" in text


def test_format_human_shows_must_staple(make_cert):
    text = format_human(_info(make_cert(must_staple=True)))
    assert "Must-Staple:" in text
    assert "True" in text


def test_format_fields_single_field(make_cert):
    info = _info(make_cert(san=["example.com"]))
    text = format_fields([("example.com", info, 0)], ["key_size"])
    assert text == "2048"


def test_format_fields_multiple_are_tab_separated(make_cert):
    info = _info(make_cert(san=["example.com"]))
    text = format_fields([("example.com", info, 0)], ["target", "key_size"])
    assert text == "example.com\t2048"


def test_format_fields_list_is_comma_joined(make_cert):
    info = _info(make_cert(san=["a.example.com", "b.example.com"]))
    text = format_fields([("a.example.com", info, 0)], ["san"])
    assert text == "a.example.com,b.example.com"


def test_format_fields_missing_field_is_empty(make_cert):
    info = _info(make_cert(san=["example.com"]))
    text = format_fields([("example.com", info, 0)], ["nonexistent"])
    assert text == ""


def test_format_fields_one_line_per_target(make_cert):
    info = _info(make_cert(san=["example.com"]))
    text = format_fields([("a.com", info, 0), ("b.com", info, 0)], ["target"])
    assert text == "a.com\nb.com"


def test_format_human_warns_on_weak_key(make_cert):
    text = format_human(_info(make_cert(key_size=1024)))
    assert "WARNING" in text
    assert "key" in text.lower()


def test_format_human_shows_key_type(make_cert):
    assert "2048 bit (RSA)" in format_human(_info(make_cert()))


def test_format_human_eddsa_key_has_no_size(make_cert):
    key = ed25519.Ed25519PrivateKey.generate()
    assert "n/a (Ed25519)" in format_human(_info(make_cert(private_key=key)))


def test_format_human_no_weak_warning_for_strong_cert(make_cert):
    text = format_human(_info(make_cert(days_valid=200)))
    assert "weak" not in text.lower()


def test_format_human_status_expiring(make_cert):
    text = format_human(_info(make_cert(days_valid=10)), warn_days=30)
    assert "EXPIRING" in text


def test_format_human_warning_threshold_is_configurable(make_cert):
    text = format_human(_info(make_cert(days_valid=10)), warn_days=5)
    assert "WARNING" not in text
    assert "EXPIRING" not in text


def test_format_nagios_ok_for_valid_cert(make_cert):
    results = [("example.com", _info(make_cert(days_valid=200)), 0)]
    text, code = format_nagios(results)
    assert code == NAGIOS_OK
    assert text.startswith("OK: example.com")
    assert "| days=" in text


def test_format_nagios_warning_for_expiring(make_cert):
    results = [("example.com", _info(make_cert(days_valid=10)), 3)]
    text, code = format_nagios(results, warn_days=30)
    assert code == NAGIOS_WARNING
    assert "WARNING" in text


def test_format_nagios_critical_for_problem(make_cert):
    results = [("example.com", _info(make_cert(days_valid=-5, days_ago_start=365)), 4)]
    text, code = format_nagios(results)
    assert code == NAGIOS_CRITICAL
    assert "CRITICAL" in text


def test_format_nagios_reports_unreachable_as_critical(make_cert):
    results = [("good.example.com", _info(make_cert(days_valid=200)), 0)]
    errors = [("bad.example.com", "timed out")]
    text, code = format_nagios(results, errors)
    assert code == NAGIOS_CRITICAL
    assert "bad.example.com unreachable (timed out)" in text


def test_format_nagios_unknown_when_nothing_inspected():
    text, code = format_nagios([], [])
    assert code == NAGIOS_UNKNOWN
    assert "UNKNOWN" in text


def test_format_nagios_overall_is_worst_severity(make_cert):
    results = [
        ("a.example.com", _info(make_cert(days_valid=200)), 0),
        ("b.example.com", _info(make_cert(days_valid=10)), 3),
    ]
    _, code = format_nagios(results)
    assert code == NAGIOS_WARNING


@pytest.mark.parametrize(
    "critical_days, thresholds", [(7, ";30:;7:"), (None, ";30:;0:")]
)
def test_format_nagios_perfdata_alerts_below_the_thresholds(
    make_cert, critical_days, thresholds
):
    info = _info(make_cert(days_valid=200))
    text, _ = format_nagios(
        [("example.com", info, 0)], warn_days=30, critical_days=critical_days
    )
    assert text.endswith(f"| days={info['days_to_expire']}{thresholds}")


def _breaches(value: float, threshold: str) -> bool:
    """Monitoring Plugins range rule: "N" is 0..N, "N:" is N..inf; alert outside."""
    low, sep, high = threshold.partition(":")
    if not sep:
        low, high = "0", low
    return not (float(low or 0) <= value <= float(high or "inf"))


@pytest.mark.parametrize(
    "days_valid, critical_days",
    [(45, 7), (20, 7), (3, 7), (45, None), (-2, None)],
)
def test_format_nagios_perfdata_agrees_with_the_plugin_state(
    make_cert, days_valid, critical_days
):
    from certinspect.exit_codes import EXIT_BY_STATUS
    from certinspect.parser import certificate_status

    info = _info(make_cert(days_valid=days_valid, days_ago_start=30))
    info["status"] = certificate_status(info, 30, critical_days)
    code = EXIT_BY_STATUS[info["status"]]
    text, _ = format_nagios(
        [("example.com", info, code)], warn_days=30, critical_days=critical_days
    )
    label, perfdata = text.split(" | ")
    value, warn, crit = perfdata.removeprefix("days=").split(";")
    if _breaches(float(value), crit):
        graphed = "CRITICAL"
    elif _breaches(float(value), warn):
        graphed = "WARNING"
    else:
        graphed = "OK"
    assert label.startswith(f"{graphed}:")


def test_format_prometheus_exposes_metrics(make_cert):
    info = _info(make_cert(days_valid=42))
    info["tls_version"] = "TLSv1.3"
    results = [("example.com", info, 0)]
    text = format_prometheus(results)
    assert "# TYPE certinspect_cert_expiry_days gauge" in text
    assert "# TYPE certinspect_cert_not_after_timestamp_seconds gauge" in text
    assert "# TYPE certinspect_cert_info gauge" in text
    assert 'certinspect_up{target="example.com"} 1' in text
    assert 'certinspect_cert_valid{target="example.com"} 1' in text
    days = info["days_to_expire"]
    assert f'certinspect_cert_expiry_days{{target="example.com"}} {days}' in text
    ts = int(info["not_valid_after"].timestamp())
    assert (
        f'certinspect_cert_not_after_timestamp_seconds{{target="example.com"}} {ts}'
        in text
    )
    assert 'certinspect_cert_info{target="example.com",' in text
    assert f'fingerprint_sha256="{info["fingerprint_sha256"]}"' in text
    assert 'tls_version="TLSv1.3"} 1' in text


def test_format_prometheus_exposes_chain_min_expiry_days(make_cert):
    info = _info(make_cert(days_valid=42))
    info["chain_min_expiry_days"] = 12
    text = format_prometheus([("example.com", info, 0)])
    assert "# TYPE certinspect_chain_min_expiry_days gauge" in text
    assert 'certinspect_chain_min_expiry_days{target="example.com"} 12' in text


def test_format_prometheus_marks_expired_as_invalid(make_cert):
    results = [("example.com", _info(make_cert(days_valid=-5, days_ago_start=365)), 4)]
    text = format_prometheus(results)
    assert 'certinspect_cert_valid{target="example.com"} 0' in text


def test_format_prometheus_marks_unreachable_target_down():
    text = format_prometheus([], [("bad.example.com", "timed out")])
    assert 'certinspect_up{target="bad.example.com"} 0' in text


def test_format_prometheus_escapes_label(make_cert):
    results = [('weird"name', _info(make_cert(days_valid=42)), 0)]
    text = format_prometheus(results)
    assert 'certinspect_up{target="weird\\"name"} 1' in text


def test_format_prometheus_omits_conditional_gauges_by_default(make_cert):
    text = format_prometheus([("example.com", _info(make_cert(days_valid=42)), 0)])
    assert "certinspect_hostname_match" not in text
    assert "certinspect_chain_trusted" not in text
    assert "certinspect_cert_revoked" not in text
    assert "certinspect_policy_ok" not in text


def test_format_prometheus_exposes_hostname_match(make_cert):
    ok = _info(make_cert(san=["example.com"], days_valid=42))
    ok["hostname_match"] = True
    bad = _info(make_cert(san=["other.com"], days_valid=42))
    bad["hostname_match"] = False
    text = format_prometheus([("example.com", ok, 0), ("mismatch.com", bad, 5)])
    assert "# TYPE certinspect_hostname_match gauge" in text
    assert 'certinspect_hostname_match{target="example.com"} 1' in text
    assert 'certinspect_hostname_match{target="mismatch.com"} 0' in text


def test_format_prometheus_exposes_chain_trusted(make_cert):
    trusted = _info(make_cert(days_valid=42))
    trusted["chain_trusted"] = True
    untrusted = _info(make_cert(days_valid=42))
    untrusted["chain_trusted"] = False
    text = format_prometheus([("a.com", trusted, 0), ("b.com", untrusted, 6)])
    assert "# TYPE certinspect_chain_trusted gauge" in text
    assert 'certinspect_chain_trusted{target="a.com"} 1' in text
    assert 'certinspect_chain_trusted{target="b.com"} 0' in text


def test_format_prometheus_exposes_revoked_only_when_definitive(make_cert):
    good = _info(make_cert(days_valid=42))
    good["revocation_status"] = "GOOD"
    revoked = _info(make_cert(days_valid=42))
    revoked["revocation_status"] = "REVOKED"
    unknown = _info(make_cert(days_valid=42))
    unknown["revocation_status"] = "UNAVAILABLE"
    text = format_prometheus(
        [("a.com", good, 0), ("b.com", revoked, 6), ("c.com", unknown, 0)]
    )
    assert "# TYPE certinspect_cert_revoked gauge" in text
    assert 'certinspect_cert_revoked{target="a.com"} 0' in text
    assert 'certinspect_cert_revoked{target="b.com"} 1' in text
    # UNAVAILABLE/UNKNOWN must not produce a (misleading) series.
    assert 'certinspect_cert_revoked{target="c.com"}' not in text


def test_format_prometheus_exposes_policy_ok(make_cert):
    passed = _info(make_cert(days_valid=42))
    passed["policy_violations"] = []
    failed = _info(make_cert(days_valid=42))
    failed["policy_violations"] = [
        "total validity 400 days exceeds the 398-day maximum"
    ]
    text = format_prometheus([("a.com", passed, 0), ("b.com", failed, 9)])
    assert "# TYPE certinspect_policy_ok gauge" in text
    assert 'certinspect_policy_ok{target="a.com"} 1' in text
    assert 'certinspect_policy_ok{target="b.com"} 0' in text


def test_format_prometheus_output_parses_with_prometheus_client(make_cert):
    """The output is valid exposition format per the official parser."""
    parser = pytest.importorskip("prometheus_client.parser")

    info = _info(make_cert(san=["example.com"], days_valid=42))
    text = format_prometheus(
        [("example.com", info, 0)],
        [("down.example.com", "timed out")],
    )

    families = {f.name: f for f in parser.text_string_to_metric_families(text)}
    assert set(families) == {
        "certinspect_up",
        "certinspect_cert_expiry_days",
        "certinspect_cert_not_after_timestamp_seconds",
        "certinspect_cert_valid",
        "certinspect_cert_info",
    }

    up = {s.labels["target"]: s.value for s in families["certinspect_up"].samples}
    assert up == {"example.com": 1.0, "down.example.com": 0.0}

    expiry = families["certinspect_cert_expiry_days"].samples
    assert len(expiry) == 1
    assert expiry[0].labels == {"target": "example.com"}
    assert expiry[0].value == float(info["days_to_expire"])


def _parse_csv(text):
    return list(csv.DictReader(io.StringIO(text)))


def test_format_csv_has_header_and_one_row_per_target(make_cert):
    results = [
        ("a.example.com", _info(make_cert(san=["a.example.com"])), 0),
        ("b.example.com", _info(make_cert(san=["b.example.com"])), 0),
    ]
    rows = _parse_csv(format_csv(results))
    assert [r["target"] for r in rows] == ["a.example.com", "b.example.com"]


def test_format_csv_includes_expected_columns(make_cert):
    info = _info(make_cert(san=["example.com"], days_valid=200))
    rows = _parse_csv(format_csv([("example.com", info, 0)]))
    row = rows[0]
    assert row["status"] == "VALID"
    assert row["days_to_expire"] == str(info["days_to_expire"])
    assert row["common_name"] == "example.com"
    assert row["valid_until"] == str(info["not_valid_after"])


def test_format_csv_columns_have_no_embedded_commas(make_cert):
    # The lean columns must be comma-free so the file opens cleanly in a
    # spreadsheet without any quoting.
    info = _info(make_cert(san=["example.com"], days_valid=200))
    text = format_csv([("example.com", info, 0)])
    assert '"' not in text


def test_format_csv_issuer_is_common_name_only(make_cert):
    info = _info(make_cert(san=["example.com"], issuer_name="Example Root CA"))
    rows = _parse_csv(format_csv([("example.com", info, 0)]))
    assert rows[0]["issuer"] == "Example Root CA"


def test_format_csv_keeps_a_comma_inside_the_common_name(make_cert):
    info = _info(make_cert(common_name="ACME, Inc", san=["example.com"]))
    rows = _parse_csv(format_csv([("example.com", info, 0)]))
    assert rows[0]["common_name"] == "ACME, Inc"


def test_format_csv_issuer_cannot_be_spoofed_by_an_escaped_cn(make_cert):
    info = _info(make_cert(san=["example.com"]))
    # An Organization value that smuggles a fake "CN=" after an escaped comma.
    info["issuer"] = "O=x\\,CN=DigiCert Global G2,CN=Mallory Self-Signed"
    rows = _parse_csv(format_csv([("example.com", info, 0)]))
    assert rows[0]["issuer"] == "Mallory Self-Signed"


def test_format_csv_issuer_without_common_name_keeps_the_dn(make_cert):
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    info = _info(make_cert(san=["example.com"]))
    info["issuer"] = x509.Name(
        [
            x509.NameAttribute(NameOID.EMAIL_ADDRESS, "pki@example.com"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "No CN Here"),
        ]
    ).rfc4514_string()
    rows = _parse_csv(format_csv([("example.com", info, 0)]))
    assert rows[0]["issuer"] == info["issuer"]


def test_format_csv_custom_delimiter(make_cert):
    info = _info(make_cert(san=["example.com"], days_valid=200))
    text = format_csv([("example.com", info, 0)], delimiter=";")
    rows = list(csv.DictReader(io.StringIO(text), delimiter=";"))
    assert rows[0]["target"] == "example.com"
    assert rows[0]["status"] == "VALID"


def test_format_csv_status_reflects_expiry(make_cert):
    info = _info(make_cert(days_valid=10))
    rows = _parse_csv(format_csv([("example.com", info, 3)], warn_days=30))
    assert rows[0]["status"] == "EXPIRING"


def test_format_csv_empty_results_has_header_only(make_cert):
    text = format_csv([])
    rows = _parse_csv(text)
    assert rows == []
    assert text.splitlines()[0].startswith("target,")


def test_format_csv_empty_target_for_file_source(der_cert):
    rows = _parse_csv(format_csv([(None, _info(der_cert), 0)]))
    assert rows[0]["target"] == ""


def test_format_summary_counts_by_code(make_cert):
    info = _info(make_cert(san=["example.com"]))
    results = [
        ("a.com", info, 0),
        ("b.com", info, 0),
        ("c.com", info, 3),
        ("d.com", info, 4),
    ]
    line = format_summary(results)
    assert line == "summary: 2 valid · 1 expiring · 1 expired (4 targets)"


def test_format_summary_includes_errors_and_problem_codes(make_cert):
    info = _info(make_cert(san=["example.com"]))
    results = [("a.com", info, 0), ("b.com", info, 5)]
    line = format_summary(results, errors=[("x.com", "boom")])
    assert "1 mismatch" in line
    assert "1 error" in line
    assert line.endswith("(3 targets)")


def test_format_summary_counts_san_mismatch(make_cert):
    info = _info(make_cert(san=["example.com"]))
    # Exit code 8 (failed --expect-san) must be tallied, not raise KeyError.
    line = format_summary([("a.com", info, 0), ("b.com", info, 8)])
    assert "1 san-mismatch" in line
    assert line.endswith("(2 targets)")


def test_format_summary_counts_policy(make_cert):
    info = _info(make_cert(san=["example.com"]))
    # Exit code 9 (policy violation) must be tallied, not raise KeyError.
    line = format_summary([("a.com", info, 0), ("b.com", info, 9)])
    assert "1 policy" in line
    assert line.endswith("(2 targets)")


def test_format_summary_hides_zero_problem_categories(make_cert):
    info = _info(make_cert(san=["example.com"]))
    line = format_summary([("a.com", info, 0)])
    assert "mismatch" not in line
    assert "untrusted" not in line
    assert line == "summary: 1 valid · 0 expiring · 0 expired (1 target)"


def test_format_summary_splits_critical_from_expired(make_cert):
    soon = _info(make_cert(san=["soon.com"], days_valid=3))
    expired = _info(make_cert(san=["x.com"], days_valid=-5, days_ago_start=365))
    # Both carry exit code 4; critical_days separates them in the tally.
    results = [("soon.com", soon, 4), ("x.com", expired, 4)]
    line = format_summary(results, warn_days=30, critical_days=7)
    assert "1 critical" in line
    assert "1 expired" in line


def test_format_summary_shows_critical_zero_when_threshold_set(make_cert):
    info = _info(make_cert(san=["a.com"], days_valid=200))
    line = format_summary([("a.com", info, 0)], critical_days=7)
    assert "0 critical" in line


def test_format_summary_counts_not_yet_valid(make_cert):
    valid = _info(make_cert(san=["a.com"], days_valid=200))
    future = _info(make_cert(san=["b.com"], days_ago_start=-5, days_valid=90))
    # Exit code 4 with a NOT YET VALID status is tallied apart from 'expired'.
    line = format_summary([("a.com", valid, 0), ("b.com", future, 4)])
    assert "1 not-yet-valid" in line
    assert "1 expired" not in line


def test_format_prometheus_marks_not_yet_valid_as_invalid(make_cert):
    future = _info(
        make_cert(san=["future.example.com"], days_ago_start=-5, days_valid=90)
    )
    text = format_prometheus([("future.example.com", future, 4)])
    assert 'certinspect_cert_valid{target="future.example.com"} 0' in text


def test_format_csv_neutralizes_formula_injection(make_cert):
    info = _info(make_cert(common_name="=CMD|' /C calc'!A0"))
    rows = _parse_csv(format_csv([("example.com", info, 0)]))
    assert rows[0]["common_name"].startswith("'=")


def test_format_fields_and_nagios_sanitize_control_characters(make_cert):
    info = _info(make_cert(common_name="evil\tname\nline|perf=1"))
    tsv = format_fields([("example.com", info, 0)], ["target", "subject"])
    assert tsv.count("\n") == 0
    assert tsv.count("\t") == 1

    nagios_text, _ = format_nagios([(None, info, 0)], [("bad\n|host", "err\n|fake=1")])
    lines = nagios_text.splitlines()
    assert len(lines) == 2
    assert lines[0].count("|") == 1
    assert "|" not in lines[1]


def test_format_markdown_table_and_escaping(make_cert):
    from certinspect.formatter import format_markdown

    ok = _info(make_cert(san=["ok.example.com"], days_valid=90))
    bad = _info(
        make_cert(common_name="evil|name\nline", days_valid=-2, days_ago_start=90)
    )
    bad["hostname_match"] = False
    md = format_markdown(
        [("ok.example.com", ok, 0), ("bad.example.com", bad, 4)],
        [("down.example.com", "timed | out")],
    )
    rows = md.splitlines()
    assert rows[0].startswith("| Target | Status |")
    assert "| ok.example.com | VALID |" in rows[2]
    assert "| bad.example.com | EXPIRED |" in rows[3]
    assert "hostname mismatch" in rows[3]
    assert "| down.example.com | ERROR |" in rows[4]
    assert "timed \\| out" in rows[4]


def test_format_sarif_emits_valid_2_1_0_findings(make_cert):
    from certinspect.formatter import format_sarif

    valid = _info(make_cert(san=["ok.example.com"], days_valid=90))
    expired = _info(
        make_cert(san=["bad.example.com"], days_valid=-5, days_ago_start=90)
    )
    expired["hostname_match"] = False
    expired["policy_violations"] = ["TLS version TLSv1.1 is below the required TLSv1.2"]

    doc = json.loads(
        format_sarif(
            [("ok.example.com", valid, 0), ("bad.example.com", expired, 4)],
            [("down.example.com", "connection refused")],
            version="2.7.0",
        )
    )
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "certinspect"
    assert run["tool"]["driver"]["version"] == "2.7.0"
    rule_ids = {r["ruleId"] for r in run["results"]}
    assert {"CERT001", "CERT003", "CERT008", "CERT010"} <= rule_ids
    assert all(
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        != "ok.example.com"
        for r in run["results"]
    )
