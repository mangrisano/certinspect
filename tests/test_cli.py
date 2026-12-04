"""Tests for the cli module: build_parser and main."""

import json

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from certinspect.cli import _split_target, build_parser, main

# Connection info returned by the patched network fetch.
CONN = {"tls_version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384"}


def _const_fetch(cert_bytes):
    """Return a get_server_cert replacement yielding a fixed certificate."""
    return lambda host, port, timeout, starttls=None, servername=None: (
        cert_bytes,
        CONN,
    )


def test_build_parser_defaults():
    args = build_parser().parse_args(["example.com"])
    assert args.target == ["example.com"]
    assert args.port == 443
    assert args.file is None
    assert args.json is False


def test_build_parser_options():
    args = build_parser().parse_args(["--file", "cert.pem", "--port", "8443", "--json"])
    assert args.file == ["cert.pem"]
    assert args.port == 8443
    assert args.json is True
    assert args.target == []


def test_build_parser_file_repeatable():
    args = build_parser().parse_args(["--file", "a.pem", "--file", "b.pem"])
    assert args.file == ["a.pem", "b.pem"]


def test_main_print_completion_bash(monkeypatch, capsys):
    code = _run_main(monkeypatch, ["--print-completion", "bash"])
    out = capsys.readouterr().out
    assert code == 0
    assert "complete -F _certinspect_completion certinspect" in out
    assert "--state-file" in out


def test_main_print_completion_zsh(monkeypatch, capsys):
    code = _run_main(monkeypatch, ["--print-completion", "zsh"])
    out = capsys.readouterr().out
    assert code == 0
    assert "#compdef certinspect" in out
    assert "--state-file" in out


def test_main_print_completion_rejects_unknown_shell(monkeypatch, capsys):
    code = _run_main(monkeypatch, ["--print-completion", "fish"])
    assert code == 2


def test_build_parser_multiple_targets():
    args = build_parser().parse_args(["a.com", "b.com", "c.com"])
    assert args.target == ["a.com", "b.com", "c.com"]


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("example.com", ("example.com", 443)),
        ("https://example.com", ("example.com", 443)),
        ("https://example.com/", ("example.com", 443)),
        ("https://example.com/path?q=1", ("example.com", 443)),
        ("http://example.com:8443/x", ("example.com", 8443)),
        ("example.com:8443", ("example.com", 8443)),
    ],
)
def test_split_target(raw, expected):
    assert _split_target(raw, 443) == expected


def _run_main(monkeypatch, argv):
    """Run main() with the given argv and return the exit code."""
    monkeypatch.setattr("sys.argv", ["certinspect", *argv])
    with pytest.raises(SystemExit) as exc:
        main()
    code = exc.value.code
    return 0 if code is None else code


def test_main_separate_timeouts_passed_as_tuple(monkeypatch, make_cert):
    seen = {}

    def _fetch(host, port, timeout, **kwargs):
        seen["timeout"] = timeout
        return make_cert(san=["example.com"]), CONN

    monkeypatch.setattr("certinspect.cli.get_server_cert", _fetch)
    _run_main(
        monkeypatch,
        ["example.com", "--connect-timeout", "2", "--read-timeout", "8"],
    )
    assert seen["timeout"] == (2.0, 8.0)


def test_main_discover_inspects_found_hosts(monkeypatch, make_cert, capsys):
    monkeypatch.setattr(
        "certinspect.cli.discover_hostnames",
        lambda domain, timeout: ["a.example.com", "b.example.com"],
    )

    def _fetch(host, port, timeout, **kwargs):
        return make_cert(san=[host]), CONN

    monkeypatch.setattr("certinspect.cli.get_server_cert", _fetch)
    code = _run_main(monkeypatch, ["--discover", "example.com", "--no-verify"])
    out = capsys.readouterr()
    assert code == 0
    assert "=== a.example.com ===" in out.out
    assert "=== b.example.com ===" in out.out
    assert "discovered 2 hostname(s) for example.com" in out.err


def test_main_discover_multiple_domains_preserves_order(monkeypatch, make_cert, capsys):
    def _hostnames(domain, timeout):
        return [f"host.{domain}"]

    monkeypatch.setattr("certinspect.cli.discover_hostnames", _hostnames)

    def _fetch(host, port, timeout, **kwargs):
        return make_cert(san=[host]), CONN

    monkeypatch.setattr("certinspect.cli.get_server_cert", _fetch)
    code = _run_main(
        monkeypatch,
        [
            "--discover",
            "a.com",
            "--discover",
            "b.com",
            "--discover",
            "c.com",
            "--concurrency",
            "3",
            "--no-verify",
        ],
    )
    out = capsys.readouterr()
    assert code == 0
    positions = [
        out.out.index(f"=== host.{d} ===") for d in ("a.com", "b.com", "c.com")
    ]
    assert positions == sorted(positions)


def test_main_discover_one_domain_errors_still_exits_one(monkeypatch):
    def _hostnames(domain, timeout):
        if domain == "bad.com":
            raise ValueError("boom")
        return ["host.good.com"]

    monkeypatch.setattr("certinspect.cli.discover_hostnames", _hostnames)
    code = _run_main(monkeypatch, ["--discover", "good.com", "--discover", "bad.com"])
    assert code == 1


def test_main_discover_requires_a_result(monkeypatch):
    monkeypatch.setattr(
        "certinspect.cli.discover_hostnames", lambda domain, timeout: []
    )
    code = _run_main(monkeypatch, ["--discover", "example.com"])
    assert code == 2


def test_main_discover_only_multiple_domains_preserves_order(monkeypatch, capsys):
    from certinspect.discover import DiscoveredCert

    def _certs(domain, timeout):
        return [
            DiscoveredCert(
                hostnames=(f"host.{domain}",),
                issuer="CN=Test CA",
                not_before="2024-01-01T00:00:00",
                not_after="2024-04-01T00:00:00",
            )
        ]

    monkeypatch.setattr("certinspect.cli.discover_certificates", _certs)
    code = _run_main(
        monkeypatch,
        [
            "--discover",
            "a.com",
            "--discover",
            "b.com",
            "--discover-only",
            "--concurrency",
            "2",
        ],
    )
    out = capsys.readouterr().out
    assert code == 0
    positions = [out.index(f"host.{d}") for d in ("a.com", "b.com")]
    assert positions == sorted(positions)


def test_main_discover_only_lists_ct_inventory(monkeypatch, capsys):
    from certinspect.discover import DiscoveredCert

    monkeypatch.setattr(
        "certinspect.cli.discover_certificates",
        lambda domain, timeout: [
            DiscoveredCert(
                hostnames=("api.example.com",),
                issuer="CN=Test CA",
                not_before="2024-01-01T00:00:00",
                not_after="2024-04-01T00:00:00",
            )
        ],
    )

    def _never(*a, **k):
        raise AssertionError("discover-only must not open a connection")

    monkeypatch.setattr("certinspect.cli.get_server_cert", _never)
    code = _run_main(monkeypatch, ["--discover", "example.com", "--discover-only"])
    out = capsys.readouterr()
    assert code == 0
    assert "2024-04-01T00:00:00\tCN=Test CA\tapi.example.com" in out.out
    assert "discovered 1 certificate(s) for example.com" in out.err


def test_main_discover_only_requires_discover(monkeypatch):
    code = _run_main(monkeypatch, ["--discover-only"])
    assert code == 2


def test_issuer_is_expected_matches_case_insensitive_substring():
    from certinspect.cli import _issuer_is_expected

    assert _issuer_is_expected("C=US, O=Let's Encrypt, CN=R3", ["let's encrypt"])
    assert not _issuer_is_expected("CN=Some Other CA", ["let's encrypt"])


def _discover_only_certs(*issuers):
    from certinspect.discover import DiscoveredCert

    return [
        DiscoveredCert(
            hostnames=(f"h{i}.example.com",),
            issuer=issuer,
            not_before="2024-01-01T00:00:00",
            not_after=f"2024-0{i + 1}-01T00:00:00",
        )
        for i, issuer in enumerate(issuers)
    ]


def test_main_discover_only_json_emits_array(monkeypatch, capsys):
    monkeypatch.setattr(
        "certinspect.cli.discover_certificates",
        lambda domain, timeout: _discover_only_certs("CN=Test CA"),
    )
    code = _run_main(
        monkeypatch, ["--discover", "example.com", "--discover-only", "--json"]
    )
    out = capsys.readouterr()
    assert code == 0
    assert json.loads(out.out) == [
        {
            "domain": "example.com",
            "hostnames": ["h0.example.com"],
            "issuer": "CN=Test CA",
            "not_before": "2024-01-01T00:00:00",
            "not_after": "2024-01-01T00:00:00",
        }
    ]


def test_main_discover_only_expect_issuer_flags_unexpected(monkeypatch, capsys):
    monkeypatch.setattr(
        "certinspect.cli.discover_certificates",
        lambda domain, timeout: _discover_only_certs(
            "C=US, O=Let's Encrypt, CN=R3", "CN=Sketchy CA"
        ),
    )
    code = _run_main(
        monkeypatch,
        [
            "--discover",
            "example.com",
            "--discover-only",
            "--expect-issuer",
            "Let's Encrypt",
        ],
    )
    out = capsys.readouterr()
    assert code == 9
    assert "CN=Sketchy CA\th1.example.com\tUNEXPECTED" in out.out
    assert "1 certificate(s) from an unexpected issuer" in out.err


def test_main_discover_only_expect_issuer_all_match_exit_0(monkeypatch):
    monkeypatch.setattr(
        "certinspect.cli.discover_certificates",
        lambda domain, timeout: _discover_only_certs("C=US, O=Let's Encrypt, CN=R3"),
    )
    code = _run_main(
        monkeypatch,
        ["--discover", "x.com", "--discover-only", "--expect-issuer", "Let's Encrypt"],
    )
    assert code == 0


def test_main_expect_issuer_requires_discover_only(monkeypatch):
    code = _run_main(monkeypatch, ["--expect-issuer", "X", "--discover", "x.com"])
    assert code == 2


def test_main_discover_only_csv(monkeypatch, capsys):
    monkeypatch.setattr(
        "certinspect.cli.discover_certificates",
        lambda domain, timeout: _discover_only_certs("CN=Test CA"),
    )
    code = _run_main(
        monkeypatch, ["--discover", "example.com", "--discover-only", "--csv"]
    )
    out = capsys.readouterr()
    assert code == 0
    assert "domain,hostnames,issuer,not_before,not_after" in out.out
    assert "example.com,h0.example.com,CN=Test CA," in out.out


def test_main_discover_only_csv_marks_unexpected_issuer(monkeypatch, capsys):
    monkeypatch.setattr(
        "certinspect.cli.discover_certificates",
        lambda domain, timeout: _discover_only_certs("CN=Sketchy CA"),
    )
    code = _run_main(
        monkeypatch,
        [
            "--discover",
            "example.com",
            "--discover-only",
            "--csv",
            "--expect-issuer",
            "Let's Encrypt",
        ],
    )
    out = capsys.readouterr()
    assert code == 9
    assert "not_after,unexpected_issuer" in out.out
    assert out.out.rstrip().endswith(",yes")


def test_main_discover_only_uses_discover_timeout(monkeypatch):
    seen = {}

    def _fake(domain, timeout):
        seen["timeout"] = timeout
        return []

    monkeypatch.setattr("certinspect.cli.discover_certificates", _fake)
    _run_main(
        monkeypatch,
        ["--discover", "x.com", "--discover-only", "--discover-timeout", "12"],
    )
    assert seen["timeout"] == 12.0


def test_main_discover_timeout_defaults_to_30(monkeypatch):
    seen = {}

    def _fake(domain, timeout):
        seen["timeout"] = timeout
        return []

    monkeypatch.setattr("certinspect.cli.discover_certificates", _fake)
    _run_main(monkeypatch, ["--discover", "x.com", "--discover-only"])
    assert seen["timeout"] == 30.0


def test_main_retries_transient_failure(monkeypatch, make_cert):
    monkeypatch.setattr("certinspect.fetch._RETRY_BACKOFF_SECONDS", 0)
    calls = {"n": 0}

    def _fetch(host, port, timeout, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise ConnectionError("transient")
        return make_cert(san=["example.com"]), CONN

    monkeypatch.setattr("certinspect.cli.get_server_cert", _fetch)
    code = _run_main(monkeypatch, ["example.com", "--retries", "2"])
    assert code == 0
    assert calls["n"] == 2


def test_main_file_human_output(monkeypatch, capsys, tmp_path, make_cert):
    cert_path = tmp_path / "cert.der"
    cert_path.write_bytes(make_cert())

    code = _run_main(monkeypatch, ["--file", str(cert_path), "--no-verify"])

    out = capsys.readouterr().out
    assert code == 0
    assert "Subject:" in out
    assert "CN=example.com" in out


def test_main_file_json_output(monkeypatch, capsys, tmp_path, make_cert):
    cert_path = tmp_path / "cert.der"
    cert_path.write_bytes(make_cert())

    code = _run_main(monkeypatch, ["--file", str(cert_path), "--no-verify", "--json"])

    assert code == 0
    data = json.loads(capsys.readouterr().out)
    assert data["results"][0]["subject"] == "CN=example.com"


def test_apply_profile_fills_unset_policy_options():
    from certinspect.cli import _apply_profile

    args = build_parser().parse_args(["example.com", "--profile", "standard"])
    _apply_profile(args)
    assert args.min_key_size == 2048
    assert args.fail_weak is True
    assert args.min_tls_version == "TLSv1.2"


def test_apply_profile_explicit_flag_overrides():
    from certinspect.cli import _apply_profile

    args = build_parser().parse_args(
        ["example.com", "--profile", "standard", "--min-key-size", "3072"]
    )
    _apply_profile(args)
    assert args.min_key_size == 3072


def test_apply_profile_skips_tls_version_for_file():
    from certinspect.cli import _apply_profile

    args = build_parser().parse_args(["--file", "cert.pem", "--profile", "strict"])
    _apply_profile(args)
    # A local file has no live handshake, so the TLS-version check is dropped.
    assert args.min_tls_version is None
    assert args.require_sct is True
    assert args.cab_forum is True


def test_main_profile_standard_flags_weak_key(monkeypatch, tmp_path, make_cert):
    cert_path = tmp_path / "weak.der"
    cert_path.write_bytes(make_cert(key_size=1024))

    code = _run_main(
        monkeypatch,
        ["--file", str(cert_path), "--no-verify", "--profile", "standard"],
    )
    assert code == 9


def test_main_profile_lenient_passes_strong_cert(monkeypatch, tmp_path, make_cert):
    cert_path = tmp_path / "ok.der"
    cert_path.write_bytes(make_cert())

    code = _run_main(
        monkeypatch, ["--file", str(cert_path), "--no-verify", "--profile", "lenient"]
    )
    assert code == 0


def test_main_json_includes_status(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"], days_valid=90)),
    )
    _run_main(monkeypatch, ["example.com", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert data["results"][0]["status"] == "VALID"


def test_main_json_status_reflects_thresholds(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"], days_valid=5)),
    )
    # The stored status honors --critical-days like the rest of the report.
    _run_main(
        monkeypatch,
        ["example.com", "--days", "30", "--critical-days", "7", "--json"],
    )
    data = json.loads(capsys.readouterr().out)
    assert data["results"][0]["status"] == "CRITICAL"


def test_main_no_target_and_no_file_exits(monkeypatch, capsys):
    code = _run_main(monkeypatch, [])
    assert code == 2
    assert "no target" in capsys.readouterr().err.lower()


def test_main_missing_file_exits(monkeypatch, capsys, tmp_path):
    missing = tmp_path / "does_not_exist.pem"
    code = _run_main(monkeypatch, ["--file", str(missing)])
    assert code == 1
    assert "error" in capsys.readouterr().err.lower()


def test_main_invalid_certificate_file_exits(monkeypatch, capsys, tmp_path):
    bad = tmp_path / "bad.pem"
    bad.write_bytes(b"not a certificate")
    code = _run_main(monkeypatch, ["--file", str(bad)])
    assert code == 1


def test_main_exit_code_valid(monkeypatch, capsys, tmp_path, make_cert):
    cert_path = tmp_path / "cert.der"
    cert_path.write_bytes(make_cert(days_valid=90))
    code = _run_main(monkeypatch, ["--file", str(cert_path), "--no-verify"])
    assert code == 0


def test_main_exit_code_expiring(monkeypatch, capsys, tmp_path, make_cert):
    cert_path = tmp_path / "cert.der"
    cert_path.write_bytes(make_cert(days_valid=10))
    code = _run_main(
        monkeypatch, ["--file", str(cert_path), "--no-verify", "--days", "30"]
    )
    assert code == 3


def test_main_exit_code_expired(monkeypatch, capsys, tmp_path, make_cert):
    cert_path = tmp_path / "cert.der"
    cert_path.write_bytes(make_cert(days_valid=-5, days_ago_start=365))
    code = _run_main(monkeypatch, ["--file", str(cert_path), "--no-verify"])
    assert code == 4


def test_main_exit_code_not_yet_valid(monkeypatch, capsys, tmp_path, make_cert):
    cert_path = tmp_path / "cert.der"
    # Validity starts in the future: not usable yet -> exit code 4.
    cert_path.write_bytes(make_cert(days_ago_start=-5, days_valid=90))
    code = _run_main(monkeypatch, ["--file", str(cert_path), "--no-verify"])
    out = capsys.readouterr().out
    assert code == 4
    assert "NOT YET VALID" in out


def test_main_file_multiple_paths_labels_each(monkeypatch, capsys, tmp_path, make_cert):
    cert_a = tmp_path / "a.der"
    cert_a.write_bytes(make_cert(san=["a.example.com"]))
    cert_b = tmp_path / "b.der"
    cert_b.write_bytes(make_cert(san=["b.example.com"]))

    code = _run_main(
        monkeypatch,
        ["--file", str(cert_a), "--file", str(cert_b), "--no-verify"],
    )

    out = capsys.readouterr().out
    assert code == 0
    assert f"=== {cert_a} ===" in out
    assert f"=== {cert_b} ===" in out


def test_main_file_multiple_paths_one_error_continues(
    monkeypatch, capsys, tmp_path, make_cert
):
    good = tmp_path / "good.der"
    good.write_bytes(make_cert())
    missing = tmp_path / "missing.der"

    code = _run_main(
        monkeypatch,
        ["--file", str(good), "--file", str(missing), "--no-verify"],
    )

    err = capsys.readouterr().err
    assert code == 1
    assert str(missing) in err


def test_main_file_with_host_target_is_rejected(monkeypatch, capsys, tmp_path):
    cert_path = tmp_path / "cert.der"
    code = _run_main(monkeypatch, ["example.com", "--file", str(cert_path)])
    assert code == 2
    assert "cannot be combined" in capsys.readouterr().err.lower()


def test_main_file_two_stdin_is_rejected(monkeypatch, capsys):
    code = _run_main(monkeypatch, ["--file", "-", "--file", "-"])
    assert code == 2
    assert "standard input" in capsys.readouterr().err.lower()


def test_main_file_reads_stdin(monkeypatch, capsys, make_cert):
    import io
    import types

    cert_bytes = make_cert()
    monkeypatch.setattr(
        "sys.stdin", types.SimpleNamespace(buffer=io.BytesIO(cert_bytes))
    )
    code = _run_main(monkeypatch, ["--file", "-", "--no-verify"])
    out = capsys.readouterr().out
    assert code == 0
    assert "CN=example.com" in out


def _write_bundle(path, certs):
    from cryptography.hazmat.primitives import serialization

    path.write_bytes(
        b"".join(c.public_bytes(serialization.Encoding.PEM) for c in certs)
    )


def test_main_file_verify_trusts_bundled_chain(
    monkeypatch, capsys, tmp_path, make_chain
):
    leaf, intermediate, root = make_chain()
    bundle = tmp_path / "bundle.pem"
    _write_bundle(bundle, [leaf, intermediate, root])
    ca = tmp_path / "root.pem"
    _write_bundle(ca, [root])

    code = _run_main(
        monkeypatch,
        ["--file", str(bundle), "--verify", "--cafile", str(ca), "--json"],
    )

    assert code == 0
    data = json.loads(capsys.readouterr().out)
    assert data["results"][0]["chain"]["trusted"] is True


def test_main_file_verify_untrusted_chain_exits_six(
    monkeypatch, capsys, tmp_path, make_chain
):
    leaf, intermediate, root = make_chain()
    bundle = tmp_path / "bundle.pem"
    _write_bundle(bundle, [leaf, intermediate, root])

    # No --cafile: the private test root is not trusted by the system store.
    code = _run_main(monkeypatch, ["--file", str(bundle), "--verify", "--json"])

    assert code == 6
    data = json.loads(capsys.readouterr().out)
    assert data["results"][0]["chain"]["trusted"] is False
    assert data["results"][0]["chain"]["diagnosis"] is not None


def test_main_file_chain_lists_every_certificate(
    monkeypatch, capsys, tmp_path, make_chain
):
    leaf, intermediate, root = make_chain()
    bundle = tmp_path / "bundle.pem"
    _write_bundle(bundle, [leaf, intermediate, root])

    code = _run_main(
        monkeypatch, ["--file", str(bundle), "--no-verify", "--chain", "--json"]
    )

    assert code == 0
    data = json.loads(capsys.readouterr().out)
    assert len(data["results"][0]["chain"]["certificates"]) == 3


def test_main_hostname_match_exit_zero(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"])),
    )
    code = _run_main(monkeypatch, ["example.com"])
    assert code == 0
    assert "Hostname match:" in capsys.readouterr().out


def test_main_hostname_mismatch_exit_five(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"])),
    )
    code = _run_main(monkeypatch, ["other.com"])
    assert code == 5


def test_main_servername_overrides_sni(monkeypatch, capsys, make_cert):
    seen = {}

    def _fetch(host, port, timeout, starttls=None, servername=None):
        seen["host"], seen["servername"] = host, servername
        return make_cert(san=["backend.internal"]), CONN

    monkeypatch.setattr("certinspect.cli.get_server_cert", _fetch)
    code = _run_main(monkeypatch, ["10.0.0.5", "--servername", "backend.internal"])
    # The connection still targets the IP, but SNI carries the servername and
    # the hostname match is checked against it, so the cert matches.
    assert seen == {"host": "10.0.0.5", "servername": "backend.internal"}
    assert code == 0
    assert "Hostname match: True" in capsys.readouterr().out


def test_main_servername_mismatch_exit_five(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["backend.internal"])),
    )
    code = _run_main(monkeypatch, ["10.0.0.5", "--servername", "other.internal"])
    assert code == 5


def test_main_servername_with_file_errors(monkeypatch, capsys, tmp_path, make_cert):
    cert_path = tmp_path / "cert.der"
    cert_path.write_bytes(make_cert())
    code = _run_main(monkeypatch, ["--file", str(cert_path), "--servername", "x.com"])
    assert code == 2
    assert "servername" in capsys.readouterr().err.lower()


def test_main_expect_san_covered_exit_zero(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com", "www.example.com"])),
    )
    code = _run_main(monkeypatch, ["example.com", "--expect-san", "www.example.com"])
    assert code == 0
    assert "Expected SAN:" in capsys.readouterr().out


def test_main_expect_san_missing_exit_eight(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"])),
    )
    code = _run_main(monkeypatch, ["example.com", "--expect-san", "api.example.com"])
    out = capsys.readouterr().out
    assert code == 8
    assert "SAN does not cover 'api.example.com'" in out


def test_main_expect_san_multiple_one_missing(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com", "www.example.com"])),
    )
    code = _run_main(
        monkeypatch,
        [
            "example.com",
            "--expect-san",
            "www.example.com",
            "--expect-san",
            "api.example.com",
        ],
    )
    assert code == 8


def test_main_expect_san_wildcard(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["*.example.com"])),
    )
    code = _run_main(
        monkeypatch, ["api.example.com", "--expect-san", "web.example.com"]
    )
    assert code == 0


def test_main_expect_san_with_file(monkeypatch, capsys, tmp_path, make_cert):
    cert_path = tmp_path / "cert.der"
    cert_path.write_bytes(make_cert(san=["example.com"]))
    code = _run_main(
        monkeypatch,
        ["--file", str(cert_path), "--no-verify", "--expect-san", "other.com"],
    )
    assert code == 8


def test_main_expect_san_in_json(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"])),
    )
    _run_main(monkeypatch, ["example.com", "--expect-san", "api.example.com", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert data["results"][0]["expected_san_missing"] == ["api.example.com"]


def test_main_not_after_max_flags_long_validity(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"], days_valid=400)),
    )
    code = _run_main(monkeypatch, ["example.com", "--not-after-max", "398"])
    out = capsys.readouterr().out
    assert code == 9
    assert "Policy:" in out
    assert "exceeds the 398-day maximum" in out


def test_main_not_after_max_ok_within_limit(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"], days_valid=90)),
    )
    code = _run_main(monkeypatch, ["example.com", "--not-after-max", "398"])
    assert code == 0
    assert "Policy:         ok" in capsys.readouterr().out


def test_main_cab_forum_flags_long_validity(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        # 400 days exceeds every scheduled CA/Browser Forum cap (398/200/100/47),
        # so the check fails regardless of the date the test runs.
        _const_fetch(make_cert(san=["example.com"], days_valid=400)),
    )
    code = _run_main(monkeypatch, ["example.com", "--cab-forum"])
    out = capsys.readouterr().out
    assert code == 9
    assert "exceeds the" in out


def test_main_cab_forum_ok_within_limit(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        # 45 days is within every scheduled cap (strictest is 47) yet far enough
        # from expiry to stay VALID, so the check always passes.
        _const_fetch(make_cert(san=["example.com"], days_valid=45)),
    )
    code = _run_main(monkeypatch, ["example.com", "--cab-forum"])
    assert code == 0
    assert "Policy:         ok" in capsys.readouterr().out


def test_main_cab_forum_conflicts_with_not_after_max(monkeypatch, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"])),
    )
    # Mutually exclusive: argparse rejects the combination with exit code 2.
    code = _run_main(
        monkeypatch, ["example.com", "--cab-forum", "--not-after-max", "398"]
    )
    assert code == 2


def test_main_min_key_size_flags_small_key(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"], key_size=1024)),
    )
    code = _run_main(monkeypatch, ["example.com", "--min-key-size", "2048"])
    out = capsys.readouterr().out
    assert code == 9
    assert "below the 2048-bit minimum" in out


def test_main_inspects_eddsa_certificate(monkeypatch, capsys, make_cert):
    key = ed25519.Ed25519PrivateKey.generate()
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"], private_key=key)),
    )
    code = _run_main(monkeypatch, ["example.com", "--json"])
    result = json.loads(capsys.readouterr().out)["results"][0]
    assert code == 0
    assert result["key"]["type"] == "Ed25519"
    assert result["key"]["size"] is None


def test_main_standard_profile_accepts_ec_key(monkeypatch, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"], ec_curve=ec.SECP256R1())),
    )
    assert _run_main(monkeypatch, ["example.com", "--profile", "standard"]) == 0


def test_main_fail_weak_promotes_warning_to_failure(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"], key_size=1024)),
    )
    code = _run_main(monkeypatch, ["example.com", "--fail-weak"])
    out = capsys.readouterr().out
    assert code == 9
    assert "policy violation" in out


def test_main_weak_cert_without_fail_weak_still_exit_zero(
    monkeypatch, capsys, make_cert
):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"], key_size=1024)),
    )
    # Opt-in: without --fail-weak the weak key stays a warning, exit code 0.
    code = _run_main(monkeypatch, ["example.com"])
    assert code == 0


def test_main_require_sct_fails_without_scts(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"])),
    )
    # A freshly built certificate carries no embedded SCTs.
    code = _run_main(monkeypatch, ["example.com", "--require-sct"])
    out = capsys.readouterr().out
    assert code == 9
    assert "Certificate Transparency" in out


def test_main_require_sct_off_by_default(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"])),
    )
    code = _run_main(monkeypatch, ["example.com"])
    assert code == 0


def test_main_require_must_staple_fails_when_absent(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"])),
    )
    code = _run_main(monkeypatch, ["example.com", "--require-must-staple"])
    out = capsys.readouterr().out
    assert code == 9
    assert "Must-Staple" in out


def test_main_require_must_staple_passes_when_present(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"], must_staple=True)),
    )
    code = _run_main(monkeypatch, ["example.com", "--require-must-staple"])
    assert code == 0


def test_main_require_revocation_check_fails_when_unavailable(
    monkeypatch, capsys, make_cert
):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"])),
    )
    monkeypatch.setattr(
        "certinspect.cli.check_revocation",
        lambda cert, timeout, issuer=None: ("UNAVAILABLE", "OCSP request failed"),
    )
    code = _run_main(monkeypatch, ["example.com", "--require-revocation-check"])
    out = capsys.readouterr().out
    assert code == 9
    assert "revocation check did not return GOOD" in out


def test_main_require_revocation_check_passes_when_good(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"])),
    )
    monkeypatch.setattr(
        "certinspect.cli.check_revocation",
        lambda cert, timeout, issuer=None: ("GOOD", None),
    )
    code = _run_main(monkeypatch, ["example.com", "--require-revocation-check"])
    assert code == 0


def test_main_require_revocation_check_keeps_revoked_exit_six(
    monkeypatch, capsys, make_cert
):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"])),
    )
    monkeypatch.setattr(
        "certinspect.cli.check_revocation",
        lambda cert, timeout, issuer=None: ("REVOKED", "revoked"),
    )
    code = _run_main(monkeypatch, ["example.com", "--require-revocation-check"])
    out = capsys.readouterr().out
    assert code == 6
    assert "Policy:         FAIL" in out
    assert "certificate revoked" in out


def test_main_require_revocation_check_rejected_with_file(
    monkeypatch, capsys, tmp_path, make_cert
):
    cert_path = tmp_path / "cert.der"
    cert_path.write_bytes(make_cert())
    code = _run_main(
        monkeypatch, ["--file", str(cert_path), "--require-revocation-check"]
    )
    assert code == 2
    assert "host targets" in capsys.readouterr().err


def test_main_require_revocation_check_rejected_with_no_verify(monkeypatch, capsys):
    code = _run_main(
        monkeypatch, ["example.com", "--no-verify", "--require-revocation-check"]
    )
    assert code == 2
    assert "--no-verify" in capsys.readouterr().err


def _fetch_with_tls(cert_bytes, tls_version):
    """Return a get_server_cert replacement negotiating a given TLS version."""
    conn = {"tls_version": tls_version, "cipher": "TLS_AES_256_GCM_SHA384"}
    return lambda host, port, timeout, starttls=None, servername=None: (
        cert_bytes,
        conn,
    )


def test_main_min_tls_version_fails_when_below(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _fetch_with_tls(make_cert(san=["example.com"]), "TLSv1.1"),
    )
    code = _run_main(monkeypatch, ["example.com", "--min-tls-version", "TLSv1.2"])
    out = capsys.readouterr().out
    assert code == 9
    assert "TLS version TLSv1.1 is below" in out


def test_main_min_tls_version_passes_when_at_or_above(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _fetch_with_tls(make_cert(san=["example.com"]), "TLSv1.3"),
    )
    code = _run_main(monkeypatch, ["example.com", "--min-tls-version", "TLSv1.2"])
    assert code == 0


def test_main_min_tls_version_rejected_with_file(
    monkeypatch, capsys, tmp_path, make_cert
):
    cert_path = tmp_path / "cert.der"
    cert_path.write_bytes(make_cert())
    code = _run_main(
        monkeypatch, ["--file", str(cert_path), "--min-tls-version", "TLSv1.2"]
    )
    assert code == 2


def _recording_fetch(cert_bytes, recorded):
    """A get_server_cert double that records the keyword arguments it gets."""

    def _fetch(host, port, timeout, **kwargs):
        recorded.update(kwargs)
        return cert_bytes, CONN

    return _fetch


def test_main_forwards_client_cert(monkeypatch, capsys, tmp_path, make_cert):
    recorded: dict = {}
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _recording_fetch(make_cert(san=["example.com"]), recorded),
    )
    cert = tmp_path / "client.pem"
    cert.write_text("dummy")
    key = tmp_path / "client.key"
    key.write_text("dummy")
    _run_main(
        monkeypatch,
        ["example.com", "--client-cert", str(cert), "--client-key", str(key)],
    )
    assert recorded.get("client_cert") == str(cert)
    assert recorded.get("client_key") == str(key)


def test_main_forwards_proxy(monkeypatch, capsys, make_cert):
    recorded: dict = {}
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _recording_fetch(make_cert(san=["example.com"]), recorded),
    )
    _run_main(monkeypatch, ["example.com", "--proxy", "http://proxy:8080"])
    assert recorded.get("proxy") == "http://proxy:8080"


def test_main_forwards_no_proxy(monkeypatch, capsys, make_cert):
    recorded: dict = {}
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _recording_fetch(make_cert(san=["example.com"]), recorded),
    )
    _run_main(monkeypatch, ["example.com", "--no-proxy"])
    assert recorded.get("no_proxy") is True


@pytest.mark.parametrize(
    "flags, expected",
    [
        (["--proxy", "http://proxy:8080"], ("http://proxy:8080", False)),
        (["--no-proxy"], (None, True)),
        ([], (None, False)),
    ],
)
def test_main_applies_the_proxy_choice_to_http_fetches(
    monkeypatch, make_cert, flags, expected
):
    """OCSP/CRL/CA-Issuer/CT-log requests follow --proxy/--no-proxy too."""
    calls = []
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _recording_fetch(make_cert(san=["example.com"]), {}),
    )
    monkeypatch.setattr(
        "certinspect.cli.httpfetch.use_proxy",
        lambda proxy, no_proxy=False: calls.append((proxy, no_proxy)),
    )
    _run_main(monkeypatch, ["example.com", *flags])
    assert calls == [expected]


def test_main_proxy_and_no_proxy_conflict(monkeypatch, capsys):
    code = _run_main(
        monkeypatch, ["example.com", "--proxy", "http://p:8080", "--no-proxy"]
    )
    assert code == 2
    assert "mutually exclusive" in capsys.readouterr().err


def test_main_client_cert_rejected_with_file(monkeypatch, capsys, tmp_path, make_cert):
    cert_path = tmp_path / "cert.der"
    cert_path.write_bytes(make_cert())
    client = tmp_path / "client.pem"
    client.write_text("dummy")
    code = _run_main(
        monkeypatch, ["--file", str(cert_path), "--client-cert", str(client)]
    )
    assert code == 2
    assert "host targets" in capsys.readouterr().err


def test_main_client_key_requires_client_cert(monkeypatch, capsys, tmp_path):
    key = tmp_path / "client.key"
    key.write_text("dummy")
    code = _run_main(monkeypatch, ["example.com", "--client-key", str(key)])
    assert code == 2
    assert "--client-cert" in capsys.readouterr().err


def test_main_proxy_rejected_with_file(monkeypatch, capsys, tmp_path, make_cert):
    cert_path = tmp_path / "cert.der"
    cert_path.write_bytes(make_cert())
    code = _run_main(
        monkeypatch, ["--file", str(cert_path), "--proxy", "http://proxy:8080"]
    )
    assert code == 2
    assert "host targets" in capsys.readouterr().err


def test_main_policy_with_file(monkeypatch, capsys, tmp_path, make_cert):
    cert_path = tmp_path / "cert.der"
    cert_path.write_bytes(make_cert(san=["example.com"], days_valid=400))
    argv = ["--file", str(cert_path), "--no-verify", "--not-after-max", "398"]
    code = _run_main(monkeypatch, argv)
    assert code == 9


def test_main_policy_violations_in_json(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"], key_size=1024)),
    )
    _run_main(monkeypatch, ["example.com", "--min-key-size", "2048", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert len(data["results"][0]["policy"]["violations"]) == 1


def test_main_require_revocation_check_violation_in_json(
    monkeypatch, capsys, make_cert
):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"])),
    )
    monkeypatch.setattr(
        "certinspect.cli.check_revocation",
        lambda cert, timeout, issuer=None: ("UNKNOWN", "responder does not know it"),
    )
    _run_main(monkeypatch, ["example.com", "--require-revocation-check", "--json"])
    data = json.loads(capsys.readouterr().out)
    violations = data["results"][0]["policy"]["violations"]
    assert violations == [
        "revocation check did not return GOOD (UNKNOWN: responder does not know it)"
    ]


def test_main_field_prints_selected_value(monkeypatch, capsys, tmp_path, make_cert):
    cert_path = tmp_path / "cert.der"
    cert_path.write_bytes(make_cert(san=["example.com"], key_size=2048))
    code = _run_main(
        monkeypatch, ["--file", str(cert_path), "--no-verify", "--field", "key_size"]
    )
    out = capsys.readouterr().out
    assert code == 0
    assert out.strip() == "2048"


def test_main_field_multiple_are_tab_separated(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"], key_size=2048)),
    )
    _run_main(
        monkeypatch,
        ["example.com", "--field", "target", "--field", "key_size"],
    )
    assert capsys.readouterr().out.strip() == "example.com\t2048"


def test_main_field_conflicts_with_json(monkeypatch, capsys, tmp_path, make_cert):
    cert_path = tmp_path / "cert.der"
    cert_path.write_bytes(make_cert())
    code = _run_main(
        monkeypatch, ["--file", str(cert_path), "--field", "key_size", "--json"]
    )
    assert code == 2


def test_main_exit_zero_masks_problem_code(monkeypatch, capsys, tmp_path, make_cert):
    cert_path = tmp_path / "cert.der"
    cert_path.write_bytes(make_cert(days_valid=-5, days_ago_start=365))
    # Expired cert would exit 4, but --exit-zero forces 0.
    code = _run_main(monkeypatch, ["--file", str(cert_path), "--exit-zero"])
    assert code == 0


def test_main_exit_zero_masks_fetch_error(monkeypatch, capsys, make_cert):
    def _boom(host, port, timeout, starttls=None, servername=None):
        raise OSError("connection refused")

    monkeypatch.setattr("certinspect.cli.get_server_cert", _boom)
    code = _run_main(monkeypatch, ["example.com", "--exit-zero"])
    assert code == 0


def test_main_url_target_is_normalized(monkeypatch, capsys, make_cert):
    seen = {}

    def _fetch(host, port, timeout, starttls=None, servername=None):
        seen["host"], seen["port"] = host, port
        return make_cert(san=["example.com"]), CONN

    monkeypatch.setattr("certinspect.cli.get_server_cert", _fetch)
    code = _run_main(monkeypatch, ["https://example.com:8443/path"])
    assert code == 0
    assert seen == {"host": "example.com", "port": 8443}
    assert "=== example.com:8443 ===" in capsys.readouterr().out


def test_main_hostname_match_in_json(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"])),
    )
    _run_main(monkeypatch, ["example.com", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert data["results"][0]["hostname_match"] is True


def test_main_file_hostname_match_is_null(monkeypatch, capsys, tmp_path, make_cert):
    cert_path = tmp_path / "cert.der"
    cert_path.write_bytes(make_cert())
    _run_main(monkeypatch, ["--file", str(cert_path), "--json"])
    data = json.loads(capsys.readouterr().out)
    assert data["results"][0]["hostname_match"] is None


def test_main_export_writes_pem(monkeypatch, capsys, tmp_path, make_cert):
    cert_path = tmp_path / "cert.der"
    cert_path.write_bytes(make_cert())
    out_path = tmp_path / "exported.pem"
    code = _run_main(
        monkeypatch,
        ["--file", str(cert_path), "--no-verify", "--export", str(out_path)],
    )
    assert code == 0
    content = out_path.read_bytes()
    assert content.startswith(b"-----BEGIN CERTIFICATE-----")


def test_main_export_rejects_several_hosts(monkeypatch, capsys, tmp_path, make_cert):
    certs = {"a.com": make_cert(san=["a.com"]), "b.com": make_cert(san=["b.com"])}
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_fetch(certs))
    out_path = tmp_path / "exported.pem"

    code = _run_main(monkeypatch, ["a.com", "b.com", "--export", str(out_path)])

    assert code == 2
    assert "--export" in capsys.readouterr().err
    assert not out_path.exists()


def test_main_export_rejects_several_files(monkeypatch, capsys, tmp_path, make_cert):
    first, second = tmp_path / "a.der", tmp_path / "b.der"
    first.write_bytes(make_cert())
    second.write_bytes(make_cert())
    out_path = tmp_path / "exported.pem"
    argv = ["--file", str(first), "--file", str(second), "--export", str(out_path)]

    assert _run_main(monkeypatch, argv) == 2
    assert not out_path.exists()


def test_main_export_rejects_a_discovery_that_finds_several_hosts(
    monkeypatch, capsys, tmp_path, make_cert
):
    monkeypatch.setattr(
        "certinspect.cli.discover_hostnames",
        lambda domain, timeout: ["a.example.com", "b.example.com"],
    )
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        lambda host, port, timeout, **kwargs: (make_cert(san=[host]), CONN),
    )
    out_path = tmp_path / "exported.pem"
    argv = ["--discover", "example.com", "--export", str(out_path)]

    assert _run_main(monkeypatch, argv) == 2
    assert not out_path.exists()


def _fake_fetch(mapping):
    """Return a get_server_cert replacement backed by host->bytes mapping."""

    def _fetch(host, port, timeout, starttls=None, servername=None):
        return mapping[host], CONN

    return _fetch


def test_main_batch_human_has_headers(monkeypatch, capsys, make_cert):
    certs = {
        "a.com": make_cert(san=["a.com"]),
        "b.com": make_cert(san=["b.com"]),
    }
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_fetch(certs))
    code = _run_main(monkeypatch, ["a.com", "b.com"])
    out = capsys.readouterr().out
    assert "=== a.com ===" in out
    assert "=== b.com ===" in out
    assert code == 0


def test_main_batch_json_is_list(monkeypatch, capsys, make_cert):
    certs = {
        "a.com": make_cert(common_name="a.com", san=["a.com"]),
        "b.com": make_cert(common_name="b.com", san=["b.com"]),
    }
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_fetch(certs))
    _run_main(monkeypatch, ["a.com", "b.com", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert data["schema_version"] == 2
    assert {item["subject"] for item in data["results"]} == {"CN=a.com", "CN=b.com"}


def test_main_json_v2_envelope_and_iso_dates(monkeypatch, capsys, make_cert):
    from certinspect import __version__

    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"])),
    )
    _run_main(monkeypatch, ["example.com", "--no-verify", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert data["schema_version"] == 2
    assert data["certinspect_version"] == __version__
    result = data["results"][0]
    assert result["target"] == "example.com"
    # ISO 8601 dates use a "T" separator, and the serial number is a string.
    assert "T" in result["validity"]["not_before"]
    assert isinstance(result["serial_number"], str)


def test_main_json_schema_1_is_legacy_flat_array(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"])),
    )
    _run_main(monkeypatch, ["example.com", "--no-verify", "--json", "--schema", "1"])
    data = json.loads(capsys.readouterr().out)
    assert isinstance(data, list)
    assert data[0]["subject"] == "CN=example.com"
    # Legacy dates keep the space separator produced by ``str(datetime)``.
    assert " " in data[0]["not_valid_before"]


def test_main_batch_worst_exit_code(monkeypatch, capsys, make_cert):
    # One valid cert and one expired -> worst code wins (4).
    certs = {
        "good.com": make_cert(san=["good.com"], days_valid=200),
        "bad.com": make_cert(san=["bad.com"], days_valid=-5, days_ago_start=365),
    }
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_fetch(certs))
    code = _run_main(monkeypatch, ["good.com", "bad.com"])
    assert code == 4


def test_main_batch_continues_on_error(monkeypatch, capsys, make_cert):
    certs = {"ok.com": make_cert(san=["ok.com"], days_valid=200)}

    def _fetch(host, port, timeout, starttls=None, servername=None):
        if host == "down.com":
            raise OSError("connection refused")
        return certs[host], CONN

    monkeypatch.setattr("certinspect.cli.get_server_cert", _fetch)
    code = _run_main(monkeypatch, ["down.com", "ok.com"])
    captured = capsys.readouterr()
    # The reachable host is still inspected despite the failing one.
    assert "ok.com" in captured.out
    assert "down.com" in captured.err
    assert code == 1


@pytest.mark.parametrize(
    "host, port, expected",
    [
        ("a.com", 443, "a.com"),
        ("a.com", 8443, "a.com:8443"),
        ("::1", 443, "::1"),
        ("::1", 8443, "[::1]:8443"),
    ],
)
def test_target_label(host, port, expected):
    from certinspect.cli import _target_label

    assert _target_label(host, port, 443) == expected


def _fetch_by_port(certs):
    def _fetch(host, port, timeout, starttls=None, servername=None):
        return certs[port], CONN

    return _fetch


def test_main_labels_same_host_on_two_ports_apart(monkeypatch, capsys, make_cert):
    certs = {443: make_cert(san=["a.com"]), 8443: make_cert(san=["a.com"])}
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fetch_by_port(certs))
    _run_main(monkeypatch, ["a.com:443", "a.com:8443", "--field", "target"])
    assert capsys.readouterr().out.splitlines() == ["a.com", "a.com:8443"]


def test_main_port_flag_keeps_the_bare_label(monkeypatch, capsys, make_cert):
    certs = {8443: make_cert(san=["a.com"])}
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fetch_by_port(certs))
    _run_main(monkeypatch, ["a.com", "--port", "8443", "--field", "target"])
    assert capsys.readouterr().out.splitlines() == ["a.com"]


def test_main_prometheus_labels_unreachable_target_like_a_reachable_one(
    monkeypatch, capsys
):
    def _fetch(host, port, timeout, starttls=None, servername=None):
        raise OSError("connection refused")

    monkeypatch.setattr("certinspect.cli.get_server_cert", _fetch)
    _run_main(monkeypatch, ["https://down.com:8443/x", "--exporter", "prometheus"])
    assert 'certinspect_up{target="down.com:8443"} 0' in capsys.readouterr().out


def _expired_cert(make_cert, **kwargs):
    return make_cert(san=["example.com"], days_valid=-5, days_ago_start=30, **kwargs)


def _patch_revoked(monkeypatch):
    monkeypatch.setattr(
        "certinspect.cli.check_revocation",
        lambda cert, timeout, issuer=None: ("REVOKED", "revoked"),
    )


@pytest.mark.parametrize(
    "argv, expected",
    [
        (["example.com", "--min-key-size", "2048"], 4),
        (["other.com"], 4),
    ],
)
def test_main_expiry_is_not_masked_by_milder_problems(
    monkeypatch, make_cert, argv, expected
):
    cert = _expired_cert(make_cert, key_size=1024)
    monkeypatch.setattr("certinspect.cli.get_server_cert", _const_fetch(cert))
    assert _run_main(monkeypatch, argv) == expected


@pytest.mark.parametrize(
    "extra", [["--pin", "AA"], ["--expect-san", "x.com"], ["--min-key-size", "4096"]]
)
def test_main_revocation_is_not_masked_by_milder_problems(
    monkeypatch, make_cert, extra
):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert", _const_fetch(make_cert(san=["example.com"]))
    )
    _patch_revoked(monkeypatch)
    assert _run_main(monkeypatch, ["example.com", *extra]) == 6


def test_main_pin_mismatch_outranks_expiry(monkeypatch, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert", _const_fetch(_expired_cert(make_cert))
    )
    assert _run_main(monkeypatch, ["example.com", "--pin", "AA"]) == 7


def test_main_batch_exit_code_follows_severity(monkeypatch, make_cert):
    certs = {
        "expired.com": make_cert(san=["expired.com"], days_valid=-5, days_ago_start=30),
        "weak.com": make_cert(san=["weak.com"], key_size=1024),
    }
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_fetch(certs))
    argv = ["expired.com", "weak.com", "--min-key-size", "2048"]
    assert _run_main(monkeypatch, argv) == 4


@pytest.mark.parametrize(
    "cert_kwargs, extra, expected",
    [
        ({"days_valid": 10}, [], 1),
        ({"key_size": 1024}, ["--min-key-size", "2048"], 1),
        ({"san": ["elsewhere.com"]}, [], 5),
    ],
)
def test_main_batch_unreachable_host_ranks_by_severity(
    monkeypatch, make_cert, cert_kwargs, extra, expected
):
    cert = make_cert(**{"san": ["ok.com"], **cert_kwargs})

    def _fetch(host, port, timeout, starttls=None, servername=None):
        if host == "down.com":
            raise OSError("connection refused")
        return cert, CONN

    monkeypatch.setattr("certinspect.cli.get_server_cert", _fetch)
    assert _run_main(monkeypatch, ["down.com", "ok.com", *extra]) == expected


def test_most_severe_ranks_codes():
    from certinspect.exit_codes import RUNTIME_ERROR, ExitCode, most_severe

    assert most_severe([]) == ExitCode.OK
    assert most_severe([ExitCode.POLICY, ExitCode.INVALID]) == ExitCode.INVALID
    assert most_severe([ExitCode.EXPIRING, RUNTIME_ERROR]) == RUNTIME_ERROR
    assert (
        most_severe([ExitCode.INVALID, ExitCode.PIN_MISMATCH]) == ExitCode.PIN_MISMATCH
    )


def test_main_version_flag(monkeypatch, capsys):
    from certinspect import __version__

    code = _run_main(monkeypatch, ["--version"])
    assert code == 0
    assert __version__ in capsys.readouterr().out


def test_main_shows_tls_info(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"])),
    )
    _run_main(monkeypatch, ["example.com"])
    out = capsys.readouterr().out
    assert "TLS version:" in out
    assert "TLSv1.3" in out


def test_main_tls_info_in_json(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"])),
    )
    _run_main(monkeypatch, ["example.com", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert data["results"][0]["connection"]["tls_version"] == "TLSv1.3"
    assert data["results"][0]["connection"]["cipher"] == "TLS_AES_256_GCM_SHA384"


def test_main_file_has_no_tls_info(monkeypatch, capsys, tmp_path, make_cert):
    cert_path = tmp_path / "cert.der"
    cert_path.write_bytes(make_cert())
    _run_main(monkeypatch, ["--file", str(cert_path), "--json"])
    data = json.loads(capsys.readouterr().out)
    assert "connection" not in data["results"][0]


def test_main_quiet_suppresses_valid(monkeypatch, capsys, tmp_path, make_cert):
    cert_path = tmp_path / "cert.der"
    cert_path.write_bytes(make_cert(days_valid=200))
    code = _run_main(monkeypatch, ["--file", str(cert_path), "--no-verify", "--quiet"])
    assert code == 0
    assert capsys.readouterr().out == ""


def test_main_quiet_shows_problem(monkeypatch, capsys, tmp_path, make_cert):
    cert_path = tmp_path / "cert.der"
    cert_path.write_bytes(make_cert(days_valid=10))
    code = _run_main(
        monkeypatch,
        ["--file", str(cert_path), "--no-verify", "--quiet", "--days", "30"],
    )
    assert code == 3
    assert "Status:" in capsys.readouterr().out


def test_main_verify_trusted_exit_zero(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"])),
    )
    monkeypatch.setattr(
        "certinspect.cli.verify_chain",
        lambda host, port, timeout, starttls=None, cafile=None, capath=None, servername=None: (
            True,
            None,
            [],
        ),
    )
    monkeypatch.setattr(
        "certinspect.cli.check_revocation",
        lambda cert, timeout, issuer=None: ("GOOD", None),
    )
    code = _run_main(monkeypatch, ["example.com", "--verify"])
    out = capsys.readouterr().out
    assert code == 0
    assert "Chain trusted:" in out
    assert "Revocation:" in out


def test_main_verify_untrusted_exit_six(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"])),
    )
    monkeypatch.setattr(
        "certinspect.cli.verify_chain",
        lambda host, port, timeout, starttls=None, cafile=None, capath=None, servername=None: (
            False,
            "self signed certificate",
            [],
        ),
    )
    monkeypatch.setattr(
        "certinspect.cli.check_revocation",
        lambda cert, timeout, issuer=None: (
            "UNAVAILABLE",
            "no OCSP responder in AIA extension",
        ),
    )
    code = _run_main(monkeypatch, ["example.com", "--verify"])
    out = capsys.readouterr().out
    assert code == 6
    assert "Chain trusted:" in out
    assert "self signed certificate" in out


def test_main_verify_in_json(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"])),
    )
    monkeypatch.setattr(
        "certinspect.cli.verify_chain",
        lambda host, port, timeout, starttls=None, cafile=None, capath=None, servername=None: (
            True,
            None,
            [],
        ),
    )
    monkeypatch.setattr(
        "certinspect.cli.check_revocation",
        lambda cert, timeout, issuer=None: ("GOOD", None),
    )
    _run_main(monkeypatch, ["example.com", "--verify", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert data["results"][0]["chain"]["trusted"] is True
    assert data["results"][0]["revocation"]["status"] == "GOOD"


def test_main_verify_revoked_exit_six(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"])),
    )
    monkeypatch.setattr(
        "certinspect.cli.verify_chain",
        lambda host, port, timeout, starttls=None, cafile=None, capath=None, servername=None: (
            True,
            None,
            [],
        ),
    )
    monkeypatch.setattr(
        "certinspect.cli.check_revocation",
        lambda cert, timeout, issuer=None: (
            "REVOKED",
            "revoked at 2026-01-01 00:00:00",
        ),
    )
    code = _run_main(monkeypatch, ["example.com", "--verify"])
    out = capsys.readouterr().out
    assert code == 6
    assert "Revocation:" in out
    assert "certificate revoked" in out


def test_main_verify_revocation_unavailable_is_soft_fail(
    monkeypatch, capsys, make_cert
):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"])),
    )
    monkeypatch.setattr(
        "certinspect.cli.verify_chain",
        lambda host, port, timeout, starttls=None, cafile=None, capath=None, servername=None: (
            True,
            None,
            [],
        ),
    )
    monkeypatch.setattr(
        "certinspect.cli.check_revocation",
        lambda cert, timeout, issuer=None: ("UNAVAILABLE", "OCSP request failed"),
    )
    code = _run_main(monkeypatch, ["example.com", "--verify"])
    assert code == 0


def _verified_leaf(der):
    """Return a verify_chain replacement trusting a chain whose leaf is ``der``."""
    from cryptography import x509

    leaf = x509.load_der_x509_certificate(der)
    return lambda *a, **k: (True, None, [leaf])


def test_main_verify_rejects_a_different_leaf_on_the_verification_handshake(
    monkeypatch, capsys, make_cert
):
    """A load balancer serving another certificate to the verification
    handshake must not make the inspected certificate look trusted."""
    inspected = make_cert(san=["example.com"])
    monkeypatch.setattr("certinspect.cli.get_server_cert", _const_fetch(inspected))
    monkeypatch.setattr(
        "certinspect.cli.verify_chain", _verified_leaf(make_cert(san=["example.com"]))
    )
    code = _run_main(monkeypatch, ["example.com", "--json"])
    result = json.loads(capsys.readouterr().out)["results"][0]
    assert code == 6
    assert result["chain"]["trusted"] is False
    assert "different certificate" in result["chain"]["error"]


def test_main_verify_trusts_the_same_leaf(monkeypatch, capsys, make_cert):
    inspected = make_cert(san=["example.com"])
    monkeypatch.setattr("certinspect.cli.get_server_cert", _const_fetch(inspected))
    monkeypatch.setattr("certinspect.cli.verify_chain", _verified_leaf(inspected))
    code = _run_main(monkeypatch, ["example.com", "--json"])
    result = json.loads(capsys.readouterr().out)["results"][0]
    assert code == 0
    assert result["chain"]["trusted"] is True


def test_main_file_verify_reports_untrusted_self_signed(
    monkeypatch, capsys, tmp_path, make_cert
):
    # --file --verify now validates the bundle offline; a self-signed leaf is
    # not anchored to the system trust store, so it is reported untrusted.
    cert_path = tmp_path / "cert.der"
    cert_path.write_bytes(make_cert())
    code = _run_main(monkeypatch, ["--file", str(cert_path), "--verify", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert code == 6
    assert data["results"][0]["chain"]["trusted"] is False


def _fingerprint(cert_bytes):
    from certinspect.parser import analyze, load_certificate

    return analyze(load_certificate(cert_bytes))["fingerprint_sha256"]


def test_main_pin_match_exit_zero(monkeypatch, capsys, make_cert):
    cert = make_cert(san=["example.com"])
    monkeypatch.setattr("certinspect.cli.get_server_cert", _const_fetch(cert))
    code = _run_main(monkeypatch, ["example.com", "--pin", _fingerprint(cert)])
    out = capsys.readouterr().out
    assert code == 0
    assert "Pin match:" in out


def test_main_pin_mismatch_exit_seven(monkeypatch, capsys, make_cert):
    cert = make_cert(san=["example.com"])
    monkeypatch.setattr("certinspect.cli.get_server_cert", _const_fetch(cert))
    code = _run_main(monkeypatch, ["example.com", "--pin", "00:11:22:33"])
    out = capsys.readouterr().out
    assert code == 7
    assert "does not match the expected pin" in out


def test_main_pin_ignores_colons_and_case(monkeypatch, capsys, make_cert):
    cert = make_cert(san=["example.com"])
    monkeypatch.setattr("certinspect.cli.get_server_cert", _const_fetch(cert))
    pin = _fingerprint(cert).replace(":", "").lower()
    code = _run_main(monkeypatch, ["example.com", "--pin", pin])
    assert code == 0


def test_main_chain_shows_chain(monkeypatch, capsys, make_cert):
    cert = make_cert(san=["example.com"])
    monkeypatch.setattr("certinspect.cli.get_server_cert", _const_fetch(cert))
    code = _run_main(monkeypatch, ["example.com", "--chain"])
    out = capsys.readouterr().out
    assert code == 0
    assert "Certificate chain:" in out
    assert "[0] CN=example.com" in out


def test_main_chain_in_json(monkeypatch, capsys, make_cert):
    cert = make_cert(san=["example.com"])
    monkeypatch.setattr("certinspect.cli.get_server_cert", _const_fetch(cert))
    _run_main(monkeypatch, ["example.com", "--chain", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert data["results"][0]["chain"]["certificates"][0]["subject"] == "CN=example.com"


def test_main_input_reads_targets_from_file(monkeypatch, capsys, tmp_path, make_cert):
    certs = {
        "a.com": make_cert(san=["a.com"]),
        "b.com": make_cert(san=["b.com"]),
    }
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_fetch(certs))
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("# comment\na.com\n\nb.com\n")
    code = _run_main(monkeypatch, ["--input", str(hosts)])
    out = capsys.readouterr().out
    assert code == 0
    assert "=== a.com ===" in out
    assert "=== b.com ===" in out


def test_main_input_reads_targets_from_stdin(monkeypatch, capsys, make_cert):
    import io

    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"])),
    )
    monkeypatch.setattr("sys.stdin", io.StringIO("example.com\n"))
    code = _run_main(monkeypatch, ["--input", "-"])
    assert code == 0
    assert "CN=example.com" in capsys.readouterr().out


def test_main_missing_input_file_exits_one(monkeypatch, capsys, tmp_path):
    missing = tmp_path / "nope.txt"
    code = _run_main(monkeypatch, ["--input", str(missing)])
    err = capsys.readouterr().err
    assert code == 1
    assert err.startswith("error:")


def test_main_exporter_nagios_ok(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"], days_valid=200)),
    )
    code = _run_main(monkeypatch, ["example.com", "--exporter", "nagios"])
    out = capsys.readouterr().out
    assert code == 0
    assert out.startswith("OK: example.com")
    assert "| days=" in out


def test_main_exporter_nagios_expiring_exits_warning(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"], days_valid=10)),
    )
    code = _run_main(
        monkeypatch, ["example.com", "--exporter", "nagios", "--days", "30"]
    )
    assert code == 1
    assert "WARNING" in capsys.readouterr().out


def test_main_exporter_nagios_unreachable_is_critical(monkeypatch, capsys, make_cert):
    def _fetch(host, port, timeout, starttls=None, servername=None):
        if host == "down.com":
            raise OSError("connection refused")
        return make_cert(san=["ok.com"], days_valid=200), CONN

    monkeypatch.setattr("certinspect.cli.get_server_cert", _fetch)
    code = _run_main(monkeypatch, ["ok.com", "down.com", "--exporter", "nagios"])
    captured = capsys.readouterr()
    assert code == 2
    assert "CRITICAL: down.com unreachable" in captured.out
    # With an exporter, per-host errors are not duplicated on stderr.
    assert captured.err == ""


def test_main_exporter_prometheus_metrics(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"], days_valid=42)),
    )
    code = _run_main(monkeypatch, ["example.com", "--exporter", "prometheus"])
    out = capsys.readouterr().out
    # Prometheus output keeps the normal worst-status exit code.
    assert code == 0
    assert "# TYPE certinspect_cert_expiry_days gauge" in out
    assert 'certinspect_up{target="example.com"} 1' in out


def test_main_exporter_rejects_json(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"])),
    )
    code = _run_main(monkeypatch, ["example.com", "--exporter", "nagios", "--json"])
    assert code == 2
    assert "not allowed with" in capsys.readouterr().err


def _capturing_fetch(seen, cert_bytes):
    """A get_server_cert replacement that records port and starttls."""

    def _fetch(host, port, timeout, starttls=None, servername=None):
        seen["port"], seen["starttls"] = port, starttls
        return cert_bytes, CONN

    return _fetch


def test_main_starttls_uses_protocol_default_port(monkeypatch, capsys, make_cert):
    seen = {}
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _capturing_fetch(seen, make_cert(san=["mail.example.com"])),
    )
    _run_main(monkeypatch, ["mail.example.com", "--starttls", "smtp"])
    assert seen == {"port": 587, "starttls": "smtp"}


def test_main_starttls_explicit_port_overrides_default(monkeypatch, capsys, make_cert):
    seen = {}
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _capturing_fetch(seen, make_cert(san=["mail.example.com"])),
    )
    _run_main(monkeypatch, ["mail.example.com", "--starttls", "imap", "--port", "1143"])
    assert seen == {"port": 1143, "starttls": "imap"}


def test_main_starttls_port_from_target_overrides_default(
    monkeypatch, capsys, make_cert
):
    seen = {}
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _capturing_fetch(seen, make_cert(san=["mail.example.com"])),
    )
    _run_main(monkeypatch, ["mail.example.com:25", "--starttls", "smtp"])
    assert seen == {"port": 25, "starttls": "smtp"}


def test_main_starttls_rejects_invalid_protocol(monkeypatch, capsys):
    code = _run_main(monkeypatch, ["example.com", "--starttls", "xmpp"])
    assert code == 2
    assert "invalid choice" in capsys.readouterr().err


def test_build_parser_concurrency_default():
    args = build_parser().parse_args(["example.com"])
    assert args.concurrency == 1


def test_main_concurrency_preserves_order(monkeypatch, capsys, make_cert):
    hosts = ["a.com", "b.com", "c.com", "d.com"]
    certs = {h: make_cert(san=[h]) for h in hosts}
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_fetch(certs))
    code = _run_main(monkeypatch, [*hosts, "--concurrency", "3"])
    out = capsys.readouterr().out
    assert code == 0
    positions = [out.index(f"=== {h} ===") for h in hosts]
    assert positions == sorted(positions)


def test_main_concurrency_runs_in_parallel(monkeypatch, capsys, make_cert):
    import threading

    # The barrier only releases when both fetches are in flight at once, so
    # the test would time out (BrokenBarrierError) if execution were serial.
    barrier = threading.Barrier(2, timeout=5)
    certs = {"a.com": make_cert(san=["a.com"]), "b.com": make_cert(san=["b.com"])}

    def _fetch(host, port, timeout, starttls=None, servername=None):
        barrier.wait()
        return certs[host], CONN

    monkeypatch.setattr("certinspect.cli.get_server_cert", _fetch)
    code = _run_main(monkeypatch, ["a.com", "b.com", "--concurrency", "2"])
    assert code == 0
    assert not barrier.broken


def test_main_concurrency_one_is_serial(monkeypatch, capsys, make_cert):
    certs = {"a.com": make_cert(san=["a.com"]), "b.com": make_cert(san=["b.com"])}
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_fetch(certs))
    code = _run_main(monkeypatch, ["a.com", "b.com", "--concurrency", "1"])
    out = capsys.readouterr().out
    assert code == 0
    assert "=== a.com ===" in out
    assert "=== b.com ===" in out


def test_main_csv_output(monkeypatch, capsys, make_cert):
    import csv
    import io

    certs = {"a.com": make_cert(san=["a.com"]), "b.com": make_cert(san=["b.com"])}
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_fetch(certs))
    code = _run_main(monkeypatch, ["a.com", "b.com", "--csv"])
    out = capsys.readouterr().out
    assert code == 0
    rows = list(csv.DictReader(io.StringIO(out)))
    assert [r["target"] for r in rows] == ["a.com", "b.com"]
    assert rows[0]["status"] == "VALID"


def test_main_csv_custom_delimiter(monkeypatch, capsys, make_cert):
    import csv
    import io

    certs = {"a.com": make_cert(san=["a.com"])}
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_fetch(certs))
    code = _run_main(monkeypatch, ["a.com", "--csv", "--csv-delimiter", ";"])
    out = capsys.readouterr().out
    assert code == 0
    rows = list(csv.DictReader(io.StringIO(out), delimiter=";"))
    assert rows[0]["target"] == "a.com"


def test_main_csv_delimiter_rejects_multichar(monkeypatch, capsys, make_cert):
    code = _run_main(monkeypatch, ["a.com", "--csv", "--csv-delimiter", ";;"])
    assert code == 2
    assert "single character" in capsys.readouterr().err


def test_main_csv_rejects_json(monkeypatch, capsys, make_cert):
    code = _run_main(monkeypatch, ["a.com", "--csv", "--json"])
    assert code == 2
    assert "not allowed with" in capsys.readouterr().err


def test_main_csv_rejects_exporter(monkeypatch, capsys, make_cert):
    code = _run_main(monkeypatch, ["a.com", "--csv", "--exporter", "nagios"])
    assert code == 2
    assert "not allowed with" in capsys.readouterr().err


def test_main_cafile_incompatible_with_no_verify(monkeypatch, capsys):
    code = _run_main(
        monkeypatch, ["example.com", "--cafile", "/tmp/ca.pem", "--no-verify"]
    )
    assert code == 2
    assert "cannot be combined with --no-verify" in capsys.readouterr().err


def test_main_capath_incompatible_with_no_verify(monkeypatch, capsys):
    code = _run_main(
        monkeypatch, ["example.com", "--capath", "/tmp/certs", "--no-verify"]
    )
    assert code == 2
    assert "cannot be combined with --no-verify" in capsys.readouterr().err


def test_main_cafile_forwarded_to_verify_chain(monkeypatch, capsys, make_cert):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        _const_fetch(make_cert(san=["example.com"])),
    )
    recorded = {}

    def _fake_verify(
        host, port, timeout, starttls=None, cafile=None, capath=None, servername=None
    ):
        recorded["cafile"] = cafile
        recorded["capath"] = capath
        return True, None, []

    monkeypatch.setattr("certinspect.cli.verify_chain", _fake_verify)
    monkeypatch.setattr(
        "certinspect.cli.check_revocation",
        lambda cert, timeout, issuer=None: ("GOOD", None),
    )
    code = _run_main(
        monkeypatch,
        [
            "example.com",
            "--verify",
            "--cafile",
            "/tmp/ca.pem",
            "--capath",
            "/tmp/certs",
        ],
    )
    assert code == 0
    assert recorded == {"cafile": "/tmp/ca.pem", "capath": "/tmp/certs"}


def test_main_max_days_filters_output(monkeypatch, capsys, make_cert):
    certs = {
        "soon.com": make_cert(san=["soon.com"], days_valid=10),
        "later.com": make_cert(san=["later.com"], days_valid=200),
    }
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_fetch(certs))
    code = _run_main(monkeypatch, ["soon.com", "later.com", "--max-days", "30"])
    out = capsys.readouterr().out
    assert "=== soon.com ===" in out
    assert "=== later.com ===" not in out
    # soon.com is EXPIRING (code 3); the filter hides later.com from the output
    # but the exit code still reflects every inspected target.
    assert code == 3


def test_main_max_days_keeps_expired(monkeypatch, capsys, make_cert):
    certs = {
        "expired.com": make_cert(
            san=["expired.com"], days_valid=-5, days_ago_start=365
        ),
        "later.com": make_cert(san=["later.com"], days_valid=200),
    }
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_fetch(certs))
    code = _run_main(monkeypatch, ["expired.com", "later.com", "--max-days", "30"])
    out = capsys.readouterr().out
    assert "=== expired.com ===" in out
    assert "=== later.com ===" not in out
    # An expired certificate still drives the exit code even when filtered in.
    assert code == 4


def test_main_max_days_applies_to_csv(monkeypatch, capsys, make_cert):
    import csv
    import io

    certs = {
        "soon.com": make_cert(san=["soon.com"], days_valid=10),
        "later.com": make_cert(san=["later.com"], days_valid=200),
    }
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_fetch(certs))
    _run_main(monkeypatch, ["soon.com", "later.com", "--max-days", "30", "--csv"])
    out = capsys.readouterr().out
    rows = list(csv.DictReader(io.StringIO(out)))
    assert [r["target"] for r in rows] == ["soon.com"]


def test_main_sort_host_orders_alphabetically(monkeypatch, capsys, make_cert):
    certs = {
        "b.com": make_cert(san=["b.com"]),
        "a.com": make_cert(san=["a.com"]),
    }
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_fetch(certs))
    _run_main(monkeypatch, ["b.com", "a.com", "--sort", "host"])
    out = capsys.readouterr().out
    assert out.index("=== a.com ===") < out.index("=== b.com ===")


def test_main_sort_expiry_soonest_first(monkeypatch, capsys, make_cert):
    import csv
    import io

    certs = {
        "later.com": make_cert(san=["later.com"], days_valid=200),
        "soon.com": make_cert(san=["soon.com"], days_valid=10),
    }
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_fetch(certs))
    _run_main(monkeypatch, ["later.com", "soon.com", "--sort", "expiry", "--csv"])
    out = capsys.readouterr().out
    rows = list(csv.DictReader(io.StringIO(out)))
    assert [r["target"] for r in rows] == ["soon.com", "later.com"]


def test_main_sort_does_not_change_exit_code(monkeypatch, capsys, make_cert):
    certs = {
        "ok.com": make_cert(san=["ok.com"], days_valid=200),
        "soon.com": make_cert(san=["soon.com"], days_valid=10),
    }
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_fetch(certs))
    code = _run_main(monkeypatch, ["ok.com", "soon.com", "--sort", "host"])
    # soon.com is EXPIRING (code 3); sorting must not alter the exit code.
    assert code == 3


def test_main_config_sets_a_default(monkeypatch, capsys, tmp_path, make_cert):
    config_path = tmp_path / "config.toml"
    config_path.write_text("days = 14\n")
    certs = {"a.com": make_cert(san=["a.com"], days_valid=10)}
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_fetch(certs))
    code = _run_main(monkeypatch, ["a.com", "--config", str(config_path)])
    out = capsys.readouterr().out
    # 10 days left is EXPIRING under the config's 14-day threshold.
    assert code == 3
    assert "EXPIRING" in out


def test_main_config_cli_flag_overrides_it(monkeypatch, capsys, tmp_path, make_cert):
    config_path = tmp_path / "config.toml"
    config_path.write_text("days = 30\n")
    certs = {"a.com": make_cert(san=["a.com"], days_valid=10)}
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_fetch(certs))
    code = _run_main(
        monkeypatch, ["a.com", "--config", str(config_path), "--days", "5"]
    )
    # An explicit --days 5 beats the config's --days 30: 10 days is VALID.
    assert code == 0


def test_main_config_auto_discovered_when_no_flag(
    monkeypatch, capsys, tmp_path, make_cert
):
    import certinspect.cli as cli

    config_path = tmp_path / "config.toml"
    config_path.write_text("days = 14\n")
    monkeypatch.setattr(cli, "DEFAULT_CONFIG_PATH", config_path)
    certs = {"a.com": make_cert(san=["a.com"], days_valid=10)}
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_fetch(certs))
    code = _run_main(monkeypatch, ["a.com"])
    assert code == 3


def test_main_config_missing_file_exits_two(monkeypatch, capsys, tmp_path):
    missing = tmp_path / "nope.toml"
    code = _run_main(monkeypatch, ["a.com", "--config", str(missing)])
    assert code == 2
    assert "not found" in capsys.readouterr().err


def test_main_config_unknown_key_exits_two(monkeypatch, capsys, tmp_path):
    config_path = tmp_path / "config.toml"
    config_path.write_text("frobnicate = true\n")
    code = _run_main(monkeypatch, ["a.com", "--config", str(config_path)])
    assert code == 2
    assert "unknown option" in capsys.readouterr().err


def test_main_config_conflicting_output_flags_exits_two(monkeypatch, capsys, tmp_path):
    config_path = tmp_path / "config.toml"
    config_path.write_text("json = true\ncsv = true\n")
    code = _run_main(monkeypatch, ["a.com", "--config", str(config_path)])
    assert code == 2
    assert "mutually exclusive" in capsys.readouterr().err


def test_main_config_malformed_toml_exits_two(monkeypatch, capsys, tmp_path):
    config_path = tmp_path / "config.toml"
    config_path.write_text("not valid toml [[[")
    code = _run_main(monkeypatch, ["a.com", "--config", str(config_path)])
    assert code == 2
    assert "could not parse" in capsys.readouterr().err


def test_main_state_file_first_run_reports_all_as_changed(
    monkeypatch, capsys, tmp_path, make_cert
):
    certs = {"a.com": make_cert(san=["a.com"], days_valid=200)}
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_fetch(certs))
    state_path = tmp_path / "state.json"
    code = _run_main(
        monkeypatch,
        ["a.com", "--state-file", str(state_path), "--only-changed"],
    )
    out = capsys.readouterr().out
    assert code == 0
    assert "=== a.com ===" in out
    saved = json.loads(state_path.read_text())
    assert saved == {"a.com": "VALID"}


def test_main_state_file_only_changed_hides_unchanged_targets(
    monkeypatch, capsys, tmp_path, make_cert
):
    state_path = tmp_path / "state.json"
    state_path.write_text(json.dumps({"a.com": "VALID", "b.com": "EXPIRED"}))
    certs = {
        "a.com": make_cert(san=["a.com"], days_valid=200),
        "b.com": make_cert(san=["b.com"], days_valid=200),
    }
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_fetch(certs))
    code = _run_main(
        monkeypatch,
        ["a.com", "b.com", "--state-file", str(state_path), "--only-changed"],
    )
    out = capsys.readouterr().out
    # a.com is still VALID (unchanged, hidden); b.com went from EXPIRED to
    # VALID (changed, shown). The exit code still reflects every target.
    assert "=== a.com ===" not in out
    assert "=== b.com ===" in out
    assert code == 0


def test_main_state_file_without_only_changed_shows_everything(
    monkeypatch, capsys, tmp_path, make_cert
):
    state_path = tmp_path / "state.json"
    state_path.write_text(json.dumps({"a.com": "VALID"}))
    certs = {"a.com": make_cert(san=["a.com"], days_valid=200)}
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_fetch(certs))
    code = _run_main(monkeypatch, ["a.com", "--state-file", str(state_path)])
    out = capsys.readouterr().out
    assert "=== a.com ===" in out
    assert code == 0


def test_main_state_file_updates_after_run(monkeypatch, tmp_path, make_cert):
    state_path = tmp_path / "state.json"
    state_path.write_text(json.dumps({"a.com": "EXPIRED"}))
    certs = {"a.com": make_cert(san=["a.com"], days_valid=200)}
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_fetch(certs))
    _run_main(monkeypatch, ["a.com", "--state-file", str(state_path)])
    assert json.loads(state_path.read_text()) == {"a.com": "VALID"}


def test_main_state_file_malformed_is_treated_as_empty(
    monkeypatch, capsys, tmp_path, make_cert
):
    state_path = tmp_path / "state.json"
    state_path.write_text("not json")
    certs = {"a.com": make_cert(san=["a.com"], days_valid=200)}
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_fetch(certs))
    code = _run_main(
        monkeypatch,
        ["a.com", "--state-file", str(state_path), "--only-changed"],
    )
    out = capsys.readouterr().out
    assert code == 0
    assert "=== a.com ===" in out


def _fetch_with_outage(certs, down):
    """A get_server_cert replacement whose hosts in ``down`` are unreachable."""

    def _fetch(host, port, timeout, starttls=None, servername=None):
        if host in down:
            raise OSError("connection refused")
        return certs[host], CONN

    return _fetch


def _state_run(monkeypatch, capsys, state_path, targets, certs, down=()):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert", _fetch_with_outage(certs, set(down))
    )
    argv = [*targets, "--state-file", str(state_path), "--only-changed"]
    _run_main(monkeypatch, argv)
    return capsys.readouterr().out


def test_main_state_file_keeps_the_last_status_of_an_unreachable_target(
    monkeypatch, capsys, tmp_path, make_cert
):
    state_path = tmp_path / "state.json"
    state_path.write_text(json.dumps({"a.com": "VALID", "b.com": "VALID"}))
    certs = {"b.com": make_cert(san=["b.com"], days_valid=10)}

    _state_run(monkeypatch, capsys, state_path, ["a.com", "b.com"], certs, ["a.com"])

    assert json.loads(state_path.read_text()) == {
        "a.com": "VALID",
        "b.com": "EXPIRING",
    }


def test_main_state_file_ignores_an_outage_on_recovery(
    monkeypatch, capsys, tmp_path, make_cert
):
    state_path = tmp_path / "state.json"
    certs = {"a.com": make_cert(san=["a.com"], days_valid=200)}

    _state_run(monkeypatch, capsys, state_path, ["a.com"], certs)
    _state_run(monkeypatch, capsys, state_path, ["a.com"], certs, ["a.com"])
    out = _state_run(monkeypatch, capsys, state_path, ["a.com"], certs)

    assert "=== a.com ===" not in out


def test_main_state_file_reports_a_change_made_during_an_outage(
    monkeypatch, capsys, tmp_path, make_cert
):
    state_path = tmp_path / "state.json"
    valid = {"a.com": make_cert(san=["a.com"], days_valid=200)}
    expiring = {"a.com": make_cert(san=["a.com"], days_valid=10)}

    _state_run(monkeypatch, capsys, state_path, ["a.com"], valid)
    _state_run(monkeypatch, capsys, state_path, ["a.com"], valid, ["a.com"])
    out = _state_run(monkeypatch, capsys, state_path, ["a.com"], expiring)

    assert "=== a.com ===" in out


def test_main_state_file_forgets_a_target_removed_from_the_list(
    monkeypatch, capsys, tmp_path, make_cert
):
    state_path = tmp_path / "state.json"
    state_path.write_text(json.dumps({"a.com": "VALID", "gone.com": "VALID"}))
    certs = {"a.com": make_cert(san=["a.com"], days_valid=200)}

    _state_run(monkeypatch, capsys, state_path, ["a.com"], certs)

    assert json.loads(state_path.read_text()) == {"a.com": "VALID"}


def test_main_only_changed_requires_state_file(monkeypatch, capsys):
    code = _run_main(monkeypatch, ["a.com", "--only-changed"])
    assert code == 2
    assert "--only-changed requires --state-file" in capsys.readouterr().err


def test_main_state_file_rejects_file_target(monkeypatch, capsys, tmp_path):
    cert_path = tmp_path / "cert.der"
    state_path = tmp_path / "state.json"
    code = _run_main(
        monkeypatch,
        ["--file", str(cert_path), "--state-file", str(state_path)],
    )
    assert code == 2
    assert "not --file" in capsys.readouterr().err


def test_main_summary_goes_to_stderr(monkeypatch, capsys, make_cert):
    certs = {
        "ok.com": make_cert(san=["ok.com"], days_valid=200),
        "soon.com": make_cert(san=["soon.com"], days_valid=10),
    }
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_fetch(certs))
    _run_main(monkeypatch, ["ok.com", "soon.com", "--summary"])
    captured = capsys.readouterr()
    assert "summary: 1 valid · 1 expiring · 0 expired (2 targets)" in captured.err
    # The report itself stays on stdout, untouched by the summary line.
    assert "summary:" not in captured.out


def test_main_summary_counts_before_filtering(monkeypatch, capsys, make_cert):
    certs = {
        "soon.com": make_cert(san=["soon.com"], days_valid=10),
        "later.com": make_cert(san=["later.com"], days_valid=200),
    }
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_fetch(certs))
    _run_main(monkeypatch, ["soon.com", "later.com", "--max-days", "30", "--summary"])
    err = capsys.readouterr().err
    # later.com is filtered out of the report but still counted in the summary.
    assert "1 valid" in err
    assert "1 expiring" in err
    assert "(2 targets)" in err


def test_main_summary_with_csv_keeps_csv_clean(monkeypatch, capsys, make_cert):
    import csv
    import io

    certs = {"a.com": make_cert(san=["a.com"], days_valid=200)}
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_fetch(certs))
    _run_main(monkeypatch, ["a.com", "--csv", "--summary"])
    captured = capsys.readouterr()
    assert "summary:" in captured.err
    rows = list(csv.DictReader(io.StringIO(captured.out)))
    assert [r["target"] for r in rows] == ["a.com"]


def test_main_critical_days_exit_four(monkeypatch, capsys, make_cert):
    certs = {"soon.com": make_cert(san=["soon.com"], days_valid=3)}
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_fetch(certs))
    code = _run_main(monkeypatch, ["soon.com", "--critical-days", "7"])
    out = capsys.readouterr().out
    # Inside the critical window: status CRITICAL and exit code 4.
    assert "Status:         CRITICAL" in out
    assert code == 4


def test_main_critical_days_warning_stays_three(monkeypatch, capsys, make_cert):
    certs = {"soon.com": make_cert(san=["soon.com"], days_valid=20)}
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_fetch(certs))
    code = _run_main(monkeypatch, ["soon.com", "--critical-days", "7"])
    # Past the critical window but within the default 30-day warning window.
    assert code == 3


def test_main_critical_days_must_not_exceed_days(monkeypatch, capsys, make_cert):
    code = _run_main(monkeypatch, ["a.com", "--days", "10", "--critical-days", "20"])
    assert code == 2
    assert "less than or equal to --days" in capsys.readouterr().err


def test_main_critical_days_in_summary(monkeypatch, capsys, make_cert):
    certs = {"soon.com": make_cert(san=["soon.com"], days_valid=3)}
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_fetch(certs))
    _run_main(monkeypatch, ["soon.com", "--critical-days", "7", "--summary"])
    assert "1 critical" in capsys.readouterr().err


def _pem_bundle(*certs):
    from cryptography.hazmat.primitives import serialization

    return b"".join(c.public_bytes(serialization.Encoding.PEM) for c in certs)


def _count_certs(path):
    return path.read_bytes().count(b"-----BEGIN CERTIFICATE-----")


def test_main_export_chain_leaves_the_root_out_by_default(
    monkeypatch, tmp_path, make_chain
):
    leaf, intermediate, root = make_chain()
    bundle = tmp_path / "bundle.pem"
    bundle.write_bytes(_pem_bundle(leaf, intermediate, root))
    out_path = tmp_path / "chain.pem"

    code = _run_main(
        monkeypatch,
        ["--file", str(bundle), "--no-verify", "--export-chain", str(out_path)],
    )

    assert code == 0
    assert out_path.read_bytes() == _pem_bundle(leaf, intermediate)


def test_main_export_chain_include_root_adds_the_root(
    monkeypatch, tmp_path, make_chain
):
    leaf, intermediate, root = make_chain()
    bundle = tmp_path / "bundle.pem"
    bundle.write_bytes(_pem_bundle(leaf, intermediate, root))
    out_path = tmp_path / "chain.pem"
    argv = ["--file", str(bundle), "--no-verify", "--export-chain", str(out_path)]

    assert _run_main(monkeypatch, [*argv, "--include-root"]) == 0
    assert out_path.read_bytes() == _pem_bundle(leaf, intermediate, root)


def test_main_export_chain_warns_when_the_issuer_cannot_be_found(
    monkeypatch, capsys, tmp_path, make_chain
):
    leaf, _, _ = make_chain()
    cert_path = tmp_path / "leaf.pem"
    cert_path.write_bytes(_pem_bundle(leaf))
    out_path = tmp_path / "chain.pem"

    code = _run_main(
        monkeypatch,
        ["--file", str(cert_path), "--no-verify", "--export-chain", str(out_path)],
    )

    assert code == 0
    assert "chain incomplete" in capsys.readouterr().err
    assert _count_certs(out_path) == 1


@pytest.mark.parametrize(
    "extra",
    [
        ["leaf.example.com", "--export-chain", "chain.pem"],
        ["--include-root", "--file", "x.pem"],
    ],
)
def test_main_export_chain_rejects_bad_combinations(monkeypatch, extra):
    assert _run_main(monkeypatch, extra) == 2


def test_main_export_chain_verifies_the_chain_it_built(
    monkeypatch, capsys, tmp_path, make_chain
):
    leaf, intermediate, root = make_chain()
    issuers = {leaf.issuer: intermediate, intermediate.issuer: root}
    monkeypatch.setattr(
        "certinspect.revocation._fetch_issuer",
        lambda cert, timeout: issuers[cert.issuer],
    )
    cert_path = tmp_path / "leaf.pem"
    cert_path.write_bytes(_pem_bundle(leaf))
    cafile = tmp_path / "root.pem"
    cafile.write_bytes(_pem_bundle(root))
    argv = ["--file", str(cert_path), "--cafile", str(cafile), "--json"]

    assert _run_main(monkeypatch, argv) == 6
    capsys.readouterr()

    out_path = tmp_path / "chain.pem"
    assert _run_main(monkeypatch, [*argv, "--export-chain", str(out_path)]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["results"][0]["chain"]["trusted"] is True


def test_main_config_cli_overrides_conflicting_output_format(
    monkeypatch, capsys, tmp_path, make_cert
):
    cfg = tmp_path / "config.toml"
    cfg.write_text("csv = true\n", encoding="utf-8")
    cert_path = tmp_path / "cert.pem"
    cert_path.write_bytes(make_cert())

    assert (
        _run_main(
            monkeypatch,
            ["--config", str(cfg), "--json", "--no-verify", "--file", str(cert_path)],
        )
        == 0
    )
    data = json.loads(capsys.readouterr().out)
    assert data["schema_version"] == 2


def test_main_config_cli_overrides_conflicting_validity_option(
    monkeypatch, capsys, tmp_path, make_cert
):
    cfg = tmp_path / "config.toml"
    cfg.write_text("cab_forum = true\n", encoding="utf-8")
    cert_path = tmp_path / "cert.pem"
    cert_path.write_bytes(make_cert(days_valid=100))

    assert (
        _run_main(
            monkeypatch,
            [
                "--config",
                str(cfg),
                "--not-after-max",
                "50",
                "--no-verify",
                "--file",
                str(cert_path),
            ],
        )
        == 9
    )
    assert "exceeds the 50-day maximum" in capsys.readouterr().out


@pytest.mark.parametrize(
    "toml_body",
    [
        'days = "30"\n',
        'profile = "nonexistent"\n',
        "json = 1\n",
        'version = "1.0"\n',
    ],
)
def test_main_config_invalid_value_type_or_choice_exits_two(
    monkeypatch, tmp_path, toml_body
):
    cfg = tmp_path / "config.toml"
    cfg.write_text(toml_body, encoding="utf-8")
    assert _run_main(monkeypatch, ["--config", str(cfg), "example.com"]) == 2


def test_main_config_cli_no_proxy_overrides_config_proxy(
    monkeypatch, tmp_path, make_cert
):
    cfg = tmp_path / "config.toml"
    cfg.write_text('proxy = "http://corp:8080"\n', encoding="utf-8")
    seen: dict = {}

    def _fetch(host, port=443, timeout=5.0, **kwargs):
        seen.update(kwargs)
        return make_cert(san=[host]), {
            "tls_version": "TLSv1.3",
            "cipher": None,
            "chain": [],
        }

    monkeypatch.setattr("certinspect.cli.get_server_cert", _fetch)
    assert (
        _run_main(
            monkeypatch,
            ["--config", str(cfg), "--no-proxy", "--no-verify", "example.com"],
        )
        == 0
    )
    assert seen.get("no_proxy") is True
    assert "proxy" not in seen


@pytest.mark.parametrize(
    "bad_args",
    [
        ["--port", "0", "example.com"],
        ["--port", "70000", "example.com"],
        ["--timeout", "0", "example.com"],
        ["--timeout", "nan", "example.com"],
        ["--timeout", "inf", "example.com"],
        ["--connect-timeout", "-1", "example.com"],
        ["--connect-timeout", "nan", "example.com"],
        ["--read-timeout", "-1", "example.com"],
        ["--discover-timeout", "0", "example.com"],
        ["--discover-timeout", "inf", "example.com"],
        ["--retries", "-1", "example.com"],
        ["--concurrency", "0", "example.com"],
        ["--config", "", "example.com"],
    ],
)
def test_main_rejects_out_of_range_numeric_flags(monkeypatch, bad_args):
    assert _run_main(monkeypatch, bad_args) == 2


def test_main_ipv4_and_ipv6_pass_family_and_are_exclusive(monkeypatch, make_cert):
    import socket

    seen: list[int] = []

    def _fetch(host, port=443, timeout=5.0, **kwargs):
        seen.append(kwargs.get("family"))
        return make_cert(san=[host]), {
            "tls_version": "TLSv1.3",
            "cipher": None,
            "chain": [],
        }

    monkeypatch.setattr("certinspect.cli.get_server_cert", _fetch)
    assert _run_main(monkeypatch, ["-4", "--no-verify", "example.com"]) == 0
    assert _run_main(monkeypatch, ["-6", "--no-verify", "example.com"]) == 0
    assert seen == [socket.AF_INET, socket.AF_INET6]
    assert _run_main(monkeypatch, ["-4", "-6", "example.com"]) == 2
    assert _run_main(monkeypatch, ["-4", "--file", "cert.pem"]) == 2


def test_main_all_ips_inspects_each_backend_with_original_sni(
    monkeypatch, capsys, make_cert
):
    calls: list[tuple[str, str | None]] = []

    def _resolve(host, port=443, family=0):
        return ["192.0.2.1", "2001:db8::1"]

    def _fetch(host, port=443, timeout=5.0, **kwargs):
        calls.append((host, kwargs.get("servername")))
        # Second backend serves an expired cert to verify worst-code aggregation.
        cert = (
            make_cert(san=["example.com"])
            if host == "192.0.2.1"
            else make_cert(san=["example.com"], days_valid=-5, days_ago_start=365)
        )
        return cert, {"tls_version": "TLSv1.3", "cipher": None, "chain": []}

    monkeypatch.setattr("certinspect.cli.resolve_host_ips", _resolve)
    monkeypatch.setattr("certinspect.cli.get_server_cert", _fetch)
    code = _run_main(monkeypatch, ["--all-ips", "--no-verify", "--json", "example.com"])
    assert code == 4
    assert calls == [("192.0.2.1", "example.com"), ("2001:db8::1", "example.com")]
    data = json.loads(capsys.readouterr().out)
    assert [r["target"] for r in data["results"]] == [
        "example.com [192.0.2.1]",
        "example.com [2001:db8::1]",
    ]
    assert all(r["hostname_match"] is True for r in data["results"])


def test_main_all_ips_reports_dns_failure_and_rejects_file_or_export(
    monkeypatch, capsys
):
    def _boom(host, port=443, family=0):
        raise OSError("Name or service not known")

    monkeypatch.setattr("certinspect.cli.resolve_host_ips", _boom)
    assert _run_main(monkeypatch, ["--all-ips", "--no-verify", "missing.example"]) == 1
    assert "missing.example" in capsys.readouterr().err
    assert _run_main(monkeypatch, ["--all-ips", "--file", "cert.pem"]) == 2
    assert (
        _run_main(monkeypatch, ["--all-ips", "--export", "out.pem", "example.com"]) == 2
    )


def test_main_file_pkcs12_with_password_env_verifies_bundle(
    monkeypatch, capsys, tmp_path, make_chain
):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.serialization import pkcs12

    leaf, inter, root = make_chain()
    p12 = pkcs12.serialize_key_and_certificates(
        b"svc",
        None,
        leaf,
        [inter],
        serialization.BestAvailableEncryption(b"p12-pass"),
    )
    p12_path = tmp_path / "bundle.p12"
    p12_path.write_bytes(p12)
    ca_path = tmp_path / "root.pem"
    ca_path.write_bytes(root.public_bytes(serialization.Encoding.PEM))

    monkeypatch.setenv("TEST_P12_PASS", "p12-pass")
    code = _run_main(
        monkeypatch,
        [
            "--file",
            str(p12_path),
            "--password-env",
            "TEST_P12_PASS",
            "--cafile",
            str(ca_path),
            "--chain",
            "--json",
        ],
    )
    assert code == 0
    data = json.loads(capsys.readouterr().out)
    assert data["results"][0]["chain"]["trusted"] is True
    assert len(data["results"][0]["chain"]["certificates"]) == 2

    monkeypatch.delenv("TEST_P12_PASS", raising=False)
    assert (
        _run_main(
            monkeypatch,
            ["--file", str(p12_path), "--password-env", "TEST_P12_PASS"],
        )
        == 1
    )
    assert (
        _run_main(monkeypatch, ["--password-env", "TEST_P12_PASS", "example.com"]) == 2
    )


def test_main_markdown_and_sarif_output_flags(monkeypatch, capsys, tmp_path, make_cert):
    cert_path = tmp_path / "cert.pem"
    cert_path.write_bytes(make_cert(san=["example.com"], days_valid=10))

    assert (
        _run_main(monkeypatch, ["--markdown", "--no-verify", "--file", str(cert_path)])
        == 3
    )
    md = capsys.readouterr().out
    assert "| Target | Status |" in md
    assert "| EXPIRING |" in md

    assert (
        _run_main(monkeypatch, ["--sarif", "--no-verify", "--file", str(cert_path)])
        == 3
    )
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"][0]["ruleId"] == "CERT002"

    assert _run_main(monkeypatch, ["--markdown", "--sarif", "example.com"]) == 2


def test_main_check_legacy_tls_fails_when_deprecated_protocol_accepted(
    monkeypatch, capsys, make_cert
):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        lambda host, port=443, timeout=5.0, **kw: (
            make_cert(san=[host]),
            {"tls_version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "chain": []},
        ),
    )
    monkeypatch.setattr(
        "certinspect.cli.probe_legacy_tls", lambda *a, **kw: ["TLSv1", "TLSv1.1"]
    )
    code = _run_main(
        monkeypatch, ["--check-legacy-tls", "--no-verify", "--json", "example.com"]
    )
    assert code == 9
    data = json.loads(capsys.readouterr().out)
    assert data["results"][0]["connection"]["legacy_tls_accepted"] == [
        "TLSv1",
        "TLSv1.1",
    ]
    assert any(
        "deprecated TLS" in v for v in data["results"][0]["policy"]["violations"]
    )

    monkeypatch.setattr("certinspect.cli.probe_legacy_tls", lambda *a, **kw: [])
    assert (
        _run_main(monkeypatch, ["--check-legacy-tls", "--no-verify", "example.com"])
        == 0
    )
    assert "Legacy TLS:     disabled" in capsys.readouterr().out
    assert _run_main(monkeypatch, ["--check-legacy-tls", "--file", "cert.pem"]) == 2


def test_metrics_server_serves_cached_metrics_and_healthz():
    import threading
    import urllib.error
    import urllib.request
    from certinspect.server import create_metrics_server, parse_listen_address

    assert parse_listen_address(":9117") == ("127.0.0.1", 9117)
    assert parse_listen_address("0.0.0.0:9117") == ("0.0.0.0", 9117)
    assert parse_listen_address("[::1]:9117") == ("::1", 9117)
    with pytest.raises(ValueError):
        parse_listen_address(":99999")
    with pytest.raises(ValueError):
        parse_listen_address("[]:9117")
    with pytest.raises(ValueError):
        parse_listen_address("::1:9117")

    calls = 0

    def _collect() -> str:
        nonlocal calls
        calls += 1
        return f"certinspect_up 1 # run {calls}\n"

    # Bind ephemeral port via 127.0.0.1:0 by constructing after validation or port 0
    server = create_metrics_server("127.0.0.1:19117", _collect, interval=60.0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        with urllib.request.urlopen(f"{base}/healthz", timeout=2.0) as resp:
            assert resp.status == 200
            assert resp.read() == b"ok\n"
        with urllib.request.urlopen(f"{base}/metrics", timeout=2.0) as resp:
            assert resp.status == 200
            first = resp.read().decode()
        with urllib.request.urlopen(f"{base}/metrics", timeout=2.0) as resp:
            second = resp.read().decode()
        assert first == second
        assert calls == 1
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"{base}/unknown", timeout=2.0)
        assert exc_info.value.code == 404
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_main_serve_metrics_validates_address_and_interval(monkeypatch):
    assert _run_main(monkeypatch, ["--serve-metrics", "bad:addr", "example.com"]) == 2
    assert (
        _run_main(
            monkeypatch,
            ["--serve-metrics", ":9117", "--interval", "0", "example.com"],
        )
        == 2
    )
    assert (
        _run_main(
            monkeypatch,
            ["--serve-metrics", ":9117", "--json", "example.com"],
        )
        == 2
    )


def test_metrics_server_binds_ipv6_loopback():
    from certinspect.server import create_metrics_server

    server = create_metrics_server("[::1]:19118", lambda: "certinspect_up 1\n")
    try:
        assert server.server_address[0] == "::1"
        assert server.server_address[1] == 19118
    finally:
        server.server_close()


def test_main_malformed_target_reports_error_and_continues(
    monkeypatch, capsys, make_cert
):
    monkeypatch.setattr(
        "certinspect.cli.get_server_cert",
        lambda host, port=443, timeout=5.0, **kw: (
            make_cert(san=[host]),
            {"tls_version": "TLSv1.3", "cipher": None, "chain": []},
        ),
    )
    code = _run_main(
        monkeypatch, ["--no-verify", "--json", "bad.example:notaport", "good.example"]
    )
    assert code == 1
    captured = capsys.readouterr()
    assert "bad.example:notaport" in captured.err
    data = json.loads(captured.out)
    assert [r["target"] for r in data["results"]] == ["good.example"]


def test_main_serve_metrics_fails_fast_on_unset_password_env(monkeypatch, tmp_path):
    cert_path = tmp_path / "cert.p12"
    cert_path.write_bytes(b"placeholder")
    monkeypatch.delenv("MISSING_P12_ENV", raising=False)
    monkeypatch.setattr(
        "certinspect.cli.serve_metrics",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("should not start")),
    )
    assert (
        _run_main(
            monkeypatch,
            [
                "--serve-metrics",
                ":9117",
                "--file",
                str(cert_path),
                "--password-env",
                "MISSING_P12_ENV",
            ],
        )
        == 1
    )
    assert _run_main(monkeypatch, ["--serve-metrics", ":9117", "--file", "-"]) == 2
    assert (
        _run_main(
            monkeypatch,
            ["--serve-metrics", ":9117", "--export", "out.pem", "example.com"],
        )
        == 2
    )
    assert (
        _run_main(
            monkeypatch,
            ["--serve-metrics", ":9117", "--state-file", "st.json", "example.com"],
        )
        == 2
    )


def test_metrics_server_returns_500_when_collector_raises():
    import threading
    import urllib.error
    import urllib.request
    from certinspect.server import create_metrics_server

    def _boom() -> str:
        raise RuntimeError("collector exploded")

    server = create_metrics_server("127.0.0.1:19119", _boom, interval=60.0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen("http://127.0.0.1:19119/metrics", timeout=2.0)
        assert exc_info.value.code == 500
        body = exc_info.value.read().decode()
        assert body == "metrics collection failed\n"
        assert "collector exploded" not in body
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_metrics_server_readyz_meta_metrics_head_landing_and_gzip():
    import gzip
    import threading
    import urllib.error
    import urllib.request
    from certinspect.server import create_metrics_server

    server = create_metrics_server(
        "127.0.0.1:19120", lambda: 'certinspect_up{target="a"} 1\n', interval=60.0
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        # Before first collection: /healthz is 200, /readyz is 503.
        with urllib.request.urlopen(f"{base}/healthz", timeout=2.0) as resp:
            assert resp.status == 200
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"{base}/readyz", timeout=2.0)
        assert exc_info.value.code == 503

        # Landing page links to all endpoints.
        with urllib.request.urlopen(f"{base}/", timeout=2.0) as resp:
            assert resp.status == 200
            landing = resp.read().decode()
            assert "/metrics" in landing
            assert "/healthz" in landing
            assert "/readyz" in landing

        # First /metrics scrape warms the cache and flips /readyz to 200.
        with urllib.request.urlopen(f"{base}/metrics", timeout=2.0) as resp:
            assert resp.status == 200
            assert resp.headers.get("Content-Encoding") is None
            assert resp.headers.get("Vary") == "Accept-Encoding"
            plain = resp.read().decode()
        assert 'certinspect_up{target="a"} 1' in plain
        assert "certinspect_scrape_duration_seconds " in plain
        assert "certinspect_last_success_timestamp_seconds " in plain
        assert "certinspect_scrape_errors_total 0" in plain

        with urllib.request.urlopen(f"{base}/readyz", timeout=2.0) as resp:
            assert resp.status == 200
            assert resp.read() == b"ok\n"

        # Gzip compression when client advertises Accept-Encoding: gzip.
        req_gz = urllib.request.Request(
            f"{base}/metrics", headers={"Accept-Encoding": "gzip"}
        )
        with urllib.request.urlopen(req_gz, timeout=2.0) as resp:
            assert resp.status == 200
            assert resp.headers.get("Content-Encoding") == "gzip"
            decompressed = gzip.decompress(resp.read()).decode()
        assert decompressed == plain

        # Respect explicit q=0 rejection of gzip.
        req_no_gz = urllib.request.Request(
            f"{base}/metrics", headers={"Accept-Encoding": "gzip;q=0"}
        )
        with urllib.request.urlopen(req_no_gz, timeout=2.0) as resp:
            assert resp.headers.get("Content-Encoding") is None
            assert resp.read().decode() == plain

        # HEAD returns headers and empty body on /healthz, /readyz, /metrics.
        for path in ("/healthz", "/readyz", "/metrics"):
            head_req = urllib.request.Request(f"{base}{path}", method="HEAD")
            with urllib.request.urlopen(head_req, timeout=2.0) as resp:
                assert resp.status == 200
                assert int(resp.headers["Content-Length"]) > 0
                assert resp.read() == b""
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_metrics_cache_stale_while_revalidate_on_error_and_in_flight():
    import threading
    import time
    from certinspect.server import MetricsCache

    started = threading.Event()
    release = threading.Event()
    mode = "ok"

    def _collect() -> str:
        if mode == "ok":
            return "certinspect_up 1\n"
        if mode == "boom":
            raise RuntimeError("transient outage")
        started.set()
        release.wait(timeout=5.0)
        return "certinspect_up 2\n"

    cache = MetricsCache(_collect, interval=0.01)
    assert not cache.is_ready()
    first = cache.get()
    assert cache.is_ready()
    assert "certinspect_up 1" in first
    assert "certinspect_scrape_errors_total 0" in first

    # Subsequent refresh failure keeps serving stale payload and increments error counter.
    mode = "boom"
    time.sleep(0.02)
    stale_after_err = cache.get()
    assert "certinspect_up 1" in stale_after_err
    assert "certinspect_scrape_errors_total 1" in stale_after_err

    # While a slow refresh is in flight, get() returns the stale snapshot immediately.
    mode = "slow"
    time.sleep(0.02)
    bg = threading.Thread(target=cache.refresh, daemon=True)
    bg.start()
    assert started.wait(timeout=2.0)

    t0 = time.monotonic()
    during_refresh = cache.get()
    elapsed = time.monotonic() - t0
    assert elapsed < 0.5
    assert "certinspect_up 1" in during_refresh

    release.set()
    bg.join(timeout=2.0)
    updated = cache.get()
    assert "certinspect_up 2" in updated


def test_serve_metrics_reloads_input_on_sighup(monkeypatch, tmp_path):
    import os
    import signal
    import threading
    import time

    if not hasattr(signal, "SIGHUP"):
        pytest.skip("SIGHUP not available on this platform")

    hosts_file = tmp_path / "hosts.txt"
    hosts_file.write_text("first.example\n", encoding="utf-8")

    seen: list[list[str]] = []
    first_done = threading.Event()
    second_done = threading.Event()

    def _fake_inspect_all(_args, host_targets, _file_targets, **_kw):
        seen.append(list(host_targets))
        if len(seen) == 1:
            first_done.set()
        elif "second.example" in host_targets:
            second_done.set()
        return [], [(h, "stub") for h in host_targets], [1 for _ in host_targets]

    monkeypatch.setattr("certinspect.cli._inspect_all", _fake_inspect_all)

    def _driver() -> None:
        assert first_done.wait(timeout=3.0)
        hosts_file.write_text("second.example\n", encoding="utf-8")
        os.kill(os.getpid(), signal.SIGHUP)
        assert second_done.wait(timeout=3.0)
        time.sleep(0.05)
        os.kill(os.getpid(), signal.SIGTERM)

    driver = threading.Thread(target=_driver, daemon=True)
    driver.start()
    code = _run_main(
        monkeypatch,
        [
            "--serve-metrics",
            "127.0.0.1:19121",
            "--interval",
            "300",
            "--input",
            str(hosts_file),
        ],
    )
    driver.join(timeout=2.0)
    assert code == 0
    assert seen[0] == ["first.example"]
    assert any(batch == ["second.example"] for batch in seen[1:])


def test_main_alpn_flag_validation_and_output(monkeypatch, capsys, make_cert):
    assert _run_main(monkeypatch, ["--alpn", "h2", "--file", "cert.pem"]) == 2
    assert _run_main(monkeypatch, ["--alpn", " , ", "example.com"]) == 2
    assert _run_main(monkeypatch, ["--alpn", "h2,,http/1.1", "example.com"]) == 2

    captured_kwargs: list[dict] = []

    def _fake_get(host, port=443, timeout=5.0, **kw):
        captured_kwargs.append(kw)
        return (
            make_cert(san=[host]),
            {
                "tls_version": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384",
                "chain": [],
                "alpn": "h2",
            },
        )

    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_get)
    code = _run_main(
        monkeypatch, ["--no-verify", "--alpn", "h2,http/1.1", "example.com"]
    )
    assert code == 0
    assert captured_kwargs[-1]["alpn"] == ("h2", "http/1.1")
    out = capsys.readouterr().out
    assert "ALPN:           h2" in out

    code_json = _run_main(
        monkeypatch,
        ["--no-verify", "--alpn", "h2", "--json", "--schema", "2", "example.com"],
    )
    assert code_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["results"][0]["connection"]["alpn"] == "h2"


def test_metrics_server_releases_semaphore_if_thread_spawn_fails(monkeypatch):
    import http.server
    from certinspect.server import create_metrics_server

    server = create_metrics_server("127.0.0.1:19122", lambda: "certinspect_up 1\n")
    try:

        def _fail_spawn(self, request, client_address):
            raise RuntimeError("cannot start thread")

        monkeypatch.setattr(
            http.server.ThreadingHTTPServer, "process_request", _fail_spawn
        )
        with pytest.raises(RuntimeError, match="cannot start thread"):
            server.process_request(object(), ("127.0.0.1", 12345))  # type: ignore[arg-type]
        # Semaphore permit must have been released so full capacity remains.
        assert server._conn_semaphore._value == 64
    finally:
        server.server_close()


def test_metrics_server_json_log_format(capsys):
    from certinspect.server import MetricsCache

    def _boom() -> str:
        raise RuntimeError("boom")

    cache = MetricsCache(_boom, interval=60.0, log_format="json")
    assert cache.refresh(raise_on_error=False) is False
    err_lines = capsys.readouterr().err.strip().splitlines()
    assert len(err_lines) == 1
    record = json.loads(err_lines[0])
    assert record["level"] == "error"
    assert record["event"] == "metrics_collection_failed"
    assert record["error"] == "boom"
    assert "ts" in record


def test_main_inventory_per_target_options_and_validation(
    monkeypatch, capsys, tmp_path, make_cert
):
    assert _run_main(monkeypatch, ["--inventory", "inv.toml", "--file", "c.pem"]) == 2
    assert _run_main(monkeypatch, ["--crl-file", "ca.crl", "--no-verify", "a.com"]) == 2

    bad_inv = tmp_path / "bad.toml"
    bad_inv.write_text(
        '[[targets]]\ntarget = "a.com"\nunknown_key = 1\n', encoding="utf-8"
    )
    assert _run_main(monkeypatch, ["--inventory", str(bad_inv)]) == 1

    inv = tmp_path / "inventory.toml"
    inv.write_text(
        "[[targets]]\n"
        'target = "db.internal"\n'
        'label = "prod-pg"\n'
        'starttls = "postgres"\n'
        "verify = false\n"
        "\n"
        "[[targets]]\n"
        'target = "10.0.0.5"\n'
        "port = 8443\n"
        'servername = "api.example.com"\n'
        'alpn = ["h2", "http/1.1"]\n'
        "verify = false\n",
        encoding="utf-8",
    )

    calls: list[tuple[str, int, dict]] = []

    def _fake_get(host, port=443, timeout=5.0, **kw):
        calls.append((host, port, kw))
        return (
            make_cert(san=[kw.get("servername") or host]),
            {
                "tls_version": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384",
                "chain": [],
                "alpn": "h2" if kw.get("alpn") else None,
            },
        )

    monkeypatch.setattr("certinspect.cli.get_server_cert", _fake_get)
    code = _run_main(monkeypatch, ["--inventory", str(inv), "--json", "--schema", "2"])
    assert code == 0
    assert calls[0][0] == "db.internal"
    assert calls[0][1] == 5432
    assert calls[0][2]["starttls"] == "postgres"
    assert calls[1][0] == "10.0.0.5"
    assert calls[1][1] == 8443
    assert calls[1][2]["servername"] == "api.example.com"
    assert calls[1][2]["alpn"] == ("h2", "http/1.1")
    doc = json.loads(capsys.readouterr().out)
    assert [r["target"] for r in doc["results"]] == ["prod-pg", "10.0.0.5"]
    assert doc["results"][1]["connection"]["alpn"] == "h2"


def test_offline_crl_file_checks_without_network(monkeypatch, tmp_path):
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    from certinspect import revocation
    from certinspect.exit_codes import RevocationStatus

    now = datetime.now(timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Offline CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    good_leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "good")]))
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(100)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=90))
        .sign(ca_key, hashes.SHA256())
    )
    revoked_leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "revoked")]))
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(200)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=90))
        .sign(ca_key, hashes.SHA256())
    )
    revoked_entry = (
        x509.RevokedCertificateBuilder()
        .serial_number(200)
        .revocation_date(now - timedelta(hours=1))
        .build()
    )
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_name)
        .last_update(now - timedelta(hours=1))
        .next_update(now + timedelta(days=7))
        .add_revoked_certificate(revoked_entry)
        .sign(ca_key, hashes.SHA256())
    )
    crl_path = tmp_path / "ca.crl"
    crl_path.write_bytes(crl.public_bytes(serialization.Encoding.PEM))

    # Network fetch must never be called when crl_files is provided.
    monkeypatch.setattr(
        revocation,
        "fetch",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("network call")),
    )
    status_good, detail_good = revocation.check_revocation(
        good_leaf, issuer=ca_cert, crl_files=[str(crl_path)]
    )
    assert status_good == RevocationStatus.GOOD
    assert detail_good == "via local CRL"

    status_rev, detail_rev = revocation.check_revocation(
        revoked_leaf, issuer=ca_cert, crl_files=[str(crl_path)]
    )
    assert status_rev == RevocationStatus.REVOKED
    assert detail_rev and "via local CRL" in detail_rev
