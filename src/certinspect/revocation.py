"""Certificate revocation checking via OCSP and CRL.

Given a certificate (and, ideally, its issuer) determine whether it has been
revoked, trying OCSP first and falling back to the CRL distribution points.
Both soft-fail like a browser when no authoritative answer is available. An
OCSP response or CRL is only believed once its signature has been verified
against the certificate's issuer. The
HTTP transport is the SSRF-guarded client in :mod:`certinspect.httpfetch`.
"""

from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from typing import cast, get_args

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import (
    dsa,
    ec,
    ed448,
    ed25519,
    padding,
    rsa,
)
from cryptography.hazmat.primitives.asymmetric.types import (
    CertificateIssuerPublicKeyTypes,
)
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID, SignatureAlgorithmOID

from certinspect.exit_codes import RevocationStatus
from certinspect.httpfetch import fetch
from certinspect.parser import aia_urls, is_ca_certificate

_SIGNING_KEY_TYPES = get_args(CertificateIssuerPublicKeyTypes)

# Clock-skew tolerance when judging whether an OCSP response or CRL is still fresh.
_REVOCATION_CLOCK_SKEW = timedelta(minutes=5)


class _UnusableRevocationData(Exception):
    """An OCSP response or CRL that cannot back a verdict; the message says why."""


def _signed_by(cert: x509.Certificate, issuer: x509.Certificate) -> bool:
    """Return True if ``issuer`` is named as, and signed, ``cert``'s issuer."""
    try:
        cert.verify_directly_issued_by(issuer)
    except (InvalidSignature, TypeError, ValueError):
        return False
    return True


def _fetch_issuer(cert: x509.Certificate, timeout: float) -> x509.Certificate | None:
    """Download the issuer certificate via the AIA "CA Issuers" URL.

    The download is untrusted input, so a certificate is kept only if it really
    signed ``cert``. Return None when no usable issuer can be retrieved.
    """
    _, issuer_urls = aia_urls(cert)
    for url in issuer_urls:
        try:
            candidate = x509.load_der_x509_certificate(fetch(url, timeout=timeout))
        except (OSError, ValueError):
            continue
        if _signed_by(cert, candidate):
            return candidate
    return None


def complete_chain(
    certs: list[x509.Certificate],
    timeout: float,
    max_depth: int = 10,
    anchors: list[x509.Certificate] | None = None,
) -> tuple[list[x509.Certificate], bool]:
    """Build the chain for ``certs[0]``, downloading missing issuers via AIA.

    ``certs`` is a bundle with the leaf first; the other certificates are used
    as issuers first, then the trusted ``anchors`` (the trust store's roots,
    which covers a cross-signed certificate that carries no "CA Issuers" URL),
    and only then is anything downloaded. Every link is checked by signature
    (see ``_signed_by``), so a bad download is never trusted. Return
    ``(chain, complete)``: the chain leaf first, up to and including a
    self-signed root when one is reached, and False when an issuer could not be
    found or ``max_depth`` was exceeded.
    """
    chain = [certs[0]]
    pool = certs[1:] + (anchors or [])
    while len(chain) < max_depth:
        current = chain[-1]
        if _signed_by(current, current):
            return chain, True
        issuer = next((c for c in pool if _signed_by(current, c)), None)
        if issuer is None:
            issuer = _fetch_issuer(current, timeout)
        if issuer is None or issuer in chain:
            return chain, False
        chain.append(issuer)
    return chain, False


def _crl_urls(cert: x509.Certificate) -> list[str]:
    """Return the HTTP(S) CRL distribution-point URLs from the certificate.

    Only ``http``/``https`` distribution points are returned (LDAP and other
    schemes are skipped). The list is empty when the CRLDistributionPoints
    extension is absent or carries no usable URL.
    """
    try:
        dps = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    except x509.ExtensionNotFound:
        return []

    urls: list[str] = []
    for dp in dps:
        for name in dp.full_name or []:
            value = getattr(name, "value", None)
            if isinstance(value, str) and value.lower().startswith(
                ("http://", "https://")
            ):
                urls.append(value)
    return urls


def _require_fresh_ocsp_response(response: ocsp.OCSPResponse) -> None:
    """Raise when the OCSP response is outside its validity window.

    A response whose ``nextUpdate`` is already in the past (or whose
    ``thisUpdate`` lies in the future) may be a replayed or stale answer and
    must not back a trusted GOOD verdict; a small clock-skew tolerance is
    allowed. Missing timestamps or parse errors raise nothing ("cannot tell"),
    preserving the browser-like soft-fail behaviour.
    """
    now = datetime.now(timezone.utc)
    try:
        this_update = response.this_update_utc
        next_update = response.next_update_utc
    except (ValueError, AttributeError):
        return
    if this_update is not None and this_update - _REVOCATION_CLOCK_SKEW > now:
        raise _UnusableRevocationData(
            f"OCSP response not yet valid (thisUpdate {this_update})"
        )
    if next_update is not None and next_update + _REVOCATION_CLOCK_SKEW < now:
        raise _UnusableRevocationData(
            f"OCSP response is stale (nextUpdate {next_update})"
        )


def _verify_signature(
    public_key,
    signature: bytes,
    data: bytes,
    hash_algorithm,
    signature_algorithm_oid: x509.ObjectIdentifier | None = None,
) -> None:
    """Verify ``signature`` over ``data``; raise InvalidSignature if it is wrong."""
    if isinstance(public_key, rsa.RSAPublicKey):
        if signature_algorithm_oid == SignatureAlgorithmOID.RSASSA_PSS:
            rsa_padding: padding.AsymmetricPadding = padding.PSS(
                mgf=padding.MGF1(hash_algorithm),
                salt_length=padding.PSS.AUTO,
            )
        else:
            rsa_padding = padding.PKCS1v15()
        public_key.verify(signature, data, rsa_padding, hash_algorithm)
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        public_key.verify(signature, data, ec.ECDSA(hash_algorithm))
    elif isinstance(public_key, dsa.DSAPublicKey):
        public_key.verify(signature, data, hash_algorithm)
    elif isinstance(public_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        public_key.verify(signature, data)
    else:
        raise TypeError(f"unsupported public key type {type(public_key).__name__}")


def _names_responder(response: ocsp.OCSPResponse, cert: x509.Certificate) -> bool:
    """Return True if the response's ResponderID designates ``cert``."""
    if response.responder_name is not None:
        return response.responder_name == cert.subject
    key_id = x509.SubjectKeyIdentifier.from_public_key(cert.public_key()).digest
    return response.responder_key_hash == key_id


def _has_ocsp_signing(cert: x509.Certificate) -> bool:
    """Return True if the certificate carries the id-kp-OCSPSigning EKU."""
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        return False
    return ExtendedKeyUsageOID.OCSP_SIGNING in eku


def _ocsp_signer(
    response: ocsp.OCSPResponse, issuer: x509.Certificate
) -> x509.Certificate | None:
    """Return the certificate authorized to sign ``response``, or None.

    That is the issuer itself or, per RFC 6960 section 4.2.2.2, a delegated
    responder certificate embedded in the response, issued directly by the
    issuer, carrying the id-kp-OCSPSigning EKU and currently valid.
    """
    if _names_responder(response, issuer):
        return issuer
    now = datetime.now(timezone.utc)
    for candidate in response.certificates:
        if (
            _names_responder(response, candidate)
            and _signed_by(candidate, issuer)
            and _has_ocsp_signing(candidate)
            and candidate.not_valid_before_utc <= now <= candidate.not_valid_after_utc
        ):
            return candidate
    return None


def _authenticate_ocsp_response(
    response: ocsp.OCSPResponse,
    request: ocsp.OCSPRequest,
    issuer: x509.Certificate,
) -> None:
    """Raise unless ``response`` authentically answers ``request``.

    The response must be about the requested certificate (a genuine answer for
    another certificate of the same CA could otherwise be replayed) and be
    validly signed by an authorized responder.
    """
    if (
        response.serial_number != request.serial_number
        or response.issuer_name_hash != request.issuer_name_hash
        or response.issuer_key_hash != request.issuer_key_hash
    ):
        raise _UnusableRevocationData("OCSP response is for a different certificate")
    signer = _ocsp_signer(response, issuer)
    if signer is None:
        raise _UnusableRevocationData(
            "OCSP response is not signed by the issuer or an authorized responder"
        )
    try:
        _verify_signature(
            signer.public_key(),
            response.signature,
            response.tbs_response_bytes,
            response.signature_hash_algorithm,
            response.signature_algorithm_oid,
        )
    except UnsupportedAlgorithm as err:
        raise _UnusableRevocationData(
            "OCSP response uses an unsupported signature algorithm"
        ) from err
    except (InvalidSignature, TypeError, ValueError) as err:
        raise _UnusableRevocationData("OCSP response signature is invalid") from err


def _check_ocsp(
    cert: x509.Certificate,
    issuer: x509.Certificate | None,
    timeout: float,
) -> tuple[RevocationStatus, str | None]:
    """Check revocation via OCSP. See ``check_revocation`` for the status set."""
    ocsp_urls, _ = aia_urls(cert)
    if not ocsp_urls:
        return RevocationStatus.UNAVAILABLE, "no OCSP responder in AIA extension"
    if issuer is None:
        return (
            RevocationStatus.UNAVAILABLE,
            "issuer certificate could not be retrieved",
        )

    # OCSP CertID conventionally uses SHA-1 for the issuer name/key hashes;
    # many responders reject other digests.
    builder = ocsp.OCSPRequestBuilder().add_certificate(cert, issuer, hashes.SHA1())
    request = builder.build()
    der_request = request.public_bytes(serialization.Encoding.DER)

    last_error = "OCSP request failed"
    for url in ocsp_urls:
        try:
            raw = fetch(url, data=der_request, timeout=timeout)
        except (OSError, ValueError) as err:
            last_error = f"OCSP request failed: {err}"
            continue

        # Parsing must soft-fail too: some responders (e.g. DigiCert/GitHub) return
        # a BasicOCSPResponse whose signatureAlgorithm the strict ASN.1 parser
        # rejects with a ValueError. A malformed response must not abort the whole
        # inspection — try the next responder or let the CRL fallback take over.
        try:
            response = ocsp.load_der_ocsp_response(raw)
            if response.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
                last_error = f"OCSP response status: {response.response_status.name}"
                continue
            # An unauthenticated REVOKED is ignored too, or an attacker could
            # get healthy certificates reported as revoked.
            _authenticate_ocsp_response(response, request, issuer)
            status = response.certificate_status
            if status == ocsp.OCSPCertStatus.GOOD:
                _require_fresh_ocsp_response(response)
        except _UnusableRevocationData as err:
            last_error = str(err)
            continue
        except ValueError as err:
            last_error = f"OCSP response could not be parsed: {err}"
            continue

        if status == ocsp.OCSPCertStatus.GOOD:
            return RevocationStatus.GOOD, None
        if status == ocsp.OCSPCertStatus.REVOKED:
            when = getattr(response, "revocation_time_utc", None)
            return RevocationStatus.REVOKED, f"revoked at {when}" if when else "revoked"
        return RevocationStatus.UNKNOWN, "responder does not know this certificate"

    return RevocationStatus.UNAVAILABLE, last_error


def _load_crl(raw: bytes) -> x509.CertificateRevocationList | None:
    """Parse a CRL from DER or PEM bytes, or return None when neither works."""
    try:
        return x509.load_der_x509_crl(raw)
    except ValueError:
        try:
            return x509.load_pem_x509_crl(raw)
        except ValueError:
            return None


def _require_fresh_crl(crl: x509.CertificateRevocationList) -> None:
    """Raise when a CRL is outside its validity window."""
    now = datetime.now(timezone.utc)
    try:
        last_update = crl.last_update_utc
        next_update = crl.next_update_utc
    except (ValueError, AttributeError):
        return
    if last_update is not None and last_update - _REVOCATION_CLOCK_SKEW > now:
        raise _UnusableRevocationData(
            f"CRL is not yet valid (lastUpdate {last_update})"
        )
    if next_update is not None and next_update + _REVOCATION_CLOCK_SKEW < now:
        raise _UnusableRevocationData(f"CRL is stale (nextUpdate {next_update})")


def _authenticate_crl(
    crl: x509.CertificateRevocationList,
    cert: x509.Certificate,
    issuer: x509.Certificate,
) -> None:
    """Raise unless ``crl`` is issuer's, validly signed and able to cover ``cert``.

    A CRL cannot cover ``cert`` when it is indirect, attribute-only, CA-only
    (for an end-entity) or user-only (for a CA), or when it carries a critical
    extension we do not understand (RFC 5280 sections 5.2 and 6.3.3).
    """
    if crl.issuer != cert.issuer:
        raise _UnusableRevocationData("CRL is from a different issuer")
    issuer_key = issuer.public_key()
    # A key-agreement key (X25519, X448, ML-KEM) cannot have signed anything.
    if not isinstance(issuer_key, _SIGNING_KEY_TYPES):
        raise _UnusableRevocationData("the issuer key cannot sign a CRL")
    if not crl.is_signature_valid(cast(CertificateIssuerPublicKeyTypes, issuer_key)):
        raise _UnusableRevocationData("CRL signature is invalid")
    is_ca = is_ca_certificate(cert)
    for extension in crl.extensions:
        value = extension.value
        if isinstance(value, x509.IssuingDistributionPoint):
            if (
                value.indirect_crl
                or value.only_contains_attribute_certs
                or (value.only_contains_ca_certs and not is_ca)
                or (value.only_contains_user_certs and is_ca)
            ):
                raise _UnusableRevocationData(
                    "CRL scope does not cover the certificate"
                )
        elif extension.critical and not isinstance(value, x509.DeltaCRLIndicator):
            raise _UnusableRevocationData(
                f"CRL has an unsupported critical extension {extension.oid.dotted_string}"
            )


def _crl_is_partial(crl: x509.CertificateRevocationList) -> bool:
    """Return True if the CRL can prove revocation but not its absence.

    That is a delta CRL, or one limited to some revocation reasons: a serial
    missing from it does not mean the certificate is not revoked.
    """
    for extension in crl.extensions:
        value = extension.value
        if isinstance(value, x509.DeltaCRLIndicator):
            return True
        if isinstance(value, x509.IssuingDistributionPoint) and value.only_some_reasons:
            return True
    return False


def _check_crl_bytes(
    cert: x509.Certificate,
    issuer: x509.Certificate,
    raw: bytes,
    *,
    source: str,
) -> tuple[RevocationStatus, str | None]:
    crl = _load_crl(raw)
    if crl is None:
        return RevocationStatus.UNAVAILABLE, None
    try:
        _authenticate_crl(crl, cert, issuer)
        partial = _crl_is_partial(crl)
    except (_UnusableRevocationData, TypeError, ValueError):
        return RevocationStatus.UNAVAILABLE, None

    revoked = crl.get_revoked_certificate_by_serial_number(cert.serial_number)
    if revoked is not None:
        when = getattr(revoked, "revocation_date_utc", None)
        detail = f"revoked at {when}" if when else "revoked"
        return RevocationStatus.REVOKED, f"{detail} ({source})"
    if partial:
        return RevocationStatus.UNAVAILABLE, None
    try:
        _require_fresh_crl(crl)
    except _UnusableRevocationData as err:
        return RevocationStatus.UNAVAILABLE, str(err)
    return RevocationStatus.GOOD, source


def _check_crl_files(
    cert: x509.Certificate,
    issuer: x509.Certificate | None,
    crl_files: Sequence[str],
) -> tuple[RevocationStatus, str | None]:
    """Check revocation strictly against local PEM/DER CRL files (air-gapped)."""
    if issuer is None:
        return (
            RevocationStatus.UNAVAILABLE,
            "local CRL cannot be verified without the issuer certificate",
        )
    last_detail: str | None = None
    for path in crl_files:
        try:
            with open(path, "rb") as f:
                raw = f.read()
        except OSError as err:
            last_detail = f"could not read CRL file {path}: {err}"
            continue
        status, detail = _check_crl_bytes(cert, issuer, raw, source="via local CRL")
        if status != RevocationStatus.UNAVAILABLE:
            return status, detail
        if detail:
            last_detail = detail
    return RevocationStatus.UNAVAILABLE, (
        last_detail or "no usable local CRL matched this certificate"
    )


def _check_crl(
    cert: x509.Certificate,
    issuer: x509.Certificate | None,
    timeout: float,
) -> tuple[RevocationStatus, str | None]:
    """Check revocation via the certificate's CRL distribution points.

    Download each CRL in turn and look up the certificate's serial number. A
    CRL is used only if it names the certificate's issuer, its signature
    verifies against ``issuer`` and its scope can cover the certificate, so
    without a known issuer no CRL is trusted. A partial CRL (delta, or limited
    to some reasons) can prove REVOKED but not GOOD. The first CRL that yields
    a verdict wins; otherwise the status is UNAVAILABLE (soft-fail).
    """
    urls = _crl_urls(cert)
    if not urls:
        return RevocationStatus.UNAVAILABLE, "no CRL distribution point in extension"
    if issuer is None:
        return (
            RevocationStatus.UNAVAILABLE,
            "CRL cannot be verified without the issuer certificate",
        )

    for url in urls:
        try:
            raw = fetch(url, timeout=timeout)
        except (OSError, ValueError):
            continue
        status, detail = _check_crl_bytes(cert, issuer, raw, source="via CRL")
        if status != RevocationStatus.UNAVAILABLE:
            return status, detail
        if detail is not None:
            return RevocationStatus.UNAVAILABLE, detail

    return RevocationStatus.UNAVAILABLE, "no usable CRL could be retrieved"


def check_revocation(
    cert: x509.Certificate,
    timeout: float = 5.0,
    issuer: x509.Certificate | None = None,
    *,
    crl_files: Sequence[str] | None = None,
) -> tuple[RevocationStatus, str | None]:
    """Check the certificate's revocation status via OCSP, then CRL.

    Return ``(status, detail)`` where status is a ``RevocationStatus``:

    * GOOD — the certificate is confirmed valid.
    * REVOKED — the certificate is confirmed revoked.
    * UNKNOWN — the OCSP responder does not know this certificate.
    * UNAVAILABLE — neither OCSP nor CRL gave an answer (soft-fail,
      like a browser).

    When ``crl_files`` is provided, only those local PEM/DER CRL files are
    consulted (no network OCSP/CRL or AIA issuer fetches are performed),
    supporting air-gapped environments.

    Otherwise OCSP is tried first, with the certificate's CRL distribution
    points queried as a fallback. When ``issuer`` is provided (e.g. from the
    verified TLS chain) it is used directly; otherwise the issuer is downloaded
    via the AIA "CA Issuers" URL. Either way an issuer that did not sign
    ``cert`` is discarded, since every OCSP/CRL signature check is anchored on
    it.
    """
    if issuer is not None and not _signed_by(cert, issuer):
        issuer = None
    if crl_files:
        return _check_crl_files(cert, issuer, crl_files)
    if issuer is None:
        issuer = _fetch_issuer(cert, timeout)

    status, detail = _check_ocsp(cert, issuer, timeout)
    if status != RevocationStatus.UNAVAILABLE:
        return status, detail

    crl_status, crl_detail = _check_crl(cert, issuer, timeout)
    if crl_status != RevocationStatus.UNAVAILABLE:
        return crl_status, crl_detail

    # Both soft-failed: report the OCSP reason, which is usually the more
    # informative of the two.
    return status, detail
