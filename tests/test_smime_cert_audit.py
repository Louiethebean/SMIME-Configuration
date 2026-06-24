import os
import sys
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))

from smime_cert_audit import (  # noqa: E402
    inspect_cert_file,
    scan_directory,
    sort_by_urgency,
    to_markdown,
)


def _make_cert(tmp_path, filename, days_valid, common_name="test.example.com"):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(timezone.utc)
    not_before = now - timedelta(days=max(2, -days_valid + 1))
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(now + timedelta(days=days_valid))
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=True,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    )
    cert = builder.sign(key, hashes.SHA256())
    path = tmp_path / filename
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return path


def test_inspect_valid_cert(tmp_path):
    path = _make_cert(tmp_path, "valid.pem", days_valid=365, common_name="alice@example.com")
    info = inspect_cert_file(path)
    assert info.error is None
    assert info.status == "OK"
    assert "alice@example.com" in info.subject
    assert "digital_signature" in info.key_usages


def test_inspect_expired_cert(tmp_path):
    path = _make_cert(tmp_path, "expired.pem", days_valid=-10)
    info = inspect_cert_file(path)
    assert info.status == "EXPIRED"
    assert info.days_remaining < 0


def test_inspect_expiring_soon_cert(tmp_path):
    path = _make_cert(tmp_path, "soon.pem", days_valid=10)
    info = inspect_cert_file(path)
    assert info.status == "EXPIRING SOON"


def test_inspect_unparseable_file(tmp_path):
    path = tmp_path / "not_a_cert.pem"
    path.write_text("this is not a certificate")
    info = inspect_cert_file(path)
    assert info.error is not None


def test_scan_directory_finds_all_certs(tmp_path):
    _make_cert(tmp_path, "a.pem", days_valid=365)
    _make_cert(tmp_path, "b.crt", days_valid=5)
    certs = scan_directory(str(tmp_path))
    assert len(certs) == 2


def test_sort_by_urgency_puts_expired_first(tmp_path):
    _make_cert(tmp_path, "valid.pem", days_valid=365)
    _make_cert(tmp_path, "expired.pem", days_valid=-5)
    certs = scan_directory(str(tmp_path))
    ranked = sort_by_urgency(certs)
    assert ranked[0].status == "EXPIRED"


def test_to_markdown_no_certs():
    md = to_markdown([])
    assert "No certificates found" in md


def test_to_markdown_reports_expiring_count(tmp_path):
    _make_cert(tmp_path, "soon.pem", days_valid=5)
    certs = scan_directory(str(tmp_path))
    md = to_markdown(certs, warn_days=30)
    assert "Expiring within 30 days or already expired:** 1" in md
