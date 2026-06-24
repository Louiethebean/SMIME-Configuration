#!/usr/bin/env python3
"""Audit a directory of S/MIME certificates for expiry and key usage.

Usage:
    python smime_cert_audit.py /path/to/certs/ [--warn-days 30] [--format md|csv]
"""
import argparse
import csv
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from cryptography import x509
from cryptography.hazmat.backends import default_backend


@dataclass
class CertInfo:
    path: str
    subject: str
    issuer: str
    not_valid_after: datetime
    not_valid_before: datetime
    is_ca: bool
    key_usages: List[str]
    error: Optional[str] = None

    @property
    def days_remaining(self) -> int:
        now = datetime.now(timezone.utc)
        return (self.not_valid_after - now).days

    @property
    def status(self) -> str:
        days = self.days_remaining
        if days < 0:
            return "EXPIRED"
        if days <= 30:
            return "EXPIRING SOON"
        return "OK"


def _load_cert(data: bytes):
    try:
        return x509.load_pem_x509_certificate(data, default_backend())
    except ValueError:
        return x509.load_der_x509_certificate(data, default_backend())


def _key_usages(cert) -> List[str]:
    try:
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        return []

    usages = []
    for attr in (
        "digital_signature",
        "content_commitment",
        "key_encipherment",
        "data_encipherment",
        "key_agreement",
        "key_cert_sign",
        "crl_sign",
    ):
        if getattr(ku, attr, False):
            usages.append(attr)
    return usages


def inspect_cert_file(path: Path) -> CertInfo:
    try:
        data = path.read_bytes()
        cert = _load_cert(data)
        is_ca = False
        try:
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
            is_ca = bc.ca
        except x509.ExtensionNotFound:
            pass

        return CertInfo(
            path=str(path),
            subject=cert.subject.rfc4514_string(),
            issuer=cert.issuer.rfc4514_string(),
            not_valid_after=cert.not_valid_after_utc,
            not_valid_before=cert.not_valid_before_utc,
            is_ca=is_ca,
            key_usages=_key_usages(cert),
        )
    except Exception as exc:  # noqa: BLE001 - surface any parse failure as a finding
        return CertInfo(
            path=str(path),
            subject="",
            issuer="",
            not_valid_after=datetime.now(timezone.utc),
            not_valid_before=datetime.now(timezone.utc),
            is_ca=False,
            key_usages=[],
            error=str(exc),
        )


def scan_directory(directory: str) -> List[CertInfo]:
    cert_paths = []
    for ext in ("*.pem", "*.crt", "*.cer", "*.der"):
        cert_paths.extend(Path(directory).rglob(ext))
    return [inspect_cert_file(p) for p in sorted(cert_paths)]


def sort_by_urgency(certs: List[CertInfo]) -> List[CertInfo]:
    return sorted(certs, key=lambda c: (c.error is not None, c.days_remaining))


def to_markdown(certs: List[CertInfo], warn_days: int = 30) -> str:
    if not certs:
        return "# S/MIME Certificate Audit\n\nNo certificates found.\n"

    lines = ["# S/MIME Certificate Audit", ""]
    expiring = [c for c in certs if c.error is None and c.days_remaining <= warn_days]
    errored = [c for c in certs if c.error is not None]
    lines.append(f"**Total certificates scanned:** {len(certs)}")
    lines.append(f"**Expiring within {warn_days} days or already expired:** {len(expiring)}")
    if errored:
        lines.append(f"**Unparseable files:** {len(errored)}")
    lines.append("")
    lines.append("| Status | Days Left | Subject | Issuer | Key Usage | File |")
    lines.append("|---|---|---|---|---|---|")
    for c in certs:
        if c.error:
            lines.append(f"| ERROR | - | - | - | - | {c.path} ({c.error}) |")
            continue
        usage = ", ".join(c.key_usages) if c.key_usages else "-"
        lines.append(f"| {c.status} | {c.days_remaining} | {c.subject} | {c.issuer} | {usage} | {c.path} |")
    return "\n".join(lines) + "\n"


def to_csv(certs: List[CertInfo], out) -> None:
    writer = csv.writer(out)
    writer.writerow(["status", "days_remaining", "subject", "issuer", "key_usages", "path", "error"])
    for c in certs:
        writer.writerow(
            [
                "ERROR" if c.error else c.status,
                "" if c.error else c.days_remaining,
                c.subject,
                c.issuer,
                ";".join(c.key_usages),
                c.path,
                c.error or "",
            ]
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit a directory of S/MIME certs for expiry and key usage.")
    parser.add_argument("directory", help="Directory to scan recursively for certificate files")
    parser.add_argument("--warn-days", type=int, default=30)
    parser.add_argument("--format", choices=["md", "csv"], default="md")
    args = parser.parse_args()

    certs = scan_directory(args.directory)
    ranked = sort_by_urgency(certs)

    if args.format == "md":
        sys.stdout.write(to_markdown(ranked, args.warn_days))
    else:
        to_csv(ranked, sys.stdout)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
