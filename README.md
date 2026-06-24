# S/MIME Email Encryption Setup Guide

![License](https://img.shields.io/badge/license-MIT-blue) ![Topic](https://img.shields.io/badge/topic-Email%20Security-orange) ![Standard](https://img.shields.io/badge/standard-X.509%20%2F%20S%2FMIME-6a040f)

This repository provides a detailed guide to setting up **S/MIME (Secure/Multipurpose Internet Mail Extensions)** for secure email communication. S/MIME enables you to **digitally sign** and **encrypt** emails using X.509 certificates.

![Architecture](./architecture.svg)

---

## What Is S/MIME?

S/MIME is a widely adopted protocol for securing email communication. It uses public key infrastructure (PKI) to:

- Encrypt messages so only intended recipients can read them
- Digitally sign messages to verify sender identity and ensure message integrity

---

## Requirements

- Email client that supports S/MIME (e.g., Outlook, Thunderbird, Apple Mail)
- A valid S/MIME certificate (free or paid)
- Access to private/public key pairs
- (Optional) Internal or external CA for issuing certificates

---

## Obtaining an S/MIME Certificate

You can get a free or paid certificate from providers such as:

- [Sectigo](https://sectigo.com)
- [SSL.com](https://www.ssl.com)
- [Actalis](https://www.actalis.com)
- [DigiCert](https://www.digicert.com)

Or generate your own using OpenSSL for internal use.

---

## Generate a Self-Signed Certificate (Optional)

```bash
openssl req -x509 -nodes -days 365 -newkey rsa:2048 -keyout smime.key -out smime.crt
openssl pkcs12 -export -inkey smime.key -in smime.crt -out smime.pfx
```

Import the `.pfx` file into your email client.

---

## Install S/MIME in Outlook

1. Open **Outlook > Options > Trust Center > Trust Center Settings > Email Security**
2. Under **Digital IDs (Certificates)** click **Import/Export**
3. Select your `.pfx` file and enter the certificate password
4. Choose the certificate for signing/encryption
5. Enable:
   - **Encrypt contents and attachments**
   - **Add digital signature to outgoing messages**

---

## Install S/MIME in Thunderbird

1. Open Thunderbird and go to **Account Settings**
2. Go to **End-to-End Encryption**
3. Under **S/MIME**, click **Add Certificate**
4. Select your `.pfx` file and import
5. Enable signing and encryption options

---

## Sending Secure Emails

- **Digitally Signed Email**: Verifies sender and ensures message was not modified
- **Encrypted Email**: Protects content from eavesdropping

You need the **recipient’s public certificate** to send encrypted messages.

---

## Tooling: Certificate Expiry & Key Usage Auditor

"Regularly update and revoke expired or compromised certificates" is easy to say and easy to forget. `scripts/smime_cert_audit.py` scans a directory of certs and tells you which ones need attention before they cause a signing/encryption failure.

```bash
pip install -r scripts/requirements.txt
python scripts/smime_cert_audit.py /path/to/certs --warn-days 30 --format md
```

What it does:
- Recursively scans a directory for `.pem`/`.crt`/`.cer`/`.der` certificate files
- Reports days remaining until expiry, flagging `EXPIRED` and `EXPIRING SOON` (configurable threshold)
- Extracts subject, issuer, and key usage flags (digital signature, key encipherment, etc.) so you can spot a cert that's missing the usage it needs for S/MIME
- Surfaces unparseable files as findings instead of silently skipping them
- Sorts output by urgency — expired certs first

Run the test suite (generates its own throwaway test certs, no real keys/certs needed):

```bash
pip install pytest
pytest tests/
```

---

## Tips & Best Practices

- Use strong passphrases for private keys
- Store certificates in secure locations
- Regularly update and revoke expired or compromised certificates
- Share public keys via signed messages or corporate directory

---

## What I Learned / Skills Demonstrated

- **PKI fundamentals** — the practical difference between signing (proves identity/integrity) and encrypting (proves confidentiality), and why S/MIME needs the recipient's public cert before it can encrypt anything to them.
- **X.509 certificate lifecycle** — requesting, installing, and eventually revoking certs, and what happens to existing signed/encrypted mail when a cert expires.
- **Client-side configuration across tools** — mapping the same underlying standard onto different mail client UIs (Outlook, Thunderbird) without the abstraction breaking.
- **Key management hygiene** — why private key storage and passphrase strength matter more than the cryptography itself in most real-world failures.

**Problem solved:** turned a standard that's usually configured once and forgotten into a guide that explains *why* each step matters, not just which buttons to click.

---

## References

- [Microsoft Docs - S/MIME for Outlook](https://learn.microsoft.com/en-us/microsoft-365/compliance/s-mime-overview)
- [Thunderbird S/MIME Guide](https://support.mozilla.org/en-US/kb/digitally-signing-and-encrypting-messages)
- [OpenSSL S/MIME Manual](https://www.openssl.org/docs/man1.1.1/man1/openssl-smime.html)

---

## License

This project is licensed under the MIT License. See [LICENSE](./MIT%20License.txt) for details.

---

Secure your emails with S/MIME — ensure privacy, authenticity, and trust in your communications.