"""Generate a short-lived, localhost-only server cert signed by a private local CA.

Run `python -m pip install cryptography` first. NEVER commit the generated keys.
"""
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path
import os

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT = Path(__file__).resolve().parent
CERTS = ROOT / "certs"


def save_private_key(key, filename: str) -> None:
    path = CERTS / filename
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    if os.name != "nt":
        path.chmod(0o600)


def save_cert(cert, filename: str) -> None:
    (CERTS / filename).write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def main() -> None:
    CERTS.mkdir(exist_ok=True)
    expected = ["lab-root-ca.key", "lab-root-ca.crt", "localhost.key", "localhost.crt"]
    if any((CERTS / name).exists() for name in expected):
        raise SystemExit("Certificate files already exist. To regenerate, remove certs/ first AND remove the previous trusted root from Windows.")

    now = datetime.now(timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PKI Lab Local Root - REMOVE AFTER LAB")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=False, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True,
            crl_sign=True, encipher_only=False, decipher_only=False,
        ), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )

    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    server_cert = (
        x509.CertificateBuilder()
        .subject_name(server_name)
        .issuer_name(ca_name)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=14))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([
            x509.DNSName("localhost"), x509.IPAddress(ip_address("127.0.0.1")),
        ]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=True,
            data_encipherment=False, key_agreement=False, key_cert_sign=False,
            crl_sign=False, encipher_only=False, decipher_only=False,
        ), critical=True)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )

    save_private_key(ca_key, "lab-root-ca.key")
    save_cert(ca_cert, "lab-root-ca.crt")
    save_private_key(server_key, "localhost.key")
    save_cert(server_cert, "localhost.crt")
    print("Generated private root CA and TLS server certificate in certs/.")
    print("Root CA (self-signed) subject:", ca_name.rfc4514_string())
    print("Leaf (signed by lab CA): CN=localhost; SAN=DNS:localhost, IP:127.0.0.1")
    print("CA SHA256 fingerprint:", ca_cert.fingerprint(hashes.SHA256()).hex(":"))
    print("Trust only certs/lab-root-ca.crt (NEVER either .key file). Remove trust when finished.")


if __name__ == "__main__":
    main()
