import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

CERT_HAS_EXPIRED = 10  # OpenSSL X509_V_ERR_CERT_HAS_EXPIRED


def get_ssl_info(url: str, ip: str = None, timeout: float = 5):
    """
    Check the TLS certificate on port 443.

    `ip` is the address that validate_url() already checked. Connecting to it
    (instead of resolving the name again) closes the DNS-rebinding gap where a
    hostname returns a public IP at validation time and a private one later.
    Certificate verification still uses the real hostname.
    """
    hostname = urlparse(url).hostname
    if not hostname:
        raise ValueError("Invalid URL: hostname not found.")

    now = datetime.now(timezone.utc)
    context = ssl.create_default_context()

    try:
        with socket.create_connection((ip or hostname, 443), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()

    except ssl.SSLCertVerificationError as error:
        return {
            "hostname": hostname,
            "issuer": None, "subject": None, "version": None,
            "serialNumber": None, "notBefore": None, "notAfter": None,
            "ssl_valid": False,
            "expired": error.verify_code == CERT_HAS_EXPIRED,
            "certificate_days_left": None,
            "status": "invalid",
            "verification_error": error.verify_message,
        }

    not_before = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notBefore"]), tz=timezone.utc)
    not_after = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), tz=timezone.utc)

    expired = now > not_after
    ssl_valid = not expired and not (now < not_before)

    return {
        "hostname": hostname,
        "issuer": cert.get("issuer"),
        "subject": cert.get("subject"),
        "version": cert.get("version"),
        "serialNumber": cert.get("serialNumber"),
        "notBefore": cert.get("notBefore"),
        "notAfter": cert.get("notAfter"),
        "ssl_valid": ssl_valid,
        "expired": expired,
        "certificate_days_left": (not_after - now).days,
        "status": "valid" if ssl_valid else "invalid",
        "verification_error": None,
    }
