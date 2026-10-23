"""Generate one deterministic lab request with SNI, and optional TLS key logging.

Uses a toy Cookie; NEVER send credentials or actual private data in this lab.
"""
import argparse
import http.client
import os
import socket
from pathlib import Path
import ssl

ROOT = Path(__file__).resolve().parent


class LocalHTTPConnection(http.client.HTTPConnection):
    """Force 127.0.0.1 so every capture has one predictable IPv4 TCP stream."""

    def connect(self):
        self.sock = socket.create_connection(("127.0.0.1", self.port), self.timeout)


class LocalHTTPSConnection(http.client.HTTPSConnection):
    """Connect via IPv4 yet retain `localhost` for certificate validation and SNI."""

    def connect(self):
        self.sock = socket.create_connection(("127.0.0.1", self.port), self.timeout)
        self.sock = self._context.wrap_socket(self.sock, server_hostname=self.host)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("http", "https"))
    args = parser.parse_args()
    port = 8000 if args.mode == "http" else 8443

    headers = {
        "User-Agent": "PKI-Lab-Client/1.0",
        "Cookie": "lab_session=DEMO_TOKEN_DO_NOT_USE_REAL_SECRETS",
        "X-Lab-Test": "packet-inspection",
        "Accept": "text/html",
        "Connection": "close",
    }
    if args.mode == "https":
        context = ssl.create_default_context(cafile=str(ROOT / "certs" / "lab-root-ca.crt"))
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        keylog = os.environ.get("SSLKEYLOGFILE")
        if keylog:
            path = Path(keylog).expanduser().resolve()
            path.parent.mkdir(parents=True, exist_ok=True)
            context.keylog_filename = str(path)
            print("TLS session secrets written to:", path)
        conn = LocalHTTPSConnection("localhost", port, context=context, timeout=10)
    else:
        conn = LocalHTTPConnection("localhost", port, timeout=10)

    try:
        conn.request("GET", "/secret-page.html", headers=headers)
        response = conn.getresponse()
        body = response.read().decode("utf-8")
        print(f"{args.mode.upper()} HTTP/{response.version / 10:.1f} status={response.status}")
        print("Server X-PKI-Lab:", response.getheader("X-PKI-Lab"))
        print("Response body:\n", body)
    finally:
        conn.close()


if __name__ == "__main__":
    main()
