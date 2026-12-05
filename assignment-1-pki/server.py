"""HTTP/1.1 demonstration server (HTTP :8000, HTTPS :8443, loopback only).

NOT for production: this deliberately exposes a demo-only page over plaintext HTTP.
"""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import ssl

ROOT = Path(__file__).resolve().parent
BODY = (ROOT / "site" / "secret-page.html").read_bytes()


class DemoHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.path != "/secret-page.html":
            content = b"Not found\n"
            self.send_response(404)
        else:
            content = BODY
            self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-PKI-Lab", "plaintext-demo-not-a-real-secret")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(content)
        self.close_connection = True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--https", action="store_true", help="enable TLS on port 8443")
    args = parser.parse_args()
    port = 8443 if args.https else 8000
    server = ThreadingHTTPServer(("127.0.0.1", port), DemoHandler)
    if args.https:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        # Intentionally use TLS 1.2 for this lab so the Certificate message is
        # visible on the wire. Modern production deployments should allow TLS 1.3.
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(
            certfile=str(ROOT / "certs" / "localhost.crt"),
            keyfile=str(ROOT / "certs" / "localhost.key"),
        )
        context.set_alpn_protocols(["http/1.1"])
        # Console corroboration only: SNI must still be verified in the pcap.
        context.set_servername_callback(
            lambda sock, hostname, ctx: print(f"Received TLS ClientHello SNI: {hostname}", flush=True)
        )
        server.socket = context.wrap_socket(server.socket, server_side=True)
    scheme = "https" if args.https else "http"
    print(f"Serving {scheme}://localhost:{port}/secret-page.html (Ctrl+C to stop)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
