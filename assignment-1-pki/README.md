# Public Key Infrastructure: HTTP and HTTPS

I compared plaintext HTTP with HTTPS on a local Python web server to examine what Wireshark can observe before and after TLS encryption. The server and client exchange the same harmless demonstration page over loopback, allowing a comparison of application payloads and protocol metadata.

The complete experiment, packet numbers, TCP and TLS handshake excerpts, trust-store testing, and reflection are documented in [pki-report.md](pki-report.md).

## Implementation

The HTTP listener uses port `8000`, and the HTTPS listener uses port `8443`. `server.py` and `client.py` implement the two modes, `generate_certs.py` creates a local CA and server certificate, and `trust-root.ps1` manages the Windows current-user trust-store entry. `capture.py` and `extract_evidence.py` support packet capture and extraction. The private keys and session key log are not stored in the repository.

## Recorded evidence

| Artifact | Contents |
| --- | --- |
| [pki-report.md](pki-report.md) | Analysis, original packet excerpts, and decryption demonstration |
| [http.pcap](http.pcap) | Plaintext HTTP experiment |
| [https.pcap](https.pcap) | HTTPS experiment |
| [figures/](figures/) | Wireshark screenshots referenced by the report |
| [site/secret-page.html](site/secret-page.html) | Demonstration response body |

The captures were recorded on the Windows loopback interface (`127.0.0.1`). The protocol observations are based on the packets from that setup rather than on an Internet-facing server.
