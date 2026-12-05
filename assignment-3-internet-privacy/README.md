# DNS Privacy: Plaintext DNS and DNS-over-HTTPS

A packet-capture study of what a single webpage load exposes through DNS, and how that visibility changes when the browser uses DNS-over-HTTPS (DoH). The experiment compares plaintext query names, the organizations associated with those names, and the network metadata that remains visible after DNS encryption.

The implementation includes a local Python analyzer for Wireshark captures and an accompanying technical report, `privacy-report.md`, containing the observations and interpretation.

## Method

The measurement has two main conditions:

| Condition | Traffic of interest | Question addressed |
| --- | --- | --- |
| Plaintext DNS | DNS questions and responses, generally on port 53 | Which hostnames are exposed to the DNS resolver and observers of plaintext DNS traffic? |
| Browser DoH | HTTPS traffic to the configured DNS resolver, plus other page connections | Which DNS details are protected in transit, and what remains visible through TLS and IP metadata? |

The recorded study compares the same New York Times page with Firefox DNS-over-HTTPS disabled and enabled.

The primary plaintext capture is `dns.pcap`, exported with Wireshark's `dns` display filter. It contains 1,155 DNS packets, 601 questions, and 255 distinct queried names. The attribution table identifies 74 service-operator/company groups under the stated grouping method. Full network traces are local-only because they may contain unrelated traffic. The report distinguishes the packet fields that were observed from company-attribution research and protocol-level interpretation.

## Analysis tools

The analyzer uses Python 3.10+ and TShark (the Wireshark command-line utility). All processing is local. It does not submit queried names to an external analysis service or infer domain ownership automatically.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pytest
```

The CLI supports capture validation, hostname extraction and comparisons:

```powershell
python -m src.cli validate dns.pcap
python -m src.cli analyze dns.pcap
```

TShark's executable can also be specified explicitly:

```powershell
python -m src.cli --tshark "C:\Program Files\Wireshark\tshark.exe" analyze dns.pcap
```

The `analyze` command produces local files in `analysis/primary/`:

| File | Contents |
| --- | --- |
| `hostnames.txt` | Distinct queried hostnames in first-observed order |
| `domain-mapping.csv` | Hostname-to-company attribution, party classification, and supporting source |
| `summary.md` | DNS question counts, resolver addresses, and a company summary when attribution is complete |

Company names and first-/third-party classifications are based on separately verified mappings, not guesses from domain spelling. The `compare` command computes factual differences between captured hostname sets.

## Repository layout

```text
src/                    DNS extraction, CLI and attribution utilities
scripts/                Local report validation
tests/                  Offline unit tests
../.github/workflows/    Course-repository automated test workflow
privacy-report.md       Final experiment analysis, evidence, and attribution table
dns.pcap                DNS-only primary capture
data/domain-attribution.csv  Source-linked hostname and operator mapping
evidence/               Filtered Wireshark screenshots from both conditions
```

## Data handling and interpretation

Full network captures and intermediate analysis outputs are excluded from version control. The DNS-only export may still include identifiable queried hostnames and network addresses, so it is handled separately from full traffic traces. The analyzer preserves observed fields, while ownership and privacy conclusions are documented as distinct interpretive steps.

DoH protects DNS query contents along the encrypted connection to the resolver; it does not conceal destination IP addresses or automatically encrypt TLS SNI. The report examines those remaining visibility limits in the context of the measured traffic.
