"""Extract actual TShark packet numbers, details, and followed streams.

Writes evidence-extract.md (supporting evidence). Copy verified excerpts into
pki-report.md, preserving the requested section order.
"""
import argparse
from pathlib import Path
import re
import subprocess

from capture import ROOT, find_tshark

DEMO_MARKER = 'Demo-only message: The packet payload is readable under HTTP'


def run(tshark: str, capture: str, *extra: str, keylog: str | None = None) -> str:
    args = [tshark, '-r', str(ROOT / capture)]
    if capture == 'https.pcap':
        args += ['-d', 'tcp.port==8443,tls']
    elif capture == 'http.pcap':
        args += ['-d', 'tcp.port==8000,http']
    if keylog:
        args += ['-o', f'tls.keylog_file:{keylog}']
    args += list(extra)
    proc = subprocess.run(args, capture_output=True, text=True, errors='replace')
    if proc.returncode:
        return f'[TShark ERROR: {proc.stderr.strip()}]'
    return proc.stdout.rstrip()


def fields(tshark: str, capture: str, display: str, *names: str, keylog=None) -> list[list[str]]:
    args = ['-Y', display, '-T', 'fields', '-E', 'separator=/t', '-E', 'occurrence=f']
    for name in names:
        args += ['-e', name]
    output = run(tshark, capture, *args, keylog=keylog)
    if output.startswith('[TShark ERROR:'):
        raise RuntimeError(output)
    return [line.split('\t') for line in output.splitlines() if line.strip()]


def code(text: str) -> str:
    return '\n```text\n' + (text if text.strip() else '[NO MATCHES — check capture, filter, and interface]') + '\n```\n'


def tcp_handshake(tshark: str) -> str:
    rows = fields(tshark, 'http.pcap', 'tcp.port == 8000 && tcp.len == 0',
                  'frame.number', 'tcp.stream', 'tcp.flags.syn', 'tcp.flags.ack', '_ws.col.info')
    starts = [i for i, row in enumerate(rows) if len(row) > 3 and row[2] == '1' and row[3] == '0']
    for start in starts:
        stream = rows[start][1]
        chosen = []
        wanted = [('1','0'), ('1','1'), ('0','1')]
        for row in rows[start:]:
            if len(row) < 5 or row[1] != stream:
                continue
            if (row[2], row[3]) == wanted[len(chosen)]:
                chosen.append(row)
                if len(chosen) == 3:
                    return '\n'.join(f"No. {r[0]} | {r[4]}" for r in chosen)
        # If first TCP stream has an incomplete handshake, try another.
    return 'No complete 3-way handshake found; check you started capture before the client.'


def hello_details(tshark: str, which: int) -> str:
    rows = fields(tshark, 'https.pcap', f'tcp.port == 8443 && tls.handshake.type == {which}',
                  'frame.number', 'ip.src', 'ip.dst', 'tls.handshake.extensions_server_name', 'tls.handshake.ciphersuite')
    if not rows:
        return f'No handshake type {which} found (verify SNI/TLS decoding and that capture began before the client).'
    num = rows[0][0]
    complete = run(tshark, 'https.pcap', '-Y', f'frame.number == {num}', '-V')
    selected = []
    regex = re.compile(r'Handshake Protocol:|Handshake Type:|Extension: server_name|Server Name:|Server Name Indication|Cipher Suite:|Version: TLS|Internet Protocol Version 4|Destination Address:|Source Address:')
    for line in complete.splitlines():
        if regex.search(line):
            selected.append(line.rstrip())
    label = 'ClientHello' if which == 1 else 'ServerHello'
    return f"{label}: frame {num}; IP source={rows[0][1]}, destination={rows[0][2]}\n" + '\n'.join(selected)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--keylog', default=str(ROOT / 'tls-secrets.keylog'))
    args = parser.parse_args()
    tshark = find_tshark()
    for name in ('http.pcap', 'https.pcap'):
        if not (ROOT / name).exists():
            raise SystemExit(f'Missing {name}; run capture.py to collect actual traffic first.')
    keylog = Path(args.keylog).resolve()
    parts = ['# Captured evidence (generated from YOUR actual pcaps)',
             'Copy checked excerpts into the corresponding headings of `pki-report.md`. '
             'Do not substitute this supporting file for the required report.']

    parts += ['\n## A. TCP handshake — HTTP capture', code(tcp_handshake(tshark))]
    http_rows = fields(tshark, 'http.pcap', 'http.request', 'frame.number', 'tcp.stream',
                       'http.request.method', 'http.request.uri', 'http.host', 'http.cookie')
    parts += ['\n## B. HTTP request packet number, stream, and fields',
              code('\n'.join(' | '.join(row) for row in http_rows))]
    stream = http_rows[0][1] if http_rows else '0'
    http_plain = run(tshark, 'http.pcap', '-q', '-z', f'follow,tcp,ascii,{stream}')
    parts += ['\n## C. HTTP Follow TCP Stream — request, headers, body', code(http_plain)]

    parts += ['\n## D. TLS ClientHello packet detail text', code(hello_details(tshark, 1)),
              '\n## E. TLS ServerHello packet detail text', code(hello_details(tshark, 2))]
    cert = fields(tshark, 'https.pcap', 'tls.handshake.type == 11', 'frame.number', '_ws.col.info')
    parts += ['\n## F. Certificate handshake frames (TLS 1.2)',
              code('\n'.join(' | '.join(row) for row in cert))]
    encrypted = fields(tshark, 'https.pcap', 'tls.record.content_type == 23',
                       'frame.number', 'frame.time_relative', 'frame.len', 'ip.src', 'ip.dst', '_ws.col.info')
    parts += ['\n## G. TLS Application Data — number, relative time, frame bytes, src, dst, Info',
              code('\n'.join(' | '.join(row) for row in encrypted[:20]))]
    ipmeta = fields(tshark, 'https.pcap', 'tcp.port == 8443 && ip.dst == 127.0.0.1',
                    'frame.number', 'ip.src', 'ip.dst', 'tcp.dstport')
    parts += ['\n## H. Destination IP in HTTPS trace',
              code('\n'.join(' | '.join(row) for row in ipmeta[:4]))]
    dns = fields(tshark, 'https.pcap', 'dns', 'frame.number', 'dns.qry.name')
    parts += ['\n## I. DNS observations (localhost commonly needs no DNS lookup)',
              code('\n'.join(' | '.join(row) for row in dns) if dns else
                   'No DNS packets observed in the HTTPS localhost/loopback capture. This does not disprove DNS leakage for ordinary public-domain connections.')]
    tls_raw = run(tshark, 'https.pcap', '-q', '-z', 'follow,tcp,ascii,0')
    parts += ['\n## J. WITHOUT keys — TLS raw TCP stream (sanitized excerpt)',
              code(tls_raw[:2300] + ('\n[...truncated...]' if len(tls_raw) > 2300 else ''))]
    parts += ['\n## K. Byte-level AI verification',
              f'- Claim: the demo body text appears on the wire in HTTP but not as readable plaintext in TLS ciphertext.\n'
              f'- Exact marker checked: `{DEMO_MARKER}`\n'
              f'- HTTP Follow TCP Stream contains marker: **{DEMO_MARKER in http_plain}**\n'
              f'- HTTPS Follow raw TCP Stream contains marker: **{DEMO_MARKER in tls_raw}**.\n'
              '- Verify the actual frame bytes in Wireshark, not only this generated finding.']

    if keylog.is_file() and keylog.stat().st_size > 0:
        decrypted = run(tshark, 'https.pcap', '-q', '-z', 'follow,tls,ascii,0', keylog=str(keylog))
        parts += ['\n## L. WITH key log — recovered TLS stream', code(decrypted),
                  f'- Recovered demo marker: **{DEMO_MARKER in decrypted}**. '
                  'If false, check TShark TLS decryption settings and which stream was selected.']
    else:
        parts += ['\n## L. TLS decryption', 'TLS key log missing or empty. Set SSLKEYLOGFILE and recapture.']
    out = ROOT / 'evidence-extract.md'
    out.write_text('\n'.join(parts) + '\n', encoding='utf-8')
    print('Wrote', out)
    print('HTTP request packets:', [x[0] for x in http_rows])
    print('TLS Application Data packets:', [x[0] for x in encrypted[:10]])
    print('HTTP visible demo marker:', DEMO_MARKER in http_plain)
    print('TLS raw TCP has readable marker:', DEMO_MARKER in tls_raw)
    print('TLS key log present:', keylog.is_file() and keylog.stat().st_size > 0)


if __name__ == '__main__':
    main()
