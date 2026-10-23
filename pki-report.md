# PKI Lab -  Ray Simbiri

## 1. Web Server Setup

I used Python's standard-library `http.server` (`ThreadingHTTPServer` and `BaseHTTPRequestHandler`) to serve the same demonstration HTML page using two transports:

- **HTTP:** `http://localhost:8000/secret-page.html`
- **HTTPS:** `https://localhost:8443/secret-page.html`

The server listened on `127.0.0.1` (IPv4 loopback). My client used Python's `http.client`, with a harmless demonstration cookie, a custom header, and a deliberately non-sensitive response body. The local client explicitly connected to `127.0.0.1` while using `localhost` as the HTTP `Host` and TLS server name. I captured the **Npcap loopback** interface in Wireshark. All source/destination IP addresses for this experiment were `127.0.0.1`; the source and destination **TCP ports** identify the direction of each exchange. This recreates the protocol bytes an on-path observer could inspect for a non-loopback connection, but someone elsewhere on the network cannot directly sniff this computer's loopback interface.

Commands used (in separate PowerShell terminals):

```powershell
# HTTP experiment
python server.py
python client.py http

# HTTPS experiment, after generating certificates
python server.py --https
$env:SSLKEYLOGFILE = Join-Path (Get-Location) 'tls-secrets.keylog'
python client.py https
```

The page, path, request headers, and body were deliberately held constant across the two protocols. The HTTPS server was constrained to **TLS 1.2 for this experiment** so that the Certificate handshake message would remain observable in an ordinary packet capture. That is a teaching choice, not a recommended maximum TLS version for a production service.

**Capture provenance.** The HTTP evidence in `http.pcap` is from an earlier dater than the submitted `https.pcap` originally named `httpsTrustNoKeyLog.pcap`.This renaming did not change the frame numbers. It contains the connection successfully decrypted in my screenshots. I also made an earlier exploratory HTTPS capture, but its different packet numbers are **not** used as evidence in this report. The two submitted `.pcap` files are the authoritative references.

## 2. Why HTTP Is Insecure

The following is the **actual plaintext** from `http.pcap`, obtained by following the HTTP/TCP stream. The request is **frame 216**, client port `64558` → server port `8000` (the request URI appears in `http.request.uri`):

```http
GET /secret-page.html HTTP/1.1
Host: localhost:8000
Accept-Encoding: identity
User-Agent: PKI-Lab-Client/1.0
Cookie: lab_session=DEMO_TOKEN_DO_NOT_USE_REAL_SECRETS
X-Lab-Test: packet-inspection
Accept: text/html
Connection: close
```

The server's response headers occur in **frame 230**, in particular `http.response.code = 200`, and the response body is in **frame 232**:

```http
HTTP/1.1 200 OK
Server: BaseHTTP/0.6 Python/3.13.14
Date: Fri, 23 Oct 2026 00:56:31 GMT
Content-Type: text/html; charset=utf-8
Content-Length: 351
Cache-Control: no-store
X-PKI-Lab: plaintext-demo-not-a-real-secret
Connection: close
```

```html
<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>PKI Packet Inspection Demo</title></head>
<body>
  <h1>PKI Lab</h1>
  <p>Demo account: student-simbiri</p>
  <p>Demo-only message: The packet payload is readable under HTTP, but encrypted under HTTPS.</p>
  <p>No real secrets or user data were used in this test.</p>
</body>
</html>
```

**Exact packet-level corroboration:** frame 216 carries **240 bytes of TCP payload** containing the request line and headers; frame 230 contains **243 bytes** of response headers; frame 232 contains **351 bytes** of HTML, matching the `Content-Length: 351` header. TCP segmentation did not make any part confidential: Wireshark reconstructed the stream without a key, server credentials, or application cooperation. An observer positioned to see ordinary HTTP traffic could learn the precise URL path, cookie, user agent, custom header, status code, and page contents. The cookie here was explicitly fake, but a real session cookie or login submitted over HTTP would be similarly exposed.

![Actual HTTP request, response headers, and HTML in Follow TCP Stream; `http.pcap`, frames 216, 230, 232.](figures/http-follow-stream.png)

*Figure 1. Plaintext HTTP on TCP port 8000. The Follow TCP Stream window identifies frame 232 in this same capture.*

## 3. HTTPS Upgrade

I ran `python generate_certs.py` to create a **self-signed local root certificate authority (CA)** and a separate TLS server certificate **signed by that CA**. The *root* certificate is self-signed, but the *server* certificate chains to the locally trusted root. I configured the HTTPS listener using `ssl.SSLContext` and `load_cert_chain`, presenting the server certificate on TCP port `8443`.

The TLS 1.2 Certificate message in **`https.pcap`, frame 491**, independently confirms the identity information:

```text
Handshake Type: Certificate (11)
Certificates Length: 971
Certificate Length: 968
Subject: CN=localhost
Issuer: CN=PKI Lab Local Root - REMOVE AFTER LAB
Subject Alternative Names: DNS:localhost, IP Address:127.0.0.1
```

These fields are contained in the DER-encoded certificate in the Certificate handshake record, and can be expanded under `Transport Layer Security → Certificate → signedCertificate` in Wireshark. The server certificate was valid from **2026-10-22 19:42:28 UTC** until **2026-11-05 19:47:28 UTC**, as encoded in its X.509 validity fields. The root signing key (`certs/lab-root-ca.key`) and server private key (`certs/localhost.key`) stayed local and were not put into the submission.

I initially ran `./trust-root.ps1 -Action Check` and obtained **`NOT TRUSTED`**. The first `Invoke-WebRequest` attempt failed with **`Unable to connect to the remote server`** because the HTTPS listener was not yet reachable; **this was a connection failure, not certificate rejection**. After starting the server, I separately observed the expected validation failure:

```text
Invoke-WebRequest : The underlying connection was closed:
Could not establish trust relationship for the SSL/TLS secure channel.
```

I then installed the root into the **current Windows user's** trusted root store with `./trust-root.ps1 -Action Install`. The subsequent commands returned:

```text
Installed lab CA into CurrentUser Root.
Thumbprint: 582407DB7A1D1A49B874E2A049110D8DBA9750CF

./trust-root.ps1 -Action Check
TRUSTED: 582407DB7A1D1A49B874E2A049110D8DBA9750CF

Invoke-WebRequest -Uri 'https://localhost:8443/secret-page.html' -UseBasicParsing
StatusCode        : 200
StatusDescription : OK
Content-Length    : 351
```

This is authentication/trust testing, not a claim that encryption only starts after installing the CA. TLS can encrypt a connection even when the peer's certificate is not trusted; a correctly validating client will then refuse to accept that server as authenticated. Also, my Python HTTPS client independently loaded `certs/lab-root-ca.crt` as its CA bundle, so its successful requests do not, by themselves, prove the Windows trust store was updated. `Invoke-WebRequest` provided the separate Windows-trust check.

A publicly trusted Certificate Authority (CA), such as Let's Encrypt, cannot issue a certificate for `localhost` because it is a special-use hostname that doesn't belong to any particular individual or organization. Since anyone can use `localhost` on their own machine, a CA has no way of verifying exclusive ownership of that name. However, this doesn't mean a local server can never use a publicly trusted certificate. For example, I could use a domain that I own, obtain a certificate by proving ownership, and configure that domain to resolve to `127.0.0.1`. For this lab, though, generating and trusting my own local CA is much simpler and serves the same purpose.

## 4. HTTP vs. HTTPS Comparison

Both clients requested `/secret-page.html` and received the same 351-byte demonstration HTML body, but the **on-wire application payload** was readable only over HTTP without session keys.

| Observation | `http.pcap` (plaintext) | `https.pcap` (TLS 1.2, without key log) |
|---|---|---|
| Server TCP port | `8000` | `8443` |
| GET request | Frame **216**: `GET /secret-page.html HTTP/1.1` | Frame **497**: TLS `Application Data`, no readable path |
| Cookie and custom header | Frame **216**: `Cookie: lab_session=...`, `X-Lab-Test: packet-inspection` | Encrypted within frame **497** |
| Response headers | Frame **230**: `HTTP/1.1 200 OK` | Frame **499**: TLS `Application Data` |
| Response HTML | Frame **232**: `<h1>PKI Lab</h1>` and full body | Frame **501**: TLS `Application Data` |
| Still exposed | Loopback IP, ports, frame lengths, timing | Same metadata, plus plaintext TLS 1.2 handshake details |

The **actual TLS application records** in `https.pcap` (the first TLS connection, client port `64857`) are:

```text
Frame 497 | Time ~24.141664 s | 127.0.0.1:64857 → 127.0.0.1:8443
          | frame.len = 313 | TLSv1.2 Application Data
          | tls.record.content_type = 23 | tls.record.length = 264
Frame 499 | Time ~24.143031 s | 127.0.0.1:8443 → 127.0.0.1:64857
          | frame.len = 316 | TLSv1.2 Application Data
          | tls.record.content_type = 23 | tls.record.length = 267
Frame 501 | Time ~24.143129 s | 127.0.0.1:8443 → 127.0.0.1:64857
          | frame.len = 424 | TLSv1.2 Application Data
          | tls.record.content_type = 23 | tls.record.length = 375
```

For example, frame 497's TCP payload begins with the TLS record header bytes `17 03 03 01 08`: `0x17` denotes Application Data (23), `0x0303` identifies TLS 1.2, and `0x0108` specifies a 264-byte encrypted record payload. The subsequent payload bytes are ciphertext, **not** a recognizable `GET` string. Similarly, frame 501's 375-byte TLS record payload is longer than the 351-byte HTML body because AES-GCM includes record-protection overhead. TLS therefore protects the HTTP application bytes, not just their character representation.

When I cleared Wireshark's **(Pre)-Master-Secret log filename** and applied `http && tcp.port == 8443`, **no decrypted HTTP packets appeared** in the new HTTPS capture. After adding the matching secret log, frames 497 and 501 became readable HTTP. The original `.pcap` remained unchanged. This before/after difference is the core evidence for both HTTPS protection and the extra-credit decryption.

![Wireshark with TLS key-log preference blank and no decrypted HTTP matching port 8443.](figures/no-tls-keylog.png)

*Figure 2. Inspecting the HTTPS capture without the secret log: an HTTP display filter matches no decrypted traffic. The absence of `http` alone is not proof of encryption; the numbered TLS Application Data records above supply that proof.*

## 5. Handshake Interpretation

### HTTP: TCP three-way handshake

The following are the **Info-column lines with original frame numbers** from `http.pcap`, frames **213–215**, client port `64558` → server port `8000`:

```text
213  64558 → 8000  [SYN]      Seq=0 Win=65535 Len=0 MSS=65495 WS=256 SACK_PERM
214  8000 → 64558  [SYN, ACK] Seq=0 Ack=1 Win=65535 Len=0 MSS=65495 WS=256 SACK_PERM
215  64558 → 8000  [ACK]      Seq=1 Ack=1 Win=65280 Len=0
```

- **SYN (213):** The client proposes a connection, supplies its initial sequence number, and advertises TCP parameters, including MSS, window scaling, and selective acknowledgment.
- **SYN, ACK (214):** The server acknowledges the client's sequence number (`Ack=1` in Wireshark's relative numbering) and supplies its own initial sequence number and options.
- **ACK (215):** The client acknowledges the server's sequence number, completing TCP connection establishment. Encryption is **not** negotiated by these TCP packets; the plaintext GET follows in frame **216**.

### HTTPS: TLS ClientHello, ServerHello, and Certificate

The TCP three-way handshake in the HTTPS capture is **486 `[SYN]`**, **487 `[SYN, ACK]`**, and **488 `[ACK]`** between `64857` and `8443`. The TLS handshake then begins. Below are the handshake fields decoded from those **actual packets** in `https.pcap`, not sample values:

**ClientHello — frame 489**, `tls.handshake.type = 1`:

```text
TLSv1.2 Record Layer: Handshake Protocol: Client Hello
    Content Type: Handshake (22)
    Version: TLS 1.2 (0x0303)
    Length: 175
    Handshake Protocol: Client Hello
        Handshake Type: Client Hello (1)
        Length: 171
        Version: TLS 1.2 (0x0303)
        Extension: server_name (len=14) name=localhost
            Type: server_name (0)
            Server Name list length: 12
            Server Name Type: host_name (0)
            Server Name length: 9
            Server Name: localhost
```

The wire bytes for the SNI extension include `00 00 00 0e 00 0c 00 00 09 6c 6f 63 61 6c 68 6f 73 74`; the last nine bytes encode the ASCII hostname **`localhost`**. Thus, even without keys, an observer can identify the hostname explicitly requested in this normal (non-ECH) ClientHello. The ClientHello also offers cipher suites and includes client-generated randomness and TLS options.

**ServerHello — frame 491**, `tls.handshake.type = 2`:

```text
TLSv1.2 Record Layer: Handshake Protocol: Server Hello
    Content Type: Handshake (22)
    Version: TLS 1.2 (0x0303)
    Length: 69
    Handshake Protocol: Server Hello
        Handshake Type: Server Hello (2)
        Length: 65
        Version: TLS 1.2 (0x0303)
        Session ID Length: 0
        Cipher Suite: TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 (0xc030)
        Compression Method: null (0)
```

The server accepts TLS 1.2, selects the ECDHE/RSA/AES-256-GCM cipher suite, and contributes its own random value. The **ECDHE** key exchange establishes per-session secrets; the certificate binds the server's identity to a public key, which the client validates against its trusted CA.

**Certificate — also frame 491**, `tls.handshake.type = 11`:

```text
TLSv1.2 Record Layer: Handshake Protocol: Certificate
    Content Type: Handshake (22)
    Version: TLS 1.2 (0x0303)
    Length: 978
    Handshake Protocol: Certificate
        Handshake Type: Certificate (11)
        Length: 974
        Certificates Length: 971
        Certificate Length: 968
        signedCertificate:
            issuer: CN=PKI Lab Local Root - REMOVE AFTER LAB
            subject: CN=localhost
            subjectAltName: DNS:localhost, IP:127.0.0.1
```

Wireshark can show **multiple TLS handshake records inside one TCP frame**. Frame 491 contains the ServerHello, Certificate, Server Key Exchange, and Server Hello Done messages; it is therefore correct that ServerHello and Certificate have the *same frame number*. Certificate validation and key exchange complete before the encrypted application records begin. The lab's TLS 1.2 Certificate message is visible in cleartext; TLS 1.3 ordinarily encrypts the server's Certificate handshake message.

## 6. What Still Leaks Over HTTPS

**Hostname (SNI), certificate, and destination IP.** Frame **489**, field `tls.handshake.extensions_server_name`, explicitly reveals `localhost`; the same hostname appears in the corresponding ClientHello of the other HTTPS connection at **frame 854**. The ClientHello's SNI is a hostname, **not** the HTTP path `/secret-page.html`. The IP header of frame **489** shows `ip.src = 127.0.0.1` and `ip.dst = 127.0.0.1`, while the TCP header shows destination port `8443`. Because this is loopback traffic, the **IP addresses alone cannot distinguish client from server**; port direction does. Frame **491** also exposes the TLS 1.2 certificate's `CN=localhost`, issuer, and DNS/IP Subject Alternative Names. An observer of a public web connection would analogously learn the remote IP and, absent ECH, commonly the SNI host and TLS 1.2 certificate names.

**Packet size, direction, and timing.** The encrypted request is frame **497**, `frame.len = 313` bytes, at capture-relative time approximately **24.141664 s**. The server then emits a **316-byte** application-data frame **499** at **24.143031 s** and a **424-byte** application-data frame **501** at **24.143129 s**. Even without HTTP plaintext, this reveals a small client upload followed rapidly by two server data transfers. The difference between frame 497 and frame 501 is approximately **1.465 milliseconds**. An observer can estimate transfer sizes and timings, distinguish uploads from downloads by port direction, and sometimes infer page types statistically from traffic fingerprints. These fields do **not** directly reveal the URL path or HTML body; inferred content is probabilistic.

**A second connection was observable.** The same HTTPS capture contains another handshake at **frames 854 (ClientHello) and 856 (ServerHello/Certificate)**. Its ClientHello record payload length is **352 bytes**, compared with **175 bytes** at frame 489; both announce `localhost` as SNI and both select `0xc030` in the ServerHello. A passive observer can distinguish their handshake sizes/configurations even though the later HTTP payloads are encrypted. Different handshake sizes alone do not identify a specific application.

**DNS exposure before TLS.** With a normal public hostname, a traditional unencrypted DNS query may reveal `dns.qry.name` before the HTTPS TCP/TLS session begins. An observer could associate the name with the subsequent destination IP. I did **not** capture a meaningful public DNS query in this experiment: `localhost` resolves locally and the relevant submitted packets are loopback TCP. This is a limitation of the lab topology, **not** evidence that HTTPS encrypts DNS. DNS over HTTPS (DoH) and DNS over TLS (DoT) conceal DNS query contents from ordinary passive network observers on the path to the resolver, although the resolver itself necessarily learns the query.

**ECH.** Encrypted ClientHello (ECH, specified in [RFC 9849](https://www.rfc-editor.org/rfc/rfc9849.html)) protects a private inner ClientHello, including the **true SNI**, while sending a public outer ClientHello. In a correctly deployed ECH connection, a passive observer cannot simply read the true origin name from the inner SNI; the public name/provider may still be visible. ECH does **not** hide destination IP addresses, TCP/IP headers, packet sizes, timing, or an independently exposed plaintext DNS lookup. ECH was **not enabled** in this TLS 1.2 lab; the clear `localhost` SNI in frame 489 is the evidence of the unprotected case.

## 7. Reflection & Tinkering

**What initially failed.** The setup did not work as a straight-through sequence. PowerShell then refused to run `trust-root.ps1` because it was unsigned. After addressing the session's script-execution restriction, I was able to run the trust checks. The recommended troubleshooting approach was a **process-scoped** execution-policy allowance. The `-Action Check` command returned `NOT TRUSTED`. My early HTTPS probe returned `Unable to connect to the remote server`; I initially treated this as part of the certificate problem, but troubleshooting showed a more basic issue: the HTTPS listener was not reachable yet. After launching `python server.py --https`, I could observe a **distinct** certificate-trust failure. Installing the lab root into `CurrentUser\Root` and retesting produced a validated `200 OK`. The difference between "connection refused/unreachable" and "untrusted certificate" became clearer by testing them separately.

**What stood out in my own packets.** Two details made the difference between application confidentiality and visible metadata concrete. First, the HTTP Follow TCP Stream showed a completely readable fake `lab_session` cookie, custom `X-Lab-Test` header, and a **351-byte HTML body** (frames **216, 230, 232**). `Cache-Control: no-store` in the response did not make the response confidential. Second, the HTTPS trace still exposed **`localhost` in the ClientHello** and the certificate (frames **489, 491**), and it included **two different-sized ClientHellos** (frames **489 and 854**) even though they targeted the same host. I found the exact contrast more informative than the generic statement that "HTTPS encrypts traffic": TLS concealed the request path and page body from a no-key inspection, but it did not conceal who was being contacted at the TLS and IP layers.

**What I verified from AI assistance.** ChatGPT suggested that a TLS key log would make the HTTP contents appear **without changing the saved capture**. I verified the no-key condition by clearing Wireshark's TLS secret-log path and observing no decoded HTTP packets under `http && tcp.port == 8443`; the raw frames **497/499/501** remained TLS record type **23**. After configuring the matching `tls-secrets.keylog` and following the TLS stream, **frame 497 decoded as a GET** and **frame 501 decoded as the response body**, as shown in Figures 3–4. This **confirmed** the claim for the recorded connection, rather than merely accepting the model's assertion. I also checked the claim that SNI is visible by locating the literal `localhost` bytes in ClientHello frame **489**, as quoted above.

## 8. (Extra credit) Decrypted TLS

Before initiating the HTTPS client connection, I set a key-log location in the **same PowerShell session that launched the client**:

```powershell
$env:SSLKEYLOGFILE = Join-Path (Get-Location) 'tls-secrets.keylog'
python client.py https
```

The lab client attaches the environment-variable path to Python's `SSLContext.keylog_filename`, which records the TLS session secrets for that client. The variable assignment alone does not create the log; a subsequent TLS handshake does. I captured the connection and opened its packet capture in Wireshark. **Without a configured key log**, `http && tcp.port == 8443` showed no HTTP. I then set **Edit → Preferences → Protocols → TLS → (Pre)-Master-Secret log filename** to the absolute path of the key log and reopened/redisected the same capture. This produced decoded HTTP packets on HTTPS port 8443.

The screenshot of the applied filter shows **frame 497** as `GET /secret-page.html HTTP/1.1` and **frame 501** as `HTTP/1.1 200 OK (text/html)`.

![Recovered HTTP request and response listed as packets 497 and 501 on TLS port 8443 after loading the matching key log.](figures/decrypted-http-frames.png)

*Figure 3. `http && tcp.port == 8443` after adding the TLS key log, in the October 23 capture.*

**Actual recovered HTTP plaintext**, transcribed from **Wireshark → Follow → TLS Stream** for the connection `127.0.0.1:64857` ↔ `127.0.0.1:8443` (request in frame **497**, response headers in **499**, response HTML in **501**):

```http
GET /secret-page.html HTTP/1.1
Host: localhost:8443
Accept-Encoding: identity
User-Agent: PKI-Lab-Client/1.0
Cookie: lab_session=DEMO_TOKEN_DO_NOT_USE_REAL_SECRETS
X-Lab-Test: packet-inspection
Accept: text/html
Connection: close

HTTP/1.1 200 OK
Server: BaseHTTP/0.6 Python/3.13.14
Date: Fri, 23 Oct 2026 17:06:24 GMT
Content-Type: text/html; charset=utf-8
Content-Length: 351
Cache-Control: no-store
X-PKI-Lab: plaintext-demo-not-a-real-secret
Connection: close
```

```html
<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>PKI Packet Inspection Demo</title></head>
<body>
  <h1>PKI Lab</h1>
  <p>Demo account: student-simbiri</p>
  <p>Demo-only message: The packet payload is readable under HTTP, but encrypted under HTTPS.</p>
  <p>No real secrets or user data were used in this test.</p>
</body>
</html>
```

![Wireshark Follow TLS Stream, showing the recovered HTTP headers and the exact HTML body from frames 497, 499 and 501.](figures/decrypted-tls-stream.png)

*Figure 4. The complete recovered HTTPS request/response in Wireshark's Follow TLS Stream view. The HTTP headers, demonstration cookie, page title and body are all readable only after loading the matching TLS secrets.*

**Why this succeeds.** The TLS handshake established fresh symmetric traffic keys; the captured packets alone carry public negotiation information and encrypted records but not the necessary secret key material. The client-side key log exports session secrets to a separate local file, allowing Wireshark to derive the record keys and authenticate/decrypt these records. The server's public certificate alone does **not** give a passive observer the ephemeral traffic secrets. This decryption does not represent a break of TLS cryptography: **it grants the analyst privileged access to the client's secrets**. The key log, the CA private key, and the server private key remain **excluded from Git and from this submission**. The submitted `https.pcap` still contains ciphertext on disk; its contents become readable only when the external key log is configured in the analyst's Wireshark.

## Appendix: AI usage (if any)

**Assistant:** ChatGPT, GPT-6, October 22–23, 2026.

**Exchange 1 — lab construction and TLS handshake.**

- **My prompt:** “lets implement a dummy server that I can listen to using wiresharks loopback adapter.” 
- **Relevant assistant claim/advice:** Made a local Python HTTP/HTTPS server in the site folder, inspect the plaintext `server_name` extension in ClientHello, and constrain this lab to TLS 1.2 to make the Certificate record visible.
- **My independent check:** In `https.pcap`, **frame 489** has `tls.handshake.type = 1`, SNI extension type `0`, and `Server Name: localhost` (ASCII bytes `6c 6f 63 61 6c 68 6f 73 74`). **Frame 491** has `tls.handshake.type = 2` and `11` in separate handshake records, with subject `CN=localhost` in its Certificate. **Verdict: confirmed**. The raw record also shows that several handshake messages can share a TCP frame.

**Exchange 2 — extra-credit key logging and Wireshark.**

- **My prompt:** “what filter should I use to see decrypted traffic after applying keylog”.
- **Relevant assistant claim/advice:** Configure the TLS key log and use `http && tcp.port == 8443`; if decryption works, the request and response will be visible despite the HTTPS port.
- **My independent check:** With the key-log setting blank, Wireshark showed no HTTP under that filter (Figure 2). With the key log loaded, the **same capture** displayed frame **497** as `GET /secret-page.html HTTP/1.1` and frame **501** as `HTTP/1.1 200 OK`. The Follow TLS Stream view showed the original headers and 351-byte HTML body (Figures 3–4). **Verdict: confirmed**, with the important limitation that it works for sessions represented by the matching key log, not arbitrary TLS captures.

**Other AI use:** Guidance on PowerShell execution policy, local CA import, and TLS preference configuration. The report includes both unsuccessful attempts and observations that are trace-specific.
