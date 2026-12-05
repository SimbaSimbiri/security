# Authentication / API Lab — Ray Simbiri

## 1. Access-Control Scheme

I used the **GitHub REST API** with two **fine-grained personal access tokens (PATs)** to test the difference between authenticating a request and authorizing an operation. A PAT is a bearer credential that I created in GitHub's token settings. The Python client sends it with each request instead of sending my GitHub password. GitHub evaluates both the credential and its restrictions, including which repositories it can access and which operations its permissions allow.

I selected only my private repository, `SimbaSimbiri/security-auth-lab`. The first token has **Contents: read** and the automatically included **Metadata: read** permission. For a controlled comparison, I created a second token with **Contents: read and write** for that same repository. GitHub requires Contents write permission to create or update an ordinary repository file through the Contents API. The experiments below show that the first token can read a file but cannot write one, while the second token can.

```mermaid
flowchart TD
    U[Account owner] --> S[GitHub fine-grained PAT settings]
    S --> R[Read PAT: selected repo + Contents read]
    S --> W[Write PAT: selected repo + Contents write]
    R --> A[Python CLI sends Bearer token over HTTPS]
    W --> A
    A --> G[GitHub REST API]
    G --> C{Does token authorize this operation?}
    C -->|Read PAT + GET| Y[200: file returned]
    C -->|Read PAT + PUT| N[403: write denied]
    C -->|Write PAT + PUT| Z[201: file created]
```

This flow is different from OAuth's authorization-code grant: there was no consent redirect, authorization code, or exchange at a token endpoint. I created each PAT directly through GitHub's settings and configured its repository permissions there. A valid PAT establishes the identity and access context of its owner, but it does not authorize operations outside its effective permissions.

References: [GitHub REST API authentication](https://docs.github.com/en/rest/authentication/authenticating-to-the-rest-api), [fine-grained PAT management](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens), [repository Contents API](https://docs.github.com/en/rest/repos/contents).

## 2. The App

I implemented a small Python CLI using `requests`. `src/github_client.py` constructs authenticated GitHub API requests; `src/cli.py` exposes the experiments; `src/evidence.py` records text transcripts with the Bearer token redacted. The code uses `.env` for local credentials, keeps that file out of Git through `.gitignore`, and makes the requests against `feat/auth-api-lab` rather than silently writing to the default branch.

| Command | API operation | Required repository permission | Purpose |
|---|---|---|---|
| `read` | `GET /contents/README.md` | Contents: read | Read from my private repository |
| `denied` | `PUT /contents/lab-evidence/scope-demo.txt` | Contents: write (not present) | Test an unauthorized write |
| `allowed` | Same `PUT` and payload | Contents: write | Repeat the write with permission |
| `verify` | `GET /contents/lab-evidence/scope-demo.txt` | Contents: read | Confirm the created file exists |

All requests use the repository API path `/repos/SimbaSimbiri/security-auth-lab`. For a write, the client first checks if the target already exists and includes its blob SHA if updating it. The test writes only a fixed, harmless text file, so it does not alter unrelated application files. An authorized PUT creates a real Git commit on the selected branch.

## 3. Auth-Flow Trace

**Credential issuance / grant type.** Both credentials are manually issued fine-grained PATs, not OAuth authorization-code or client-credentials tokens. I generated them in GitHub's token settings and never exchanged an authorization code for an access token.

**Permissions and endpoints.** The read PAT is restricted to `security-auth-lab`, with Contents read for the two GET requests and automatic Metadata read. It deliberately lacks Contents write, so the PUT must be rejected. The separate write PAT targets the same repository and permits Contents write, which is necessary for the PUT. I did not need to give the read PAT Issues, Actions, Administration, or access to other private repositories.

**Access tokens, refresh tokens, and expiry.** A GitHub PAT itself is the credential used on API requests. This flow does **not** return an OAuth token-response body, OAuth `scope` string, `expires_in` value, or refresh token. The PAT's validity ends at its configured expiration or when it is revoked; replacing it requires issuing a new PAT, not refreshing it with an OAuth refresh token. The API transcripts do not include the configured PAT expiration dates, so I cannot infer those dates from the response headers.

The following is **my redacted configuration record**, not JSON returned by a GitHub OAuth token endpoint. Null values mean those OAuth response fields were not issued in this flow:

```json
{
  "credential_type": "GitHub fine-grained personal access token",
  "access_token": "<REDACTED>",
  "token_type": "Bearer (HTTP request authorization scheme)",
  "expires_in": null,
  "scope": null,
  "refresh_token": null,
  "resource_owner": "SimbaSimbiri",
  "selected_repositories": ["security-auth-lab"],
  "repository_permissions": {
    "metadata": "read (automatic)",
    "contents": "read"
  }
}
```

**Where the token travels.** The actual credential is sent over HTTPS in `Authorization: Bearer ...`, not as a request query parameter or cookie. Here is the request header captured during my successful authenticated read (with the secret replaced before saving):

<!-- BEGIN EVIDENCE READ -->
```text
GET https://api.github.com/repos/SimbaSimbiri/security-auth-lab/contents/README.md?ref=feat%2Fauth-api-lab HTTP/1.1
Accept: application/vnd.github+json
Authorization: Bearer <REDACTED>
X-GitHub-Api-Version: 2026-03-10
User-Agent: security-auth-lab/1.0
```
<!-- END EVIDENCE READ -->

The corresponding real API response appears in Section 5.

## 4. Token-Leak Threat Model

**Leak scenario.** If either PAT is exposed in a Git commit, terminal log, or phishing attack, anyone possessing it could send requests as its owner within its granted access, without knowing my GitHub password or completing MFA again. The damage depends on the token's repository selection, permission level, expiration, and any other GitHub access checks.

**Read-token blast radius.** A stolen Contents-read PAT could retrieve files from `security-auth-lab`, including the code, report, and any sensitive data mistakenly committed to that private repository. It could read the allowed metadata as well. It would not authorize modifying repository contents, administering repository settings, or accessing other private repositories that were not selected for the token. My `403` result demonstrates the restriction on writing.

**Write-token blast radius.** The second PAT adds Contents write within the same repository. A thief could create, modify, or potentially delete ordinary repository files through permitted API operations, compromising integrity even without repository-administration access. The `201` response demonstrates that this is a meaningful additional capability. It does not automatically grant access to unrelated repositories or administrative endpoints, and workflow-file updates may require separate workflow permissions.

**Mitigations.** Restricting both PATs to one repository limits their resource access, while using Contents read for the normal client limits the actions an attacker could perform. Keeping the write-capable token only for this experiment and revoking it afterward reduces the period during which the elevated credential can be abused. PAT expiration and revocation bound a leaked token's useful lifetime, but unlike an OAuth access token there is no automatic refresh/rotation in this workflow; rotation means issuing a replacement credential and updating local configuration. Finally, GitHub rate limits slow automated bulk extraction or repeated destructive API calls and help surface unusual activity, although they cannot prevent a single harmful write. My responses exposed a primary `X-RateLimit-Limit: 5000` and remaining-request counters; those are service limits, not additional permissions.

References: [GitHub REST API rate limits](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api), [token expiration and revocation](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/token-expiration-and-revocation).

## 5. Proof It Works

My `read` command retrieved `README.md` from the private repository using the read-only PAT. GitHub returned **HTTP 200** and its actual file metadata. This excerpt retains the returned file path, blob SHA, size, permission header, and rate-limit counter rather than inventing an example payload.

<!-- BEGIN EVIDENCE READ_PROOF -->
```text
GET https://api.github.com/repos/SimbaSimbiri/security-auth-lab/contents/README.md?ref=feat%2Fauth-api-lab HTTP/1.1
Accept: application/vnd.github+json
Authorization: Bearer <REDACTED>
X-GitHub-Api-Version: 2026-03-10
User-Agent: security-auth-lab/1.0

Response JSON (selected original fields; not the full body):
HTTP status: 200
X-Accepted-GitHub-Permissions: contents=read
X-RateLimit-Limit: 5000
X-RateLimit-Remaining: 4990
{
  "type": "file",
  "name": "README.md",
  "path": "README.md",
  "sha": "e614b3dd79691d6d693def380b3398feb7a9b65b",
  "size": 9126,
  "encoding": "base64"
}
```
<!-- END EVIDENCE READ_PROOF -->

## 6. Reflection & Tinkering

**Authentication failure and troubleshooting.** My first attempt to read the repository returned **HTTP 401** with `"message": "Bad credentials"`, even though the environment variables appeared to be set. I initially suspected the branch-selection change, but that change only affected the target ref; it did not change the Bearer-header logic. I regenerated the PAT and tried loading it through PowerShell's `Read-Host -AsSecureString`. When I checked `$env:GH_READ_TOKEN.StartsWith("github_pat_")`, it returned `False`, so the value in that variable was not the fine-grained token I expected. I also tried a clipboard-based approach, but PowerShell rejected the command to clear the clipboard with `Set-Clipboard -Value ''`. I switched to storing the credentials locally in a gitignored `.env` file and using `python-dotenv` to load them. After that change, the exact same authenticated read succeeded with **HTTP 200**. The evidence showed this was a credential-loading issue, not a branch permission issue.

**What surprised me.** The distinction between a valid token and sufficient permissions was visible in the response codes: the read-only token succeeded with GET (`200`) and was denied on PUT (`403`), while the write-capable token performed that same PUT successfully (`201`). The denial body said `"Resource not accessible by personal access token"`. GitHub also returned `X-Accepted-GitHub-Permissions: contents=write; contents=write,workflows=write` for the PUT endpoint. This header lists acceptable permission combinations for that operation; it is not proof that my token has workflow-write permission.

Another unexpected detail was that the successful Contents API response included a `download_url` with its own token-bearing query parameter. This was not the PAT sent in the Authorization header, but the URL could still carry a temporary credential. Our original redaction code did not hide that value. We updated the sanitizer and its tests, and the report now redacts the query value as `?token=<REDACTED>`. That experience reinforced that safe logging requires checking **response data as well as request headers**.

**Checking the AI's explanation.** The assistant predicted that a repository-scoped Contents-read PAT would let me read a private file but would not permit a Contents API write. I checked the claim against three real responses: `GET README.md` returned `200`; a PUT with the read-only PAT returned `403` with the insufficient-access message; and an otherwise identical PUT with the write-capable PAT returned `201` with a content SHA and commit SHA. The observed result supports the claim. I also verified that the client's Authorization header was the correct place for the PAT; the later `download_url` finding does not change where the **request PAT** was sent.

<!-- BEGIN EVIDENCE INVALID -->
My original configuration failure produced a genuine 401 Bad credentials; I did not run a separate synthetic invalid-token probe.
<!-- END EVIDENCE INVALID -->

## 7. (Extra credit) Scope/Refresh Demonstration

I tested **least privilege** rather than token refresh because the GitHub PAT flow does not issue a refresh token. I kept the repository, branch, target file, and intended content the same. The only intended authorization difference was that one PAT had Contents read while the other had Contents write.

**A. Denied write with read-only PAT.** I attempted to create `lab-evidence/scope-demo.txt` using the read token. GitHub returned **403 Forbidden**, with `"Resource not accessible by personal access token"`. The `X-Accepted-GitHub-Permissions` header identified Contents write as an acceptable permission for the endpoint.

<!-- BEGIN EVIDENCE DENIED -->
```text
PUT https://api.github.com/repos/SimbaSimbiri/security-auth-lab/contents/lab-evidence/scope-demo.txt HTTP/1.1
Accept: application/vnd.github+json
Authorization: Bearer <REDACTED>
X-GitHub-Api-Version: 2026-03-10
User-Agent: security-auth-lab/1.0
Content-Type: application/json

Request JSON:
{
  "message": "lab: demonstrate fine-grained PAT contents permission",
  "content": "U2VjdXJpdHkgQVBJIGxhYjogZmluZS1ncmFpbmVkIFBBVCBwZXJtaXNzaW9uIGJvdW5kYXJ5LgpUaGlzIGZpbGUgaXMgaW50ZW50aW9uYWxseSBoYXJtbGVzcyBhbmQgY29udGFpbnMgbm8gY3JlZGVudGlhbHMuCg==",
  "branch": "feat/auth-api-lab"
}

Response JSON:
HTTP status: 403
X-Accepted-GitHub-Permissions: contents=write; contents=write,workflows=write
X-RateLimit-Limit: 5000
X-RateLimit-Remaining: 4995
{
  "message": "Resource not accessible by personal access token",
  "documentation_url": "https://docs.github.com/rest/repos/contents#create-or-update-file-contents",
  "status": "403"
}
```
<!-- END EVIDENCE DENIED -->

**B. Authorized write with write-capable PAT.** I repeated the same PUT using the separate token with Contents write. GitHub returned **201 Created**, identified the file, and created commit `cffb925de7f4fceba393bfb17e03c613e3c809a4`. The response excerpt below copies actual fields from GitHub; the temporary download URL credential is redacted.

<!-- BEGIN EVIDENCE ALLOWED -->
```text
PUT https://api.github.com/repos/SimbaSimbiri/security-auth-lab/contents/lab-evidence/scope-demo.txt HTTP/1.1
Accept: application/vnd.github+json
Authorization: Bearer <REDACTED>
X-GitHub-Api-Version: 2026-03-10
User-Agent: security-auth-lab/1.0
Content-Type: application/json

Request JSON:
{
  "message": "lab: demonstrate fine-grained PAT contents permission",
  "content": "U2VjdXJpdHkgQVBJIGxhYjogZmluZS1ncmFpbmVkIFBBVCBwZXJtaXNzaW9uIGJvdW5kYXJ5LgpUaGlzIGZpbGUgaXMgaW50ZW50aW9uYWxseSBoYXJtbGVzcyBhbmQgY29udGFpbnMgbm8gY3JlZGVudGlhbHMuCg==",
  "branch": "feat/auth-api-lab"
}

Response JSON (selected original fields; URL credential redacted):
HTTP status: 201
X-Accepted-GitHub-Permissions: contents=write; contents=write,workflows=write
X-RateLimit-Limit: 5000
X-RateLimit-Remaining: 4994
{
  "content": {
    "name": "scope-demo.txt",
    "path": "lab-evidence/scope-demo.txt",
    "sha": "409171e811fc51ad1aa565f5affd9dc523e0091a",
    "size": 121,
    "download_url": "https://raw.githubusercontent.com/SimbaSimbiri/security-auth-lab/feat/auth-api-lab/lab-evidence/scope-demo.txt?token=<REDACTED>"
  },
  "commit": {
    "sha": "cffb925de7f4fceba393bfb17e03c613e3c809a4",
    "message": "lab: demonstrate fine-grained PAT contents permission"
  }
}
```
<!-- END EVIDENCE ALLOWED -->

**C. Independent verification using read-only PAT.** After the write, my original read token retrieved the created file with **HTTP 200**. Both the creation response and verification response report the same blob SHA, `409171e811fc51ad1aa565f5affd9dc523e0091a`, and a size of **121 bytes**. The match confirms that the successful PUT changed the repository and that a read-only token can read the newly created file even though it cannot create it.

<!-- BEGIN EVIDENCE VERIFY -->
```text
GET https://api.github.com/repos/SimbaSimbiri/security-auth-lab/contents/lab-evidence/scope-demo.txt?ref=feat%2Fauth-api-lab HTTP/1.1
Accept: application/vnd.github+json
Authorization: Bearer <REDACTED>
X-GitHub-Api-Version: 2026-03-10
User-Agent: security-auth-lab/1.0

Response JSON (selected original fields; not the full body):
HTTP status: 200
X-Accepted-GitHub-Permissions: contents=read
X-RateLimit-Limit: 5000
X-RateLimit-Remaining: 4980
{
  "type": "file",
  "name": "scope-demo.txt",
  "path": "lab-evidence/scope-demo.txt",
  "sha": "409171e811fc51ad1aa565f5affd9dc523e0091a",
  "size": 121,
  "encoding": "base64"
}
```
<!-- END EVIDENCE VERIFY -->

The `403 → 201` comparison shows a real authorization boundary: successfully authenticating as the account owner did not by itself permit a repository write. Adding the necessary permission, through a separate appropriately scoped PAT, changed the outcome without changing the requested operation.

## Appendix: AI usage (if any)

I used ChatGPT to help design the Python client, explain fine-grained PAT permissions, troubleshoot authentication, and review the experimental evidence. The following are relevant excerpts from our actual discussion, with verification from my API results.

**Exchange 1 — Choosing the access-control test**

> **My question (excerpt):** “...should I use a different branch in the already established repository I used for assignment one on pki ... or create a new one?”
>
> **Assistant's answer (excerpt):** “For this assignment, I recommend using Python and GitHub's REST API with a fine-grained personal access token (PAT).” The assistant proposed testing Contents read versus Contents write on one private repository.

**Verification:** I created `security-auth-lab` as a private repository, executed a read (`200`), then compared an underprivileged PUT (`403`) with an authorized PUT (`201`). Those observations support the proposed test design.

**Exchange 2 — Explaining an initial 401**

> **My question:** “so I regenerated the token but still get this error, is it because of your latest branch fix”
>
> **Assistant's answer (excerpt):** “No, the latest branch fix should not be causing the `401 Bad credentials` error.”

**Verification:** The CLI's request still used `Authorization: Bearer ...` after the branch fix. Checking the PowerShell variable showed it did not begin with `github_pat_`. Loading the actual PAT through `.env` produced an authenticated `200` without reversing the branch change. This supports the explanation, though it does not isolate exactly what went wrong with the original paste.

**Exchange 3 — Changing token loading**

> **My question:** “what might be the problem? can't we just use an .env value?”
>
> **Assistant's answer (excerpt):** “Yes, we can absolutely use a `.env` file ... It will eliminate the repeated PowerShell token-loading problems.”

**Verification:** After the program was updated to use `python-dotenv`, the authenticated read returned `200`, with the original token hidden from the logged Authorization header. The repository's `.gitignore` excludes `.env`, so local credentials are not part of the committed implementation.

**Exchange 4 — A limitation of the generated implementation**

The assistant originally focused on redacting the request's Bearer header. During the successful write, I observed a separate credential-looking token query value in the API's `download_url`. I corrected the evidence sanitizer so that the response URL is also redacted. This was an additional security detail that became visible only after running the real API call.
