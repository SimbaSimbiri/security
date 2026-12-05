# Experiment evidence

The CLI saves local, redacted HTTP request/response transcripts in this directory:

| File | Experiment |
| --- | --- |
| `01-read.txt` | Authenticated read |
| `02-denied.txt` | Read-only token attempts a write |
| `03-allowed.txt` | Write-capable token creates/updates a file |
| `04-verify.txt` | Read-only token verifies the file |
| `05-invalid-token.txt` | Optional deliberate authentication failure |

Transcript `.txt` files are excluded from Git by the root `.gitignore`. The selected, reviewed evidence for the completed assignment is already included in [`../auth-report.md`](../auth-report.md); that report is the submission artifact.

Redaction is a safeguard, not a guarantee. Inspect transcripts for sensitive query parameters or other credentials before copying or sharing them. Never commit live PATs or raw authentication headers. Do not rerun `scripts.compile_report` against the finalized report unless you deliberately want to replace its curated evidence blocks.
