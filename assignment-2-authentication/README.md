# GitHub API Authentication and Access Control

A Python command-line application that uses the GitHub REST API to examine how fine-grained personal access tokens (PATs) authenticate requests and restrict access to repository resources.

The project compares a **read-only token** with a **read/write token** against the same file-contents endpoint. It demonstrates that a valid credential is not necessarily authorized to perform every action.

The complete analysis, real HTTP responses, threat model, and reflection are in **[auth-report.md](auth-report.md)**.

## How it works

The client sends requests over HTTPS using the `Authorization: Bearer <token>` header. The tokens are restricted to `SimbaSimbiri/security-auth-lab`:

| Command | Operation | Token permission | Observed status |
| --- | --- | --- | --- |
| `read` | Read `README.md` | Contents: read | `200 OK` |
| `denied` | Attempt to create `lab-evidence/scope-demo.txt` | Contents: read | `403 Forbidden` |
| `allowed` | Create the same file | Contents: read/write | `201 Created` |
| `verify` | Read the newly created file | Contents: read | `200 OK` |

The successful write created a commit on `feat/auth-api-lab`. The final read returned the same file SHA as the write response, confirming the file was created. These statuses describe the recorded experiment, not guaranteed results for future runs.

## Setup

Requires Python 3.10+ and fine-grained GitHub PATs with access to the original experiment repository, `SimbaSimbiri/security-auth-lab`. That repository was private during the recorded tests.

On Windows PowerShell, from this assignment directory:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Create a local `.env` file (you can copy `.env.example` if present):

```dotenv
GH_READ_TOKEN=YOUR_READ_ONLY_PAT
GH_WRITE_TOKEN=YOUR_READ_WRITE_PAT
```

Replace the placeholders locally with actual tokens. Grant `Contents: Read-only` to the first PAT and `Contents: Read and write` to the second. For the recorded experiment, both credentials were restricted to `security-auth-lab`. The `.env` file is gitignored and must never be committed or shared. The CLI loads these values locally.

## Running the client

```powershell
python -m src.cli read
python -m src.cli denied
python -m src.cli allowed
python -m src.cli verify
```

The CLI targets the original `security-auth-lab` repository on `feat/auth-api-lab` by default; use `--branch BRANCH_NAME` to select another branch. The `allowed` command **creates or updates a real repository file and commit**. Run it only when intentionally reproducing the permission experiment. To test an invalid credential separately, use `python -m src.cli bad-token`.

Transcripts are saved to `evidence/` after redaction. For the observations from the completed experiment, consult `auth-report.md`; there is no need to regenerate its evidence sections.

## Tests and submission check

```powershell
python -m pytest
python -m scripts.check_submission
```

The tests use mocked API responses and do not require PATs. GitHub Actions runs the tests on pushes and pull requests.

## Project layout

```text
src/                    GitHub REST client, CLI and evidence redaction
scripts/                Evidence utilities and report checks
tests/                  Offline tests
evidence/               Local, ignored request/response transcripts
auth-report.md          Final lab report and verified API evidence
lab-evidence/            Harmless file created in the write-permission demonstration
```

## Security considerations

Treat PATs as secrets. Do not place them in source code, reports, logs, Git history, or screenshots. Review even redacted API responses for temporary credentials in URLs before sharing them. Use narrowly scoped, short-lived tokens, revoke the temporary write-capable PAT after testing, and retain the original API target in the report as part of the experiment record.
