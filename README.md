# ProdReady

**A local-first production-readiness auditor for software repositories.**

ProdReady inspects source repositories before deployment. It is a local, read-only CLI with no required cloud account. It is separate from [PRWS](https://github.com/2KAY-kat/prws), which audits deployed websites.

> Early development: this build provides stack detection and an initial set of heuristic checks. It is not a security certification.

## Install

```sh
go install github.com/2KAY-kat/prodready/cmd/prodready@latest
```

Or build from source:

```sh
git clone https://github.com/2KAY-kat/prodready.git
cd prodready
go build -o prodready ./cmd/prodready
```

## Usage

```sh
prodready audit .
prodready audit ./backend --format json
prodready inspect .
prodready rules list
prodready version
```

Exit codes: 0 means no failing checks, 1 means one or more checks failed, and 2 means a command or scan error. Warnings and manual reviews are reported but do not currently fail the command.

## Initial checks

| ID | Category | Check |
|---|---|---|
| SEC-001 | Security | Hard-coded credential indicators |
| SEC-002 | Security | TLS verification disabled |
| CFG-001 | Configuration | Environment file ignore rule |
| DEP-001 | Dependencies | Expected lockfile presence |
| TEST-001 | Testing | Automated test files present |
| REL-001 | Reliability | Explicit container runtime user |
| DOC-001 | Documentation | Root README present |

## Safety and limitations

- Read-only; does not modify the audited project.
- Does not execute project scripts or shell commands.
- Skips common generated and dependency directories.
- Excludes real .env files from collected content.
- Credential findings never display matched values.
- Findings are heuristic and require human review.

A clean report does not prove that a system is secure or production-ready. More rule coverage, language-aware analysis, dependency vulnerability checks, and additional report formats are planned.

## Development

```sh
go test ./...
go vet ./...
go build ./cmd/prodready
```

The implementation is being developed in Go. A license will be selected before the first public release.
