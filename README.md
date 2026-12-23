# ProdReady

**A local-first production-readiness auditor for software repositories.**

ProdReady inspects a codebase before deployment and reports actionable risks across security, dependencies, configuration, reliability, testing, databases, APIs, infrastructure, deployment, observability, architecture, and documentation.

It is designed to run locally, read-only by default, with no required cloud account. It is a source-repository audit tool, distinct from PRWS, which audits deployed websites.

## Status

Early development. The initial milestone is a reliable CLI foundation, repository and stack detection, an extensible rule engine, and a useful terminal report. Checks will be applicability-aware: irrelevant checks should be marked not applicable rather than treated as failures.

## Intended usage

```sh
prodready audit .
prodready inspect .
prodready rules list
prodready audit . --format json
```

## Design principles

- Read-only by default; never modify the audited project.
- Do not execute arbitrary project scripts during an audit.
- Never print secret values or upload repository contents.
- Explain every finding and provide practical remediation.
- Distinguish failures, warnings, manual reviews, passes, and not-applicable checks.
- A score must never conceal a critical finding.

## Development

The project is being built in Go. See the implementation branch for current development work.

## License

License to be selected before the first public release.
