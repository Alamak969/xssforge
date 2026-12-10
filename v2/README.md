# XSSForge V2 — Foundation

A professional, authorization-first XSS assessment platform with a shared engine for a CLI and web dashboard. This directory is an additive V2 workspace; the legacy scanner at the repository root remains unchanged.

## Architecture

- `packages/xssforge_contracts`: shared request and result contracts.
- `packages/xssforge_security`: authorization and strict target-scope validation.
- `apps/api`: FastAPI service entry point.
- `apps/cli`: Typer CLI entry point.
- `tests`: V2 unit tests.

The first milestone deliberately provides platform foundations, not a complete scanner. Crawler, input discovery, context analysis, browser verification, persistence, workers, and the React dashboard will be implemented in subsequent milestones.

## Safety model

Scanning is not enabled by this scaffold. A future scan must require an explicit authorization record and an allowlisted target. Scope checks reject unsupported schemes, credentials in URLs, local/private IP literals, and hosts outside the exact or explicitly wildcarded allowlist. Network egress must additionally revalidate DNS results and every redirect at connection time; URL validation alone is not an SSRF defense.

## Development

```bash
cd v2
python -m pip install -e '.[dev]'
pytest
uvicorn apps.api.main:app --reload
xssforge-v2 --help
```

Python 3.12+ is required.