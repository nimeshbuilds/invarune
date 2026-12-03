# Invarune security policy

Report vulnerabilities through the [central private report form](https://github.com/nimeshbuilds/.github/security/advisories/new) and name the affected repository (nimeshbuilds/invarune). If the affected Nimesh Builds repository offers **Security → Report a vulnerability**, that private reporting channel may also be used.

Please do not open a public issue for a suspected credential leak, authorization bypass, or exploitable vulnerability. Do not include exploit details, credentials, or private cluster data in a public issue or discussion. Only investigate systems you own or have permission to test.

Include the affected commit or version, a minimal reproduction using synthetic data, the expected boundary, and the observed impact. Identify the surface involved: the `invscan` CLI, a source or skill-directory scan, a built-image scan, optional analyst review (native LLM APIs, a custom HTTP gateway, or a Codex, Claude Code, or Grok Build CLI), or published packages. Remove tokens, keys, private scan targets, report contents, and account identifiers before sending a report.

## Supported code

This project is in early development. Security fixes target the current default branch. Older snapshots and published releases do not have a separate maintenance commitment.

Maintainers will review reports and coordinate remediation and disclosure where applicable. No fixed response or resolution time is promised.
