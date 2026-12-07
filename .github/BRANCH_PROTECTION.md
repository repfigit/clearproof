# Branch Protection — main

Enabled: 2026-07-27 (AIF-72). Updated: 2026-10-05 (added `lint`, `python-aggregate-coverage` and `dco`).

This file mirrors the live GitHub settings. Check them with:

```bash
gh api repos/repfigit/clearproof/branches/main/protection
```

## Required status checks (strict — require branches to be up to date or use GitHub Merge Queue)

Require up-to-date branches (`strict: true`) or GitHub Merge Queue (`merge_group` enabled in `.github/workflows/ci.yml`) so `sanctions-update/pending` PRs cannot merge after `main` advances without re-evaluating `Sanctions-Base-SHA` and the 50% count floor against current `main`.

- `python-tests`
- `typescript-build`
- `hardhat-tests`
- `protobuf-freshness`
- `license-compliance`
- `circuits` — real-proof circuit build, full Python suite with coverage
- `circuit-lint`
- `lint` — ruff check + format
- `python-aggregate-coverage` — combined database/mirror/operational coverage, 100% gate
- `dco` — every non-bot PR commit signed off by its author (`scripts/check_dco.sh`)

## Other rules

- Enforce admins: **no**
- Force pushes: **no**
- Branch deletions: **no**
