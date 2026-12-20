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

## Recover a failed EU sanctions download

If **Build normalized sanctions address list** reports HTTP 401, HTTP 403 or an HTML login
page, check access to the [European Commission Financial Sanctions Files](https://webgate.ec.europa.eu/fsd/fsf#!/files).
The default uses the [public catalogue](https://data.europa.eu/data/datasets/consolidated-list-of-persons-groups-and-entities-subject-to-eu-financial-sanctions?locale=en)
when the repository secret is empty. A failed download leaves the last reviewed snapshot
in place. Treat its freshness as unverified until all feeds succeed.

1. Sign in with an authorized EU Login account. Under **Show settings for crawler/robot**,
   copy the complete HTTPS XML 1.1 download URL. The [FSF manual](https://circabc.europa.eu/d/a/workspace/SpacesStore/9cf02a9e-7604-4178-a21d-d0b6bdcb4114/MA_FSF_EN.pdf)
   describes the account-specific token. Keep the URL out of issues, commits and logs.
2. Store the URL as the Actions repository secret `EU_SANCTIONS_URL`. Only the fetch
   step receives it. The source manifest records a public label and the response digest.
3. Dispatch **Update Sanctions Tree** on current `main`. Confirm all sources fetched,
   the pilot tree verified and the comparison completed. Unchanged inputs need no PR.
   Never substitute an offline or partial list. If a PR is generated, follow the review
   and per-deployment publication steps below.

## Sanctions refresh checks awaiting approval

The scheduled job pushes to `sanctions-update/pending` using `GITHUB_TOKEN`.
GitHub can [require workflow approval](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow)
on the new pull request head. A review approval alone does not run CI or DCO.

1. Check the latest head and its base. Review the two artifact changes, source manifest, address additions and removals, and the count floor. If the trailer no longer matches current main, rerun the update on main and review the replacement head.
2. To inspect runs missing from the visible check list, use the exact pending revision.

   ```sh
   head=$(gh pr view sanctions-update/pending --json headRefOid --jq .headRefOid)
   gh api "repos/{owner}/{repo}/actions/runs?head_sha=$head" \
     --jq '.workflow_runs[] | [.name, .conclusion, .html_url] | @tsv'
   ```

3. If CI or DCO reports `action_required`, a maintainer with write access can select **Approve workflows to run** on the reviewed PR. Confirm all required checks pass on that same head before merging. Keep branch protection enabled.
4. For each pilot deployment, complete the separate human-confirmed sanctions head publication after the artifact update. Merging a PR has no on-chain effect.
