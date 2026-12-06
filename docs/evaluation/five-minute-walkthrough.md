# Five-minute synthetic walkthrough

This walkthrough runs the Node-only synthetic sandbox from the CLI. It takes
about five minutes on a fresh checkout with Node 22.12+ and npm. It creates no
proof, no keys and no database, reads no secrets and uses zero real PII. It is
not a current pilot transfer and not production assurance.

The former walkthrough inspected the committed legacy 16-signal fixture with
`scripts/inspect_example.mjs`. Both were removed when the legacy profile was
retired: that profile was unsound against an untrusted prover (the wallet hash
and amount were free private inputs, and the credential circuit had no
issuance-tree check), so its proofs are not evidence.

## 1. Prepare the checkout (about 3 minutes)

```bash
git clone --branch main https://github.com/repfigit/clearproof.git
cd clearproof
npm exec --yes --package=npm@11.9.0 -- npm ci
npm run build
```

Record the `git rev-parse HEAD` value before continuing. Keep install time
separate from review time.

## 2. Run the sandbox (about 30 seconds)

```bash
node packages/cli/dist/index.js sandbox
```

The sandbox runs a synthetic two-VASP exchange: it signs and verifies a TRP-v3
request and response, builds and verifies a supervisor pack, and confirms that a
tampered pack is rejected. It exits non-zero if any check fails.

## 3. Record it (about 1 minute)

Copy the [report template](report-template.md) and fill only the fields this
walkthrough actually measured. Mark the rest unknown. Start the
[evaluation feedback form](https://github.com/repfigit/clearproof/issues/new?template=evaluation.yml)
afterward if the result was useful.

## What this does not show

- It does not generate or verify a `pilot-transfer-v3` proof, and it does not
  exercise encrypted storage, observations or history review. Use the
  [complete local pilot](../operations/local-pilot-acceptance.md) for those.
- It does not establish artifact or key provenance. The CLI build is local.
- A successful run is one completed example, not an internal or external review.

For a predeclared set of current-profile cases and expected labels, use the
[expected-outcome test pack](expected-outcomes.md).
