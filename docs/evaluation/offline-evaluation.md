# Evaluate a synthetic exchange and review a supervisor pack

This source-checkout workflow runs on Node 22.12+ with no database, network
access or customer data needed after installation. It signs synthetic bilateral
messages, verifies a two-entry supervisor export and checks that a modified
entry is rejected. It generates no Groth16 proof and consumes no authorization.
Use the [local pilot acceptance procedure](../operations/local-pilot-acceptance.md)
for a development-key proof run.

## Generate a review packet

From a [built checkout](../operations/onboarding.md#quick-node-only-sandbox),
choose a new output directory under an existing private parent.

```bash
work=$(mktemp -d)
node packages/cli/dist/index.js evaluate --cases 100 --out "$work/evaluation"
```

Open `summary.html` in the output directory. The report shows the number of
signed entries, how many entry hashes could be recomputed and how many relied
on signed redaction. The saved example is the warm-up case. Each measured
exchange generates fresh keys. The CLI saves only public keys and synthetic
messages, never the signing keys.

| File | Reviewer use |
| --- | --- |
| `evaluation.json` | Check the runtime, assurance flags, raw timings and SHA-256 digest of each companion file |
| `summary.html` | Read the unsigned local result and timing summary offline |
| `supervisor-pack.json` | Re-run the verifier on the signed audit export |
| `checkpoint-public-key.hex` | Reproduce the synthetic verification with its generated public key |
| `bilateral-request.json`, `bilateral-response.json` | Inspect the example message structure |

The command refuses an existing output directory. Treat a nonzero exit or
missing `evaluation.json` as an incomplete run. Discard partial reports and
retry in a fresh directory.

## Verify independently

This example trusts the adjacent key **only for the synthetic exercise**.
For a separate institution, obtain the expected checkpoint key from an
independently authenticated source. A key sent alongside an unknown pack
cannot establish who signed it.

```bash
node packages/cli/dist/index.js verify-pack \
  --pack "$work/evaluation/supervisor-pack.json" \
  --public-key "$(cat "$work/evaluation/checkpoint-public-key.hex")" \
  --html "$work/review.html" --json
```

Exit code 0 means verification passed against that key. Code 1 indicates
rejection and code 2 indicates a read or JSON parsing failure. Choose a new
HTML filename each time. The static review omits entry contents and includes
a digest of the exact input bytes. Recheck the signed pack before relying on
any forwarded summary. Neither a signature nor a locally computed digest
establishes source truth, legal compliance or settlement.

## Compare runs

The default is 25 measured cases. Choose 1–1,000. The CLI excludes a single
warm-up, records sequential wall-clock milliseconds and uses nearest-rank
percentiles. The first timer includes key generation, signing, request and
response verification, pack creation, pack verification and the tamper test.
The second measures repeated verification of the same parsed two-entry pack,
excluding disk reads and JSON parsing.

Use the same revision, Node version, machine, load and case count across
runs. Record those conditions and the raw samples with the
[evaluation record](report-template.md). The two timers measure local work
only. They cannot predict a prover, database, Vault or network service's latency.
