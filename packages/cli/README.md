# @clearproof/cli

Command-line tool for Clearproof. Nothing here is audited, and no production proving keys exist.

| Commands | Profile | What they do |
| --- | --- | --- |
| `inspect-current`, `authorize-current`, `observation`, `policy diff`, `investigation` | Current pilot (`pilot-transfer-v3`, 8 public signals) | Call an authenticated Clearproof API that an operator runs. |
| `verify-pack`, `sandbox` | Current pilot (pure Node, no Python) | Offline verification of FATF supervision evidence packs (`verify-pack`) and turnkey two-VASP TRP-v3 + WORM supervision sandbox (`sandbox`). |
| `doctor`, `counterparty`, `verify-history` | Current pilot | Run local/offline checks via `--python <executable>` from a source checkout (see below). |
| `explain` | Current pilot | Describe one of the eight public signals. |
| `help`, `recipes`, `report` | General | Documentation, recipes and a pre-filled issue link. |

## Evaluate from the unreleased source checkout

After building, run `node packages/cli/dist/index.js evaluate --out ./evaluation --cases 100`
from the repository root. Use a new directory. The CLI writes a synthetic
two-party exchange, signed supervisor pack, timing samples, file digests and
an offline HTML report. It creates no proof. The default is 25 measured cases.

Add `--html review.html` to `verify-pack` for an independent, aggregate-only
review of a supplied pack. Supply a separately trusted checkpoint key. The
HTML file must be new. A rejected pack still sets a failing exit code.

## Inspect cryptography from the unreleased checkout

```sh
node packages/cli/dist/index.js crypto assess
uv sync --locked --all-extras
node packages/cli/dist/index.js crypto benchmark --python .venv/bin/python --cases 100
```

The assessment prints the bundled source inventory offline. Add `--require-hybrid` to the assessment to exit 1 when either hybrid encryption or dual signatures are optional or absent, as they are in the current pilot. The benchmark runs a trusted Python executable in the current checkout with synthetic data and ephemeral keys. It does not enable the experimental packet in the pilot.

## Install

```bash
npm install -g @clearproof/cli
clearproof --help
```

Or build from a source checkout:

```bash
npm ci
npm run build
node packages/cli/dist/index.js --help
```

## Retired legacy commands

`prove`, `verify` and `demo` were removed with the legacy 16-signal profile. Its
circuit was unsound against an untrusted prover: the wallet hash and the amount
were free private inputs, and the credential circuit had no issuance-tree check.
Use `inspect-current` and `authorize-current` for `pilot-transfer-v3` proofs.

## Artifact doctor

`doctor` works only from a source checkout. `--python` is required and must be
the Python executable of that checkout's environment, because the command runs
the `src.prover.pilot_artifacts` module with it. Run it from the checkout root.
An npm-only install has no such module, and the command then reports
`doctor_configuration_or_runtime_failed`.

Inspect local pilot files using an independently reviewed manifest pin:

```bash
node packages/cli/dist/index.js doctor --python .venv/bin/python \
  --artifacts /path/to/pilot-artifacts \
  --trusted-manifest-digest APPROVED_LOCAL_DEVELOPMENT_MANIFEST_DIGEST
```

Exit 0 means the pinned development files match; `production_eligible` remains
false. Add `--mode production` to check production eligibility: every supported
manifest currently rejects with exit 1. Profile and policy-schema support are
reported separately. The command never downloads, proves, publishes or consumes
an authorization. It bounds runtime/output,
and omits paths and file contents from diagnostics. See the
[artifact guide](https://github.com/repfigit/clearproof/blob/main/docs/internal/PILOT_ARTIFACT_DOCTOR.md) for trust and
historical-profile limits. A bundle's own claimed pin is not independent approval.

## Policy comparison

`policy diff` calls the authenticated Python API; it does not duplicate policy
semantics in JavaScript. Provide an operator-selected API origin and provision
`CLEARPROOF_API_TOKEN` in the environment through your secret manager. The token
needs `policy:read` and `evidence:decrypt`. Input is read from stdin and the
counterfactual JSON report is written to stdout.

```bash
# Pipe comparison JSON from an authorized encrypted source into this command:
node packages/cli/dist/index.js policy diff --api-url https://your-api.example

# Use retained before/after policy digests and case digests as the stdin payload:
node packages/cli/dist/index.js policy diff --api-url https://your-api.example --stored
```

The default input is `{ "before": ..., "after": ..., "cases": [...] }`.
With `--stored`, it is `{ "before_digest": "...", "after_digest": "...",
"case_digests": ["..."] }`. See the [policy evaluation guide](https://github.com/repfigit/clearproof/blob/main/docs/internal/PILOT_POLICY_EVALUATION.md) for
schemas, limits, roles and interpretation. Keep the output inside the tenant's
protected workflow. Do not place customer snapshots or tokens in arguments or
plaintext files.

HTTPS is required except literal loopback HTTP for local evaluation. The origin
must have no credentials, path, query or fragment. Redirects are rejected.
Input is limited to 1 MiB/10 seconds; the API request and response share a
30-second deadline and the response is limited to 2 MiB. Errors return exit 1
with a generic diagnostic; no submitted values or response bodies are echoed.
A comparison neither activates a policy nor consumes transfer authorization.

## Investigation reports

The `investigation timeline` and `investigation queue` commands read JSON from
stdin and use the same explicit API origin and environment token as policy
comparison. The token needs `evidence:read` and `evidence:decrypt`.

```bash
# Pipe a TransferScope object into the timeline command:
node packages/cli/dist/index.js investigation timeline --api-url https://your-api.example

# Pipe QueueRequest JSON, such as {}, into the queue command:
node packages/cli/dist/index.js investigation queue --api-url https://your-api.example --pages 8
```

Both default to readable text; `--json` emits the report. Timeline text displays
independent states, findings and source/receipt times. It does not infer
settlement from compliance approval. Output belongs in protected tenant workflows.

Queue collection follows continuation through empty filtered pages, rejects
nonadvancing cursors and duplicate transfer scopes, and sorts the collected
results by reported age. `--pages` defaults to 1 and permits 1–32. The collection
has a 60-second deadline; each HTTP request retains its 30-second bound. A page
budget exhausted before the final page produces an explicitly partial report
with `next_cursor`; pass that digest as `after` in the next stdin request.
Starting from a cursor is also marked partial relative to the whole queue.
Pages have separate observation times and are not a frozen historical snapshot.
Terminal-control characters in rendered fields reject instead of being executed.

## Recipes

`clearproof recipes` lists the recipes and `clearproof recipes <name>` prints one.
Nothing is executed unless you add `--run`. With `--run`, the CLI shows each
step and asks before running it. All steps of a recipe run in one `bash` session
started in the current directory, so a `cd` or `export` in one step still
applies to the next; the recipes expect the root of a source checkout. Each step
is limited to 60 seconds and is killed, with everything it started, when the
limit passes. Steps cannot read from the terminal, so commands that ask for
typed confirmation are documented in the recipe for you to run yourself. After a
failed step the CLI asks whether to continue. `--run` requires `bash`.

The recipes cover the `pilot-transfer-v3` contract deployment and sanctions-head publication.

## Links

- [Main repository](https://github.com/repfigit/clearproof)
- [Circuit documentation](https://github.com/repfigit/clearproof/tree/main/packages/circuits)

## License

Apache-2.0
