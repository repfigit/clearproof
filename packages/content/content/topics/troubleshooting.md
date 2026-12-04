---
title: Troubleshooting
category: operations
order: 8
cli-topic: troubleshooting
---

# Troubleshooting

Common issues and fixes for clearproof development and deployment.

## Circuit compilation fails

**Symptom:** `scripts/test_development_circuits.py` exits with a circom error.

**Fix:** Ensure circom 2.2.2+ is installed and on your PATH:

```bash
circom --version
# Expected: circom compiler 2.2.2 or higher
```

If you see `command not found`, follow the [circom install guide](https://docs.circom.io/getting-started/installation/).

## `PII_MASTER_KEY` validation error at startup

**Symptom:** API startup rejects a missing or insufficiently long `PII_MASTER_KEY`.

**Fix:** Supply 64 hex characters or at least 32 UTF-8 bytes. Generate a random value for a disposable local evaluation:

```bash
export PII_MASTER_KEY="$(openssl rand -hex 32)"
```

The startup check validates encoding and length, not randomness. Protect and retain the key when encrypted records must survive restart; changing it can prevent decryption of existing records.

## Pilot statements still pin the old sanctions root

**Symptom:** After a sanctions rebuild, inspection rejects proofs made against the new root, or new proofs keep using the old one.

**Fix:** Rebuilding `artifacts/pilot_sanctions_tree.json` does not change what the registry pins. A registrar signs a `sanctions-root` approval for the new root and source digest, then publish it once per deployment with `scripts/publish_pilot_sanctions_head.py` (see the `update-sanctions` recipe). Re-verify the tree first with `python scripts/build_pilot_sanctions_tree.py --verify`. Do not bypass freshness checks to authorize a transfer.

## Hardhat tests fail with `HH700`

**Symptom:** `npx hardhat test` errors with `HH700: Artifact not found`.

**Fix:** Compile contracts before running tests:

```bash
cd packages/contracts
npx hardhat compile
npx hardhat test
```

## CORS errors in browser

**Symptom:** Browser console shows `Access-Control-Allow-Origin` errors when calling the API.

**Fix:** Set `CORS_ALLOWED_ORIGINS` to your frontend origin:

```bash
export CORS_ALLOWED_ORIGINS="http://localhost:3000"
```

Using `*` with credentials enabled will trigger a startup warning and may not work in all browsers.

## TypeScript build errors after pulling

**Symptom:** `npm run build` fails with type errors after `git pull`.

**Fix:** Clean install and rebuild:

```bash
rm -rf node_modules packages/*/dist
npm install
npm run build
```
