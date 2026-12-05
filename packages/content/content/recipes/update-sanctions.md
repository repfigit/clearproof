---
title: Update the Pilot Sanctions Tree
prereqs:
  - contracts-deployed
estimated-time: 5 min
---

# Update the Pilot Sanctions Tree

Rebuild the `pilot-transfer-v3` sanctions tree from the normalized feed output and publish its root as the `Kind.Sanctions` head of a `PilotCurrentRegistry` you deployed. Until the head is published, pilot statements keep pinning the old sanctions root. Run the steps from the repository root.

The legacy `SanctionsOracle` relay (`make update-sanctions-oracle`, `make relay-sanctions`) was retired with the legacy 16-signal profile.

## 1. Build the normalized address list from live feeds

```bash:run
python scripts/build_sanctions_tree.py
```

Expected: address count and list digest printed, `artifacts/sanctions_tree.json` written from the live OFAC and EU feeds.

Do not pass `--offline` with the default artifact path when updating a reviewed repository checkout: `--offline` writes only the hardcoded seed addresses and causes Step 2 to abort on the >50% address-drop guard while leaving `artifacts/sanctions_tree.json` out of sync. For an offline smoke test, write to disposable paths instead:

```bash
python scripts/build_sanctions_tree.py --offline --output /tmp/sanctions_tree.json
python scripts/build_pilot_sanctions_tree.py --input /tmp/sanctions_tree.json --output /tmp/pilot_sanctions_tree.json
```

## 2. Derive the pilot tree

```bash:run
python scripts/build_pilot_sanctions_tree.py
```

Expected: `artifacts/pilot_sanctions_tree.json` written with a depth-20 root over the key-sorted raw addresses.

## 3. Re-verify the pilot tree

```bash:run
python scripts/build_pilot_sanctions_tree.py --verify
```

Expected: the rebuilt root matches the artifact. Auditors run the same check, because the circuit checks gap adjacency only and the publisher is trusted for sortedness.

## 4. Publish the sanctions head

This step is not run by `clearproof recipes --run`: it needs a registrar-signed `sanctions-root` approval for this root and source digest, and it waits for a typed confirmation. Run it once per deployment; add `--dry-run` first to print the plan.

```bash
python scripts/publish_pilot_sanctions_head.py \
  --approval sanctions-root-approval.json --trust root-authorities.json \
  --contract 0xyour_registry_address --chain-id 11155111 \
  --runtime-sha256 RUNTIME_SHA256_FROM_DEPLOYMENT_MANIFEST
```

Expected: the current and proposed heads, then a transaction hash after you confirm. Use `--target checkpoint` to publish to `PilotRootCheckpoint` instead.
