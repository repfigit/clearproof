# Resume a tenant sanctions re-screen

Use `POST /pilot/sanctions/rescreen` with an authenticated principal holding
`tenant:admin` and `evidence:decrypt`. The endpoint accepts 1–4,096 lowercase
raw EVM addresses in a private JSON body. It never resolves ENS. This operation
compares the supplied addresses with tenant records. It neither rebuilds a
sanctions tree nor publishes a root. The optional `sanctions_root` is a caller
label and provides no proof that the supplied addresses belong to that root.

## Run one page

Start with report-only mode. Save this synthetic example in a private file.

```json
{
  "sanctions_addresses": ["0x0000000000000000000000000000000000000001"],
  "auto_revoke": false,
  "idempotency_key": "synthetic-screen-01",
  "page": 0
}
```

Configure `CLEARPROOF_API_URL` and `CLEARPROOF_API_TOKEN` through your
operator environment. Keep credentials and outputs out of logs and Git.

```bash
node packages/cli/dist/index.js rescreen --input screen.json
```

Each call processes at most 32 credential IDs and 32 session IDs under the
tenant lock. It commits an encrypted checkpoint and releases the lock. Calls
are driven by the client. No background worker runs between calls.

| Status | Next step |
| --- | --- |
| `in_progress` | Retain this page's hit IDs. Set `page` to the returned `next_page` and submit again. |
| `completed` | Read cumulative `totals`, review hits across all pages and retain the final report. |
| `restart_required` | The final inventory count differs from the number of visited records. Keep earlier results and restart at page zero with a fresh key. |

Repeat a lost request with the same actor, tenant, key, page, address set and
options. Exact retries return the earlier page. HTTP 409 indicates conflicting
inputs, a missing predecessor or a request past the terminal page. After HTTP
429, wait before retrying the same page. Never advance based on a timeout.

## Interpret the results

The scan uses live, append-only inventories. Each page evaluates eligibility at
its own `rescreened_at`. An insertion ahead of a cursor can appear later. An
insertion behind a cursor causes the final count check to require a restart.
This is not a point-in-time snapshot. `visited` includes inactive or revoked
records. The top-level counts and hit IDs cover the current page. `totals`
accumulates counts across the run. Incomplete scans require further action.

With `auto_revoke` enabled the actor also needs `credential:revoke` and
authority for each matching issuer. **Earlier pages remain committed if a
later page fails.** Each page records its revocations in the audit ledger.
Only a completed run records the aggregate completion event. Session hits
are reported for review and do not alter transfer state.

For compatibility, omitting `page` uses one transaction for the whole scan.
Use paging for larger inventories. A single report exceeding 256 hits in
either inventory rolls back and returns HTTP 422.

To reproduce the list digest, deduplicate and sort the lowercase addresses.
Up to 256 unique addresses use `clearproof/sanctions-rescreen-list/v1`.
For larger sets, hash consecutive groups of 256 (including the shorter last
group) under `clearproof/sanctions-rescreen-chunk/v1`. Hash the ordered list
of hexadecimal digests under `clearproof/sanctions-rescreen-list/v2`. Each
step uses the repository's canonical `record_digest` function.
