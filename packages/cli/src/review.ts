import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';

export function sha256(bytes: Buffer): string {
  return createHash('sha256').update(bytes).digest('hex');
}

export interface Timing {
  name: string;
  p50: number;
  p95: number;
  samples: number[];
}

/** Only render numeric aggregates, digests, and verifier-owned labels. Never embed the pack. */
export function writeReview(file: string, bytes: Buffer, pack: unknown,
  result: { valid: boolean; reasons: string[] }, timings?: Timing[]) {
  const entries = result.valid ? (pack as { entries: {metadata_redacted: boolean}[] }).entries : [];
  const redacted = entries.filter(entry => entry.metadata_redacted).length;
  const outcome = result.valid ? 'Verified' : 'Rejected';
  const benchmark = timings ? `
    <h2>Local benchmark</h2>
    <p>${timings[0].samples.length} sequential cases &middot; one warm-up excluded &middot; milliseconds</p>
    <table><thead><tr><th>Operation</th><th>Median (p50)</th><th>p95</th></tr></thead><tbody>
    ${timings.map(t => `<tr><td>${t.name}</td><td>${t.p50.toFixed(3)}</td><td>${t.p95.toFixed(3)}</td></tr>`).join('')}
    </tbody></table>
    <p>Each case verified a signed request, response and supervisor pack, then rejected a modified entry.
    The verification timer measures the in-memory pack check alone.</p>` : '';
  const details = result.valid ? `
    <p>Pack and checkpoint signatures matched the supplied key. Checksums, chain links and checkpoint range passed.</p>
    <div class="stats"><div><b>${entries.length}</b>Signed entries</div>
    <div><b>${entries.length - redacted}</b>Hashes recomputed</div><div><b>${redacted}</b>Redacted entries</div></div>
    <p>For redacted entries the reviewer relies on the signed export and chain links. Omitted metadata cannot be reconstructed.</p>`
    : `<p>Do not rely on this export. Verification returned</p><code>${result.reasons.join(', ')}</code>`;
  const html = `<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Clearproof · Evidence review</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f3f6f6;color:#142d37;font:16px/1.6 system-ui,sans-serif}
main{max-width:820px;margin:auto;padding:5vw 24px}header{display:flex;justify-content:space-between;flex-wrap:wrap;
border-bottom:2px solid #193e49;padding-bottom:14px;letter-spacing:.08em;font-size:13px;font-weight:650}
h1{font-size:clamp(28px,5vw,44px);line-height:1.12;margin:32px 0 18px}h2{font-size:21px;margin:30px 0 0}
strong{color:${result.valid ? '#006552' : '#a32921'}}.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.stats div,code{background:white;padding:16px;border:1px solid #ccdada;border-radius:8px;display:block}
b{font-size:32px;display:block}code{overflow-wrap:anywhere}table{border-collapse:collapse;width:100%}
td,th{text-align:right;border-bottom:1px solid #bbcdd0;padding:10px 4px}td:first-child,th:first-child{text-align:left}
footer{margin-top:26px;border-top:1px solid #bbcdd0;padding-top:16px;font-size:14px}
</style><main><header><span>CLEARPROOF</span><span>${timings ? 'SYNTHETIC EVALUATION' : 'OFFLINE REVIEW'}</span></header>
<h1>Supervisor pack &middot; <strong>${outcome}</strong></h1>${details}${benchmark}
<h2>Pack SHA-256</h2><code>${sha256(bytes)}</code>
<footer>${timings ? 'This exercise uses fresh synthetic keys and creates no Groth16 proof. ' : ''}
Confirm signer trust independently. This local summary is unsigned. Verification cannot establish source truth,
legal compliance or settlement.</footer></main></html>`;
  writeFileSync(file, html, { flag: 'wx', mode: 0o600 });
}
