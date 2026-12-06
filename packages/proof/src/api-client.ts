const INPUT_LIMIT = 1024 * 1024;
const OUTPUT_LIMIT = 2 * 1024 * 1024;

/** Every authenticated pilot and wallet-ownership route, with path templates as published. */
export const PILOT_AND_WALLET_ROUTES = [
  '/pilot/credential/enroll',
  '/pilot/credential/list',
  '/pilot/credential/backfill',
  '/pilot/credential/revoke',
  '/pilot/policy/approve',
  '/pilot/policy/activate',
  '/pilot/policy/diff',
  '/pilot/policy/diff/stored',
  '/pilot/proof/inspect',
  '/pilot/proof/evaluate',
  '/pilot/proof/authorize',
  '/pilot/proof/backfill-consumptions',
  '/pilot/proof/observe',
  '/pilot/proof/observations/read',
  '/pilot/proof/observations/report',
  '/pilot/proof/observations/list',
  '/pilot/proof/jobs',
  '/pilot/proof/jobs/{job_id}',
  '/pilot/proof/jobs/{job_id}/cancel',
  '/pilot/proof/jobs/{job_id}/retry',
  '/pilot/events/ingest',
  '/pilot/events/investigate',
  '/pilot/events/queue',
  '/pilot/fireblocks/{integration_id}',
  '/pilot/usage',
  '/pilot/readiness/{capability}/{target_id}',
  '/pilot/profiles',
  '/pilot/profiles/read',
  '/pilot/sessions',
  '/pilot/sessions/read',
  '/pilot/bilateral/send',
  '/pilot/bilateral/probe',
  '/pilot/bilateral/receive',
  '/pilot/audit/append',
  '/pilot/audit/verify',
  '/pilot/audit/export',
  '/pilot/evidence/export',
  '/pilot/custody/{integration_id}',
  '/pilot/admin/api-keys',
  '/pilot/admin/api-keys/{key_id}/revoke',
  '/pilot/admin/api-keys/{key_id}/rotate',
  '/pilot/roots/quorum-publish',
  '/pilot/roots/quorum-clear-halt',
  '/pilot/roots/quorum-status',
  '/pilot/sanctions/rescreen',
  '/wallet/ownership/challenge',
  '/wallet/ownership/verify',
  '/wallet/ownership/attestations/{attestation_id}',
  '/wallet/ownership/revoke',
  '/wallet/ownership/delegation-check',
  '/wallet/ownership/evidence/{attestation_id}',
  '/wallet/ownership/credential',
] as const;

export type ReportPath = (typeof PILOT_AND_WALLET_ROUTES)[number];

/** Pilot and wallet-ownership routes that accept HTTP GET (some, such as `/pilot/admin/api-keys`, also accept POST). */
export const GET_PILOT_AND_WALLET_ROUTES: ReadonlySet<ReportPath> = new Set([
  '/pilot/proof/jobs',
  '/pilot/proof/jobs/{job_id}',
  '/pilot/usage',
  '/pilot/readiness/{capability}/{target_id}',
  '/pilot/admin/api-keys',
  '/pilot/roots/quorum-status',
  '/wallet/ownership/attestations/{attestation_id}',
  '/wallet/ownership/evidence/{attestation_id}',
]);

const SAFE_PATH_PARAM_RE = /^[A-Za-z0-9._:@-]{1,128}$/;

export interface PilotApiRequestOptions {
  base: string;
  token: string;
  path: ReportPath;
  method?: 'GET' | 'POST';
  params?: Record<string, string>;
  query?: Record<string, string | number | boolean | undefined>;
  body?: Record<string, unknown> | Buffer;
  signal?: AbortSignal;
}

export function resolveReportPath(path: ReportPath, params?: Record<string, string>): string {
  const resolved = path.replace(/\{([a-z_]+)\}/g, (_match, name: string) => {
    const raw = params?.[name];
    if (
      typeof raw !== 'string' ||
      !SAFE_PATH_PARAM_RE.test(raw) ||
      raw === '.' ||
      raw === '..' ||
      raw.includes('..')
    ) {
      throw new Error(`Invalid path parameter: ${name}`);
    }
    return encodeURIComponent(raw);
  });
  return resolved;
}

export function reportEndpoint(base: string, path: ReportPath, params?: Record<string, string>): URL {
  const url = new URL(base);
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (url.username || url.password || url.search || url.hash || url.pathname !== '/' ||
      (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback))) {
    throw new Error('Invalid API origin');
  }
  url.pathname = params ? resolveReportPath(path, params) : path;
  return url;
}

async function readJsonObjectResponse(response: Response): Promise<Record<string, unknown>> {
  if (!response.ok || !response.body) {
    await response.body?.cancel();
    throw new Error('Comparison request rejected');
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > OUTPUT_LIMIT) throw new Error('Response limit exceeded');
      chunks.push(value);
    }
  } finally {
    try { await reader.cancel(); }
    finally { reader.releaseLock(); }
  }
  const report = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  if (!report || typeof report !== 'object' || Array.isArray(report)) throw new Error('Invalid report');
  return report as Record<string, unknown>;
}

export async function requestPilotApi(options: PilotApiRequestOptions): Promise<Record<string, unknown>> {
  const { base, token, path, params, query, body, signal } = options;
  if (!token || /[\s\x00-\x1f\x7f]/.test(token)) {
    throw new Error('Invalid comparison configuration');
  }
  const method = options.method ?? (GET_PILOT_AND_WALLET_ROUTES.has(path) && body === undefined ? 'GET' : 'POST');
  const url = reportEndpoint(base, path, params);
  if (query) {
    for (const [key, value] of Object.entries(query)) {
      if (value !== undefined) url.searchParams.set(key, String(value));
    }
  }
  const headers: Record<string, string> = { Authorization: `Bearer ${token}` };
  let encodedBody: Uint8Array<ArrayBuffer> | undefined;
  if (method === 'POST') {
    const buf = Buffer.isBuffer(body) ? body : Buffer.from(JSON.stringify(body ?? {}), 'utf8');
    if (buf.length === 0 || buf.length > INPUT_LIMIT) {
      throw new Error('Invalid comparison configuration');
    }
    headers['Content-Type'] = 'application/json';
    encodedBody = new Uint8Array(buf);
  }
  const response = await fetch(url, {
    method,
    headers,
    ...(encodedBody ? { body: encodedBody } : {}),
    redirect: 'error',
    signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(30_000)]) : AbortSignal.timeout(30_000),
  });
  return readJsonObjectResponse(response);
}

export async function requestReport(base: string, token: string, path: ReportPath, input: Buffer, signal?: AbortSignal): Promise<Record<string, unknown>> {
  if (!token || /[\s\x00-\x1f\x7f]/.test(token) || input.length === 0 || input.length > INPUT_LIMIT) {
    throw new Error('Invalid comparison configuration');
  }
  return requestPilotApi({ base, token, path, method: 'POST', body: input, signal });
}
