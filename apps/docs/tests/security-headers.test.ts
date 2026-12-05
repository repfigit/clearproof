import { describe, expect, it } from 'vitest';
import { contentSecurityPolicy, securityHeaders } from '../security-headers.mjs';
import nextConfig from '../next.config.mjs';

function directives(policy: string): Map<string, string[]> {
  return new Map(
    policy.split(';').map(part => {
      const [name, ...values] = part.trim().split(/\s+/);
      return [name, values] as [string, string[]];
    }),
  );
}

describe('documentation security headers', () => {
  it('serves a restrictive production Content-Security-Policy', () => {
    const csp = directives(contentSecurityPolicy());
    expect(csp.get('default-src')).toEqual(["'self'"]);
    expect(csp.get('script-src')).toEqual(["'self'", "'unsafe-inline'", "'wasm-unsafe-eval'"]);
    expect(csp.get('connect-src')).toEqual(["'self'"]);
    expect(csp.get('worker-src')).toEqual(["'self'", 'blob:']);
    expect(csp.get('object-src')).toEqual(["'none'"]);
    expect(csp.get('frame-src')).toEqual(["'none'"]);
    expect(csp.get('frame-ancestors')).toEqual(["'none'"]);
    expect(csp.get('base-uri')).toEqual(["'self'"]);
    expect(csp.get('form-action')).toEqual(["'self'"]);
    // Same-origin only and HSTS-protected; the upgrade directive would break WebKit on http://127.0.0.1.
    expect(csp.has('upgrade-insecure-requests')).toBe(false);
    // No remote script origins and no general eval in production.
    expect(csp.get('script-src')).not.toContain("'unsafe-eval'");
    expect(contentSecurityPolicy()).not.toMatch(/https?:/);
    // A hash or nonce would make browsers ignore 'unsafe-inline' and break Next's inline bootstrap scripts.
    expect(contentSecurityPolicy()).not.toMatch(/'(sha256|sha384|sha512|nonce)-/);
  });

  it('relaxes only what next dev needs in development', () => {
    const csp = directives(contentSecurityPolicy({ dev: true }));
    expect(csp.get('script-src')).toContain("'unsafe-eval'");
    expect(csp.get('connect-src')).toEqual(["'self'", 'ws:', 'wss:']);
  });

  it('keeps the existing hardening headers alongside the CSP', () => {
    const headers = Object.fromEntries(securityHeaders().map(h => [h.key, h.value]));
    expect(headers).toEqual({
      'Content-Security-Policy': contentSecurityPolicy(),
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'strict-origin-when-cross-origin',
      'X-Frame-Options': 'DENY',
      'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
      'Strict-Transport-Security': 'max-age=63072000; includeSubDomains',
    });
    expect(securityHeaders({ dev: true })[0].value).toBe(contentSecurityPolicy({ dev: true }));
  });

  it('applies the CSP to every route from next.config.mjs', async () => {
    const config = nextConfig as { headers: () => Promise<Array<{ source: string; has?: unknown; headers: Array<{ key: string; value: string }> }>> };
    const rules = await config.headers();
    const global = rules.find(rule => rule.source === '/:path*' && rule.has === undefined);
    expect(global).toBeDefined();
    const csp = global!.headers.find(h => h.key === 'Content-Security-Policy');
    expect(csp?.value).toBe(contentSecurityPolicy({ dev: process.env.NODE_ENV === 'development' }));
    expect(global!.headers.map(h => h.key)).toEqual(securityHeaders().map(h => h.key));
  });
});
