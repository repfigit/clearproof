// Response security headers for the documentation site, shared by next.config.mjs and its tests.
//
// Content-Security-Policy notes:
// - Pages are statically generated (Nextra). Next.js App Router emits per-page inline bootstrap
//   scripts (`self.__next_f.push(...)`) and nextra-theme-docs emits an inline theme script, so a
//   nonce would force every page to render dynamically and hashes cannot be precomputed. Script
//   execution therefore allows 'self' and 'unsafe-inline' but no remote origins and no eval.
// - JSON-LD (`<script type="application/ld+json">`, app/components/json-ld.tsx) is a non-executable
//   data block: browsers never run it, so script-src does not apply and it needs no hash or nonce.
//   Adding a hash or nonce here would also make browsers ignore 'unsafe-inline' and break Next.
// - The playground verifies Groth16 proofs with snarkjs in the browser, which compiles WebAssembly
//   ('wasm-unsafe-eval') and may spawn Blob-URL workers (worker-src blob:).
// - Vercel Web Analytics loads /_vercel/insights/script.js and reports to /_vercel/insights/* on the
//   same origin in production, so 'self' covers it.

/**
 * @param {{ dev?: boolean }} [options] dev adds what `next dev` needs (eval for React Refresh, HMR websocket).
 * @returns {string}
 */
export function contentSecurityPolicy({ dev = false } = {}) {
  const directives = {
    'default-src': ["'self'"],
    'script-src': ["'self'", "'unsafe-inline'", "'wasm-unsafe-eval'", ...(dev ? ["'unsafe-eval'"] : [])],
    'style-src': ["'self'", "'unsafe-inline'"],
    'img-src': ["'self'", 'data:', 'blob:'],
    'font-src': ["'self'", 'data:'],
    'connect-src': ["'self'", ...(dev ? ['ws:', 'wss:'] : [])],
    'worker-src': ["'self'", 'blob:'],
    'manifest-src': ["'self'"],
    'media-src': ["'self'"],
    'object-src': ["'none'"],
    'frame-src': ["'none'"],
    'base-uri': ["'self'"],
    'form-action': ["'self'"],
    'frame-ancestors': ["'none'"],
  };
  // No `upgrade-insecure-requests`: every subresource is same-origin, HSTS already forces HTTPS on the
  // deployed host, and WebKit applies the upgrade even to http://127.0.0.1, breaking self-hosted `next start`.
  return Object.entries(directives)
    .map(([name, values]) => `${name} ${values.join(' ')}`)
    .join('; ');
}

/**
 * @param {{ dev?: boolean }} [options]
 * @returns {{ key: string, value: string }[]}
 */
export function securityHeaders({ dev = false } = {}) {
  return [
    { key: 'Content-Security-Policy', value: contentSecurityPolicy({ dev }) },
    { key: 'X-Content-Type-Options', value: 'nosniff' },
    { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
    { key: 'X-Frame-Options', value: 'DENY' },
    { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
    { key: 'Strict-Transport-Security', value: 'max-age=63072000; includeSubDomains' },
  ];
}
