import nextra from 'nextra';
import path from 'node:path';

const withNextra = nextra({});

export default withNextra({
  reactStrictMode: true,
  poweredByHeader: false,
  // This package resolves its Markdown/YAML assets relative to its compiled module.
  serverExternalPackages: ['@clearproof/content'],
  outputFileTracingRoot: path.join(process.cwd(), '../..'),
  async headers() {
    return [
      {
        source: '/:path*',
        headers: [
          { key: 'X-Content-Type-Options', value: 'nosniff' },
          { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
          { key: 'X-Frame-Options', value: 'DENY' },
          { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
          { key: 'Strict-Transport-Security', value: 'max-age=63072000; includeSubDomains' },
        ],
      },
      {
        // Keep non-canonical Vercel preview/default hosts crawlable so search engines
        // observe noindex and drop duplicate *.vercel.app URLs from the index.
        source: '/:path*',
        has: [{ type: 'host', value: '(.*)\\.vercel\\.app' }],
        headers: [{ key: 'X-Robots-Tag', value: 'noindex, nofollow' }],
      },
      {
        source: '/api/:path*',
        headers: [{ key: 'X-Robots-Tag', value: 'noindex' }],
      },
    ];
  },
  webpack(config, { isServer }) {
    if (isServer) {
      // Next 15's external-package matcher only matches node_modules paths;
      // npm workspaces resolve this package to packages/content instead.
      config.externals = [
        { '@clearproof/content': 'commonjs @clearproof/content' },
        ...(Array.isArray(config.externals) ? config.externals : [config.externals].filter(Boolean)),
      ];
    }
    return config;
  },
});
