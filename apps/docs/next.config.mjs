import nextra from 'nextra';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { securityHeaders } from './security-headers.mjs';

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
        headers: securityHeaders({ dev: process.env.NODE_ENV === 'development' }),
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
    config.module.rules.push({
      test: /[\\/]nextra-theme-docs[\\/]dist[\\/]layout\.js$/,
      enforce: 'pre',
      loader: fileURLToPath(new URL('./nextra-layout-loader.cjs', import.meta.url)),
    });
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
