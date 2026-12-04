import { getExplainer, getUpdate, listExplainers, listUpdates, PROJECT_STATUS } from '@clearproof/content';
import { DOCUMENTATION_PAGES } from '../../src/documentation';
import { gatedVisible, visibleExplainers, visibleUpdates } from '../../src/feed';
import { DOCS_SITE_URL } from '../../src/seo';

// Pause switch must be evaluated per request, matching /sitemap.xml and /feed.xml.
export const dynamic = 'force-dynamic';

/**
 * Optional developer/IDE coding-agent Markdown index (llmstxt.org).
 * Not a Google Search ranking control; respects the repository publishing pause switch.
 */
export async function GET() {
  const explainers = gatedVisible(
    visibleExplainers(
      listExplainers()
        .map(item => getExplainer(item.slug))
        .filter((item): item is NonNullable<typeof item> => item !== null),
    ),
  );
  const updates = gatedVisible(
    visibleUpdates(
      listUpdates()
        .map(item => getUpdate(item.slug))
        .filter((item): item is NonNullable<typeof item> => item !== null),
    ),
  );

  const lines: string[] = [
    '# clearproof',
    '',
    `> Open-source, pre-audit pilot software (v${PROJECT_STATUS.npmVersion}, ${PROJECT_STATUS.proofProfile}) for privacy-focused crypto transfer evidence: Groth16 zero-knowledge proofs, RFC 9180 HPKE counterparty PII envelopes, explained policy decisions, and offline-verifiable audit packs.`,
    '',
    'Assurance disclosure: circuits and contracts have not completed independent audits; development proving keys are unapproved and unsuitable for production fund movement.',
    '',
    '## Core Documentation',
    ...DOCUMENTATION_PAGES.map(
      page => `- [${page.title}](${DOCS_SITE_URL}${page.path}): ${page.description}`,
    ),
    `- [In-browser proof verifier](${DOCS_SITE_URL}/playground): Run BN254 Groth16 pairing, inspect pilot-transfer-v3 8-signal statements, verify Ed25519 supervisor packs, and reconcile N-of-M root quorums locally in the browser.`,
    '',
  ];

  if (explainers.length > 0) {
    lines.push(
      '## Technical Explainers',
      ...explainers.map(
        item => `- [${item.title}](${DOCS_SITE_URL}${item.canonical}): ${item.summary}`,
      ),
      '',
    );
  }

  if (updates.length > 0) {
    lines.push(
      '## Project Updates',
      ...updates.map(
        item => `- [${item.title}](${DOCS_SITE_URL}/updates/${item.slug}) (${item.date}): ${item.summary}`,
      ),
      '',
    );
  }

  lines.push(
    '## Source & Feeds',
    '- [GitHub Repository](https://github.com/repfigit/clearproof)',
    `- [Sitemap](${DOCS_SITE_URL}/sitemap.xml)`,
    `- [RSS Feed](${DOCS_SITE_URL}/feed.xml)`,
    '',
  );

  return new Response(lines.join('\n'), {
    status: 200,
    headers: {
      'Cache-Control': 'public, max-age=300',
      'Content-Type': 'text/markdown; charset=utf-8',
    },
  });
}
