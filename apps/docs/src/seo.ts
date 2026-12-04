/**
 * SEO metadata, Open Graph, and Schema.org JSON-LD helpers for docs.clearproof.world.
 *
 * Uses only active Schema.org types (WebSite without retired SearchAction,
 * Organization, SoftwareApplication, BreadcrumbList, TechArticle, Article,
 * CollectionPage).
 */

export const DOCS_SITE_URL = (process.env.NEXT_PUBLIC_SITE_URL ?? 'https://docs.clearproof.world').replace(/\/$/, '');
export const MAIN_SITE_URL = 'https://www.clearproof.world';
export const ORG_ID = `${MAIN_SITE_URL}/#organization`;
export const WEBSITE_ID = `${DOCS_SITE_URL}/#website`;
export const OG_IMAGE_URL = `${DOCS_SITE_URL}/opengraph-image`;
export const OG_IMAGE_ALT = 'clearproof — privacy-focused evidence for regulated crypto transfers';
export const DEFAULT_OG_IMAGES = [
  {
    url: '/opengraph-image',
    width: 1200,
    height: 630,
    alt: OG_IMAGE_ALT,
  },
];
export const DEFAULT_TWITTER_IMAGES = ['/twitter-image'];

export function absoluteDocsUrl(path: string, siteUrl: string = DOCS_SITE_URL): string {
  const base = siteUrl.replace(/\/$/, '');
  if (path === '/' || path === '') return base;
  return `${base}${path.startsWith('/') ? path : `/${path}`}`;
}

/**
 * Produces a concise meta description (<= maxLength) without cutting mid-word,
 * preferring a complete sentence boundary when available.
 */
export function summarizeMetaDescription(text: string, maxLength = 155): string {
  const normalized = text.replace(/\s+/g, ' ').trim();
  if (normalized.length <= maxLength) return normalized;

  const firstSentence = normalized.match(/^[^.!?]+[.!?]/);
  if (firstSentence && firstSentence[0].length <= maxLength && firstSentence[0].length >= 60) {
    return firstSentence[0];
  }

  const sliced = normalized.slice(0, maxLength - 1);
  const lastSpace = sliced.lastIndexOf(' ');
  const clipped = (lastSpace > 60 ? sliced.slice(0, lastSpace) : sliced).replace(/[,;:\-—\s]+$/, '');
  return `${clipped}…`;
}

/** Serializes JSON-LD safely for embedding inside a <script> tag. */
export function serializeJsonLd(data: Record<string, unknown>): string {
  return JSON.stringify(data).replaceAll('<', '\\u003c');
}

export function buildOrganizationNode(siteUrl: string = DOCS_SITE_URL): Record<string, unknown> {
  return {
    '@type': 'Organization',
    '@id': ORG_ID,
    name: 'clearproof',
    url: MAIN_SITE_URL,
    logo: {
      '@type': 'ImageObject',
      url: `${siteUrl.replace(/\/$/, '')}/logo.png`,
    },
    sameAs: [
      'https://github.com/repfigit/clearproof',
      siteUrl.replace(/\/$/, ''),
    ],
  };
}

export interface BreadcrumbItem {
  name: string;
  path?: string;
}

export function buildBreadcrumbListNode(
  items: readonly BreadcrumbItem[],
  siteUrl: string = DOCS_SITE_URL,
): Record<string, unknown> {
  return {
    '@type': 'BreadcrumbList',
    itemListElement: items.map((entry, index) => ({
      '@type': 'ListItem',
      position: index + 1,
      name: entry.name,
      ...(entry.path !== undefined ? { item: absoluteDocsUrl(entry.path, siteUrl) } : {}),
    })),
  };
}

export function buildHomepageGraphJsonLd(siteUrl: string = DOCS_SITE_URL): Record<string, unknown> {
  const base = siteUrl.replace(/\/$/, '');
  return {
    '@context': 'https://schema.org',
    '@graph': [
      buildOrganizationNode(base),
      {
        '@type': 'WebSite',
        '@id': `${base}/#website`,
        url: base,
        name: 'clearproof docs',
        alternateName: ['clearproof'],
        publisher: { '@id': ORG_ID },
      },
      {
        '@type': 'SoftwareApplication',
        '@id': `${base}/#software`,
        name: 'clearproof',
        applicationCategory: 'DeveloperApplication',
        operatingSystem: 'Cross-platform',
        url: base,
        license: 'https://www.apache.org/licenses/LICENSE-2.0',
        offers: {
          '@type': 'Offer',
          price: '0',
          priceCurrency: 'USD',
        },
        publisher: { '@id': ORG_ID },
      },
    ],
  };
}

export function buildPlaygroundGraphJsonLd(siteUrl: string = DOCS_SITE_URL): Record<string, unknown> {
  const base = siteUrl.replace(/\/$/, '');
  const url = absoluteDocsUrl('/playground', base);
  return {
    '@context': 'https://schema.org',
    '@graph': [
      {
        '@type': 'SoftwareApplication',
        '@id': `${url}#software`,
        name: 'clearproof In-Browser Proof Verifier',
        description:
          'Client-side BN254 Groth16 pairing verifier, pilot-transfer-v3 8-signal inspector, Ed25519 FATF supervisor pack verifier, and N-of-M root quorum checker.',
        applicationCategory: 'DeveloperApplication',
        operatingSystem: 'Web',
        url,
        license: 'https://www.apache.org/licenses/LICENSE-2.0',
        offers: {
          '@type': 'Offer',
          price: '0',
          priceCurrency: 'USD',
        },
        publisher: { '@id': ORG_ID },
      },
      buildBreadcrumbListNode(
        [
          { name: 'Home', path: '/' },
          { name: 'Playground' },
        ],
        base,
      ),
    ],
  };
}

export function buildCollectionGraphJsonLd(
  options: { path: string; name: string; description: string },
  siteUrl: string = DOCS_SITE_URL,
): Record<string, unknown> {
  const base = siteUrl.replace(/\/$/, '');
  const url = absoluteDocsUrl(options.path, base);
  return {
    '@context': 'https://schema.org',
    '@graph': [
      {
        '@type': 'CollectionPage',
        '@id': `${url}#collection`,
        url,
        name: options.name,
        description: options.description,
        isPartOf: { '@id': `${base}/#website` },
        publisher: { '@id': ORG_ID },
      },
      buildBreadcrumbListNode(
        [
          { name: 'Home', path: '/' },
          { name: options.name },
        ],
        base,
      ),
    ],
  };
}

export function buildArticleGraphJsonLd(
  options: {
    type: 'TechArticle' | 'Article';
    path: string;
    sectionName: string;
    sectionPath: string;
    headline: string;
    description: string;
    datePublished?: string;
  },
  siteUrl: string = DOCS_SITE_URL,
): Record<string, unknown> {
  const base = siteUrl.replace(/\/$/, '');
  const url = absoluteDocsUrl(options.path, base);
  const article: Record<string, unknown> = {
    '@type': options.type,
    '@id': `${url}#article`,
    headline: options.headline,
    description: options.description,
    image: [`${base}/opengraph-image`],
    author: {
      '@type': 'Organization',
      '@id': ORG_ID,
      name: 'clearproof contributors',
      url: 'https://github.com/repfigit/clearproof',
    },
    publisher: { '@id': ORG_ID },
    mainEntityOfPage: {
      '@type': 'WebPage',
      '@id': url,
    },
  };
  if (options.datePublished) {
    article.datePublished = options.datePublished;
  }

  return {
    '@context': 'https://schema.org',
    '@graph': [
      article,
      buildBreadcrumbListNode(
        [
          { name: 'Home', path: '/' },
          { name: options.sectionName, path: options.sectionPath },
          { name: options.headline },
        ],
        base,
      ),
    ],
  };
}
