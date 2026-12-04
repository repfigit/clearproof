import { afterEach, describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { DocsJsonLd, JsonLd } from '../app/components/json-ld';
import { GET as getLlmsTxt } from '../app/llms.txt/route';
import appMeta from '../app/_meta';
import {
  absoluteDocsUrl,
  buildArticleGraphJsonLd,
  buildHomepageGraphJsonLd,
  buildPlaygroundGraphJsonLd,
  serializeJsonLd,
  summarizeMetaDescription,
} from '../src/seo';

afterEach(() => {
  delete process.env.PUBLISHING_ENABLED;
});

describe('SEO helpers and JSON-LD components', () => {
  it('normalizes canonical docs URLs', () => {
    expect(absoluteDocsUrl('/')).toBe('https://docs.clearproof.world');
    expect(absoluteDocsUrl('')).toBe('https://docs.clearproof.world');
    expect(absoluteDocsUrl('/docs/circuits')).toBe('https://docs.clearproof.world/docs/circuits');
    expect(absoluteDocsUrl('playground', 'https://example.com/')).toBe('https://example.com/playground');
  });

  it('summarizes long descriptions cleanly within 155 characters', () => {
    expect(summarizeMetaDescription('Short text.')).toBe('Short text.');
    const twoSentences =
      'A zero-knowledge compliance proof checks a bounded mathematical statement on transfer data. '
      + 'It does not by itself establish legal compliance, source truth, or counterparty settlement acceptance across jurisdictions.';
    expect(summarizeMetaDescription(twoSentences)).toBe(
      'A zero-knowledge compliance proof checks a bounded mathematical statement on transfer data.',
    );
    const singleLongSentence =
      'This single long sentence describes the pre-audit circuit profile, curve parameters, Poseidon hashes, Merkle tree depths, and fail-closed verification checks without breaking early into a short opening sentence.';
    const summarized = summarizeMetaDescription(singleLongSentence, 120);
    expect(summarized.length).toBeLessThanOrEqual(120);
    expect(summarized.endsWith('…')).toBe(true);
    const unspaced = 'a'.repeat(200);
    expect(summarizeMetaDescription(unspaced, 100)).toBe(`${'a'.repeat(99)}…`);
  });

  it('escapes angle brackets when serializing JSON-LD', () => {
    const html = renderToStaticMarkup(<JsonLd data={{ name: '</script><script>alert(1)</script>' }} />);
    expect(html).toContain('type="application/ld+json"');
    expect(html).not.toContain('</script><script>');
    expect(serializeJsonLd({ x: '<tag>' })).toContain('\\u003ctag>');
  });

  it('builds homepage, playground, collection, and article JSON-LD graphs without retired SearchAction', () => {
    const homeHtml = renderToStaticMarkup(<DocsJsonLd path="/" />);
    expect(homeHtml).toContain('"@type":"WebSite"');
    expect(homeHtml).toContain('"@type":"Organization"');
    expect(homeHtml).toContain('"@type":"SoftwareApplication"');
    expect(homeHtml).not.toContain('SearchAction');

    const docsIndexHtml = renderToStaticMarkup(<DocsJsonLd path="/docs" />);
    expect(docsIndexHtml).toContain('"@type":"CollectionPage"');
    expect(docsIndexHtml).toContain('"@type":"BreadcrumbList"');

    const docPageHtml = renderToStaticMarkup(<DocsJsonLd path="/docs/circuits" />);
    expect(docPageHtml).toContain('"@type":"TechArticle"');
    expect(docPageHtml).toContain('"@type":"BreadcrumbList"');
    expect(docPageHtml).toContain('https://docs.clearproof.world/docs/circuits');

    expect(() => renderToStaticMarkup(<DocsJsonLd path="/unknown-route" />)).toThrow(
      'Unknown documentation route for JSON-LD',
    );

    const homepageGraph = buildHomepageGraphJsonLd('https://docs.clearproof.world/');
    expect(homepageGraph['@context']).toBe('https://schema.org');
    const playgroundGraph = buildPlaygroundGraphJsonLd();
    expect(JSON.stringify(playgroundGraph)).toContain('clearproof In-Browser Proof Verifier');
    const datedArticle = buildArticleGraphJsonLd({
      type: 'Article',
      path: '/updates/test',
      sectionName: 'Updates',
      sectionPath: '/updates',
      headline: 'Test Update',
      description: 'Test summary',
      datePublished: '2026-12-03',
    });
    expect(JSON.stringify(datedArticle)).toContain('"datePublished":"2026-12-03"');
  });

  it('exposes explainers and updates in top-level navigation metadata', () => {
    expect(appMeta).toMatchObject({
      index: { title: 'Home', type: 'page' },
      docs: { title: 'Documentation', type: 'page' },
      playground: { title: 'Playground', type: 'page' },
      explainers: { title: 'Explainers', type: 'page' },
      updates: { title: 'Updates', type: 'page' },
    });
  });
});

describe('/llms.txt route', () => {
  it('returns Markdown documentation index including explainers and updates when publishing is enabled', async () => {
    const response = await getLlmsTxt();
    expect(response.status).toBe(200);
    expect(response.headers.get('content-type')).toContain('text/markdown');
    const body = await response.text();
    expect(body).toContain('# clearproof');
    expect(body).toContain('## Core Documentation');
    expect(body).toContain('https://docs.clearproof.world/playground');
    expect(body).toContain('## Technical Explainers');
    expect(body).toContain('## Project Updates');
  });

  it('omits explainers and updates sections when publishing is paused', async () => {
    process.env.PUBLISHING_ENABLED = 'false';
    const response = await getLlmsTxt();
    expect(response.status).toBe(200);
    const body = await response.text();
    expect(body).toContain('## Core Documentation');
    expect(body).not.toContain('## Technical Explainers');
    expect(body).not.toContain('## Project Updates');
  });
});
