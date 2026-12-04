import { readFileSync, readdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { expect, it } from 'vitest';
import { DOCUMENTATION_PAGES, HOMEPAGE_TITLE, documentationMetadata } from '../src/documentation';
import { DEFAULT_OG_IMAGES, DEFAULT_TWITTER_IMAGES } from '../src/seo';
import { buildSitemapXml } from '../src/feed';

it('covers every technical documentation page with distinct descriptions, OG metadata, and canonical URLs', () => {
  const docs = resolve(import.meta.dirname, '../app/docs');
  const routes = ['/docs', ...readdirSync(docs, { withFileTypes: true })
    .filter(entry => entry.isDirectory()).map(entry => `/docs/${entry.name}`)];
  expect(DOCUMENTATION_PAGES.map(page => page.path).filter(path => path.startsWith('/docs')).sort())
    .toEqual(routes.sort());
  expect(new Set(DOCUMENTATION_PAGES.map(page => page.description)).size).toBe(DOCUMENTATION_PAGES.length);
  const sitemap = buildSitemapXml([], new Date('2026-10-05T00:00:00Z'));
  for (const page of DOCUMENTATION_PAGES) {
    const source = resolve(import.meta.dirname, `../app${page.path === '/' ? '' : page.path}/page.mdx`);
    const fileContent = readFileSync(source, 'utf8');
    const exported = /export const metadata = (\{[\s\S]*?\n\});/.exec(fileContent);
    expect(exported).not.toBeNull();
    expect(JSON.parse(exported![1])).toEqual(documentationMetadata(page.path));
    const isHome = page.path === '/';
    const socialTitle = isHome ? HOMEPAGE_TITLE : `${page.title} | clearproof docs`;
    const expectedUrl = isHome ? 'https://docs.clearproof.world' : `https://docs.clearproof.world${page.path}`;
    expect(documentationMetadata(page.path)).toEqual({
      title: isHome ? HOMEPAGE_TITLE : page.title,
      description: page.description,
      alternates: { canonical: page.path },
      openGraph: {
        type: 'website',
        siteName: 'clearproof docs',
        title: socialTitle,
        description: page.description,
        url: expectedUrl,
        images: DEFAULT_OG_IMAGES,
      },
      twitter: {
        card: 'summary_large_image',
        title: socialTitle,
        description: page.description,
        images: DEFAULT_TWITTER_IMAGES,
      },
    });
    expect(fileContent).toContain(`<DocsJsonLd path="${page.path}" />`);
    expect(sitemap).toContain(`<loc>https://docs.clearproof.world${page.path}</loc>`);
  }
  expect(() => documentationMetadata('/missing')).toThrow('Unknown documentation route');
});
