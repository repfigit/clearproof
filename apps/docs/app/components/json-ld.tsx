import { DOCUMENTATION_PAGES } from '../../src/documentation';
import {
  buildArticleGraphJsonLd,
  buildCollectionGraphJsonLd,
  buildHomepageGraphJsonLd,
  serializeJsonLd,
} from '../../src/seo';

export function JsonLd({ data }: { data: Record<string, unknown> }) {
  return (
    <script
      type="application/ld+json"
      dangerouslySetInnerHTML={{ __html: serializeJsonLd(data) }}
    />
  );
}

export function DocsJsonLd({ path }: { path: string }) {
  const page = DOCUMENTATION_PAGES.find(entry => entry.path === path);
  if (!page) {
    throw new Error(`Unknown documentation route for JSON-LD: ${path}`);
  }
  if (page.path === '/') {
    return <JsonLd data={buildHomepageGraphJsonLd()} />;
  }
  if (page.path === '/docs') {
    return (
      <JsonLd
        data={buildCollectionGraphJsonLd({
          path: '/docs',
          name: 'Documentation',
          description: page.description,
        })}
      />
    );
  }
  return (
    <JsonLd
      data={buildArticleGraphJsonLd({
        type: 'TechArticle',
        path: page.path,
        sectionName: 'Documentation',
        sectionPath: '/docs',
        headline: page.title,
        description: page.description,
      })}
    />
  );
}
