import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { getUpdate, listUpdates, type Update } from '@clearproof/content';

const notFound = vi.hoisted(() =>
  vi.fn(() => {
    throw new Error('not-found');
  }),
);

vi.mock('next/navigation', () => ({ notFound }));

import UpdatePage, { generateMetadata, generateStaticParams } from '../app/updates/[slug]/page';
import UpdatesIndex, { metadata as indexMetadata } from '../app/updates/page';
import robots from '../app/robots';

function visibleUpdates(): Update[] {
  return listUpdates()
    .map(item => getUpdate(item.slug))
    .filter(
      (item): item is Update =>
        item !== null
        && (item.status === 'approved' || item.status === 'published')
        && Date.parse(item.publishAfter) <= Date.now(),
    );
}

function visibleSlugs() {
  return visibleUpdates().map(item => item.slug);
}

// React 19.2.x escapes apostrophes in text nodes as &#x27;; accept either form so
// assertions don't depend on the installed React patch version.
function htmlContains(html: string, text: string): boolean {
  return html.includes(text) || html.includes(text.replace(/'/g, '&#x27;'));
}

function notHtmlContains(html: string, text: string): boolean {
  return !htmlContains(html, text);
}

beforeEach(() => {
  notFound.mockClear();
});

it('exposes updates metadata with canonical and Open Graph URL', () => {
  expect(indexMetadata).toMatchObject({
    title: 'Updates',
    alternates: { canonical: '/updates' },
    openGraph: { url: 'https://docs.clearproof.world/updates', type: 'website' },
  });
});

describe('pause switch at page render time', () => {
  const env = process.env;

  afterEach(() => {
    delete process.env.PUBLISHING_ENABLED;
  });

  it('renders only the pause notice on the updates index while paused', async () => {
    process.env.PUBLISHING_ENABLED = 'off';
    const html = renderToStaticMarkup(await UpdatesIndex());
    expect(html).toContain('temporarily paused');
    for (const slug of visibleSlugs()) {
      expect(notHtmlContains(html, getUpdate(slug)!.title)).toBe(true);
    }
  });

  it('returns not-found for an update detail page while paused', async () => {
    process.env.PUBLISHING_ENABLED = 'false';
    const slug = visibleSlugs()[0];
    await expect(UpdatePage({ params: Promise.resolve({ slug }) })).rejects.toThrow('not-found');
  });

  it('restores normal rendering when the switch is back on', async () => {
    process.env.PUBLISHING_ENABLED = 'off';
    expect(renderToStaticMarkup(await UpdatesIndex())).toContain('temporarily paused');
    delete process.env.PUBLISHING_ENABLED;
    const html = renderToStaticMarkup(await UpdatesIndex());
    expect(html).not.toContain('temporarily paused');
    expect(html).toContain(getUpdate(visibleSlugs()[0])!.title);
  });
});

it('exposes an AI-aware robots policy allowing search citations while opting out of model training', () => {
  const env = process.env;
  const expectedRules = [
    { userAgent: '*', allow: '/' },
    {
      userAgent: ['OAI-SearchBot', 'ChatGPT-User', 'Claude-SearchBot', 'Claude-User', 'PerplexityBot'],
      allow: '/',
    },
    {
      userAgent: ['GPTBot', 'ClaudeBot', 'Google-Extended', 'Applebot-Extended', 'CCBot', 'meta-externalagent'],
      disallow: '/',
    },
  ];
  expect(robots()).toEqual({
    rules: expectedRules,
    sitemap: 'https://docs.clearproof.world/sitemap.xml',
  });
  process.env = { ...env, NEXT_PUBLIC_SITE_URL: 'https://clearproof.world/' };
  try {
    expect(robots()).toEqual({
      rules: expectedRules,
      sitemap: 'https://clearproof.world/sitemap.xml',
    });
  } finally {
    process.env = env;
  }
});

it('renders an index entry for every visible update and no hidden ones', async () => {
  const html = renderToStaticMarkup(await UpdatesIndex());
  for (const update of listUpdates()) {
    expect(html.includes(update.title)).toBe(visibleSlugs().includes(update.slug));
  }
});

it('renders an empty-state notice when no updates are visible', async () => {
  const content = await vi.importActual<typeof import('@clearproof/content')>('@clearproof/content');
  const updates = content.listUpdates();
  vi.doMock('@clearproof/content', () => ({
    ...content,
    listUpdates: () => updates.map(update => ({ ...update, publishAfter: '9999-12-31T00:00:00Z' })),
    getUpdate: (slug: string) => null,
  }));
  try {
    vi.resetModules();
    const { default: EmptyIndex } = await import('../app/updates/page');
    const html = renderToStaticMarkup(await EmptyIndex());
    expect(html).toContain('No updates published yet.');
  } finally {
    vi.doUnmock('@clearproof/content');
    vi.resetModules();
  }
});

describe('update detail page', () => {
  it.each(visibleSlugs())('renders visible update %s with citation footer', async slug => {
    const update = getUpdate(slug)!;
    const html = renderToStaticMarkup(await UpdatePage({ params: Promise.resolve({ slug }) }));
    expect(html).toContain(update.title);
    expect(htmlContains(html, update.summary)).toBe(true);
    expect(html).toContain(update.sourceCommit.slice(0, 12));
    for (const ref of update.claimRefs) expect(html).toContain(ref);
  });

  it('renders markdown links in update bodies as anchors', async () => {
    const slug = visibleSlugs()[0];
    const update = getUpdate(slug)!;
    const link = update.body.match(/\[([^\]]+)\]\(([^)]+)\)/);
    expect(link).not.toBeNull();
    if (!link) return;
    const html = renderToStaticMarkup(await UpdatePage({ params: Promise.resolve({ slug }) }));
    expect(html).toContain(`href="${link[2]}"`);
    expect(html).toContain(`>${link[1]}</a>`);
    expect(html).not.toContain(`[${link[1]}](${link[2]})`);
  });

  it('renders markdown links at paragraph boundaries as anchors', async () => {
    const slug = visibleSlugs()[0];
    const content = await vi.importActual<typeof import('@clearproof/content')>('@clearproof/content');
    const body = [
      '[Leading link](https://example.com/leading)',
      'Middle [inner link](https://example.com/inner) with trailing text.',
      'Paragraph ending with [trailing link](https://example.com/trailing)',
    ].join('\n\n');
    vi.doMock('@clearproof/content', () => ({
      ...content,
      getUpdate: (s: string) => {
        const real = content.getUpdate(s);
        return s === slug && real ? { ...real, body } : real;
      },
    }));
    try {
      vi.resetModules();
      const { default: BoundaryPage } = await import('../app/updates/[slug]/page');
      const html = renderToStaticMarkup(await BoundaryPage({ params: Promise.resolve({ slug }) }));
      expect(html).toContain('href="https://example.com/leading"');
      expect(html).toContain('href="https://example.com/inner"');
      expect(html).toContain('href="https://example.com/trailing"');
      expect(html).not.toContain('[Leading link](https://example.com/leading)');
      expect(html).not.toContain('[trailing link](https://example.com/trailing)');
      expect(html).toContain('Paragraph ending with <a');
      expect(html).toContain('<a');
    } finally {
      vi.doUnmock('@clearproof/content');
      vi.resetModules();
    }
  });

  it('renders metadata with canonical and article Open Graph tags for a visible update', async () => {
    const slug = visibleSlugs()[0];
    const update = getUpdate(slug)!;
    const meta = await generateMetadata({ params: Promise.resolve({ slug }) });
    expect(meta).toMatchObject({
      title: update.title,
      alternates: { canonical: `/updates/${update.slug}` },
      openGraph: {
        type: 'article',
        title: update.title,
        url: `https://docs.clearproof.world/updates/${update.slug}`,
        publishedTime: update.date,
      },
    });
    expect(meta.description!.length).toBeLessThanOrEqual(155);
  });

  it('calls notFound for a hidden or unknown slug', async () => {
    await expect(UpdatePage({ params: Promise.resolve({ slug: 'unknown-hidden' }) })).rejects.toThrow('not-found');
    await expect(generateMetadata({ params: Promise.resolve({ slug: 'unknown' }) })).resolves.toMatchObject({
      title: 'Update not found',
    });
    expect(notFound).toHaveBeenCalledTimes(1);
  });

  it('pre-generates exactly the visible slugs', async () => {
    expect(await generateStaticParams()).toEqual(visibleSlugs().map(slug => ({ slug })));
  });
});
