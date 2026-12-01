import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';

const imageResponseCalls = vi.hoisted(() => [] as Array<{ element: React.ReactElement; options: Record<string, unknown> }>);

vi.mock('next/og', () => ({
  ImageResponse: class MockImageResponse {
    element: React.ReactElement;
    options: Record<string, unknown>;
    constructor(element: React.ReactElement, options: Record<string, unknown>) {
      this.element = element;
      this.options = options;
      imageResponseCalls.push({ element, options });
    }
  },
}));

import OpenGraphImage, { alt, contentType, size } from '../app/opengraph-image';
import TwitterImage, {
  alt as twitterAlt,
  contentType as twitterContentType,
  size as twitterSize,
} from '../app/twitter-image';
import { PROJECT_STATUS } from '@clearproof/content';

describe('OpenGraph and Twitter social cards', () => {
  it('renders a 1200x630 PNG card with current version, profile and honest pre-audit framing', () => {
    expect(size).toEqual({ width: 1200, height: 630 });
    expect(contentType).toBe('image/png');
    expect(alt).toContain('clearproof');

    const response = OpenGraphImage() as unknown as {
      element: React.ReactElement;
      options: Record<string, unknown>;
    };
    expect(imageResponseCalls).toHaveLength(1);
    expect(response.options).toEqual({ width: 1200, height: 630 });

    const html = renderToStaticMarkup(response.element);
    expect(html).toContain('clear');
    expect(html).toContain('proof');
    expect(html).toContain(`v${PROJECT_STATUS.npmVersion}`);
    expect(html).toContain('Pre-audit pilot');
    expect(html).toContain(PROJECT_STATUS.proofProfile);
    expect(html).toContain('RFC 9180 HPKE');
    expect(html).toContain('docs.clearproof.world');
  });

  it('re-exports the exact same OpenGraph card for twitter-image', () => {
    expect(TwitterImage).toBe(OpenGraphImage);
    expect(twitterAlt).toBe(alt);
    expect(twitterSize).toEqual(size);
    expect(twitterContentType).toBe(contentType);
  });
});
