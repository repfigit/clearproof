import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { expect, it } from 'vitest';
import adaptLayout from '../nextra-layout-loader.cjs';

const theme = dirname(createRequire(import.meta.url).resolve('nextra-theme-docs/style.css'));
const layout = readFileSync(join(theme, 'layout.js'), 'utf8');
const original = 'LayoutPropsSchema.safeParse(themeConfig)';

it('changes only the validation of the options left after Nextra extracts children', () => {
  const adapted = adaptLayout(layout);
  const replacement = 'LayoutPropsSchema.omit({ children: true }).safeParse(themeConfig)';
  expect(adapted).toContain(replacement);
  expect(adapted.replace(replacement, original)).toBe(layout);
});

it('stops the build if the upstream validation call changes or becomes ambiguous', () => {
  expect(() => adaptLayout(layout.replace(original, 'validate(props)'))).toThrow('Nextra layout changed');
  expect(() => adaptLayout(layout + layout)).toThrow('Nextra layout changed');
});
