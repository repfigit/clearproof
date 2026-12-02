import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';

const hookControl = vi.hoisted(() => ({
  intercept: false,
  states: [] as unknown[],
  cursor: 0,
}));

vi.mock('react', async importOriginal => {
  const actual = await importOriginal<typeof import('react')>();
  return {
    ...actual,
    useState: (initial?: unknown) => {
      if (!hookControl.intercept) {
        return actual.useState(initial);
      }
      const idx = hookControl.cursor++;
      if (hookControl.states.length <= idx) {
        hookControl.states.push(typeof initial === 'function' ? (initial as () => unknown)() : initial);
      }
      const setter = (value: unknown) => {
        hookControl.states[idx] =
          typeof value === 'function' ? (value as (prev: unknown) => unknown)(hookControl.states[idx]) : value;
      };
      return [hookControl.states[idx], setter];
    },
  };
});

vi.mock('next/link', () => ({
  default: ({ href, children, ...props }: { href: string; children: React.ReactNode }) => (
    <a href={href} {...props}>
      {children}
    </a>
  ),
}));

import PlaygroundPage, { metadata } from '../app/playground/page';
import { PlaygroundVerifier } from '../app/playground/verifier-client';
import { EXPECTED_LEGACY_VKEY_SHA256, loadLegacyPlaygroundFixture } from '../src/playground-fixture';
import {
  BN254_SCALAR_MODULUS,
  PLAYGROUND_PRESETS,
  decodeJurisdiction,
  isFieldElementString,
  thresholdsMatchJurisdiction,
  verifyLegacyInBrowser,
} from '../src/playground-verifier';

describe('playground fixture and browser verification logic', () => {
  it('loads the SHA-256-pinned historical legacy fixture', () => {
    const fixture = loadLegacyPlaygroundFixture();
    expect(fixture.vkeySha256).toBe(EXPECTED_LEGACY_VKEY_SHA256);
    expect(fixture.publicSignals).toHaveLength(16);
    expect(fixture.proof).toHaveProperty('protocol', 'groth16');
    expect(fixture.vkey).toHaveProperty('protocol', 'groth16');
  });

  it('verifies the baseline fixture with real snarkjs pairing and detects tamper cases', async () => {
    const fixture = loadLegacyPlaygroundFixture();

    const baseline = await verifyLegacyInBrowser(
      fixture.proof,
      fixture.publicSignals,
      fixture.vkey,
      fixture.vkeySha256,
    );
    expect(baseline.cryptographic_valid).toBe(true);
    expect(baseline.policy_accepted).toBe(false);
    expect(baseline.jurisdiction).toBe('US');
    expect(baseline.rejection_reasons).toEqual(['threshold_mismatch']);
    expect(baseline.authorization_consumed).toBe(false);
    expect(baseline.production_eligible).toBe(false);

    const domainPreset = PLAYGROUND_PRESETS.find(p => p.id === 'tamper-domain')!;
    const tampered = await verifyLegacyInBrowser(
      fixture.proof,
      domainPreset.mutate(fixture.publicSignals),
      fixture.vkey,
      fixture.vkeySha256,
    );
    expect(tampered.cryptographic_valid).toBe(false);
    expect(tampered.policy_accepted).toBe(false);
    expect(tampered.rejection_reasons).toContain('groth16_invalid');

    const overflowPreset = PLAYGROUND_PRESETS.find(p => p.id === 'noncanonical-scalar')!;
    const pairSpy = vi.fn();
    const overflow = await verifyLegacyInBrowser(
      fixture.proof,
      overflowPreset.mutate(fixture.publicSignals),
      fixture.vkey,
      fixture.vkeySha256,
      pairSpy,
    );
    expect(pairSpy).not.toHaveBeenCalled();
    expect(overflow.cryptographic_valid).toBe(false);
    expect(overflow.rejection_reasons).toEqual(['malformed_public_signals']);

    const short = await verifyLegacyInBrowser(fixture.proof, ['1'], fixture.vkey, fixture.vkeySha256, pairSpy);
    expect(short.rejection_reasons).toEqual(['invalid_signal_count']);

    const validPolicySignals = [...fixture.publicSignals];
    validPolicySignals[8] = '250';
    validPolicySignals[9] = '3000';
    validPolicySignals[10] = '10000';
    const accepted = await verifyLegacyInBrowser(
      fixture.proof,
      validPolicySignals,
      fixture.vkey,
      fixture.vkeySha256,
      async () => true,
    );
    expect(accepted.cryptographic_valid).toBe(true);
    expect(accepted.policy_accepted).toBe(true);
    expect(accepted.rejection_reasons).toEqual([]);
  });

  it('covers jurisdiction decoding, field validation, and preset mutations', () => {
    expect(isFieldElementString('0')).toBe(true);
    expect(isFieldElementString(BN254_SCALAR_MODULUS.toString())).toBe(false);
    expect(isFieldElementString('01')).toBe(false);
    expect(decodeJurisdiction('21843')).toBe('US');
    expect(decodeJurisdiction('17749')).toBe('EU');
    expect(decodeJurisdiction('999999')).toBeNull();
    expect(decodeJurisdiction('not-a-number')).toBeNull();
    expect(thresholdsMatchJurisdiction(['0'])).toBe(false);

    const fixture = loadLegacyPlaygroundFixture();
    for (const preset of PLAYGROUND_PRESETS) {
      expect(preset.mutate(fixture.publicSignals)).toHaveLength(16);
    }
  });

  it('renders the PlaygroundPage server component with metadata and pinned fixture', () => {
    expect(metadata.title).toBe('Proof verification playground');
    expect(metadata.alternates).toEqual({ canonical: '/playground' });
    const html = renderToStaticMarkup(PlaygroundPage());
    expect(html).toContain('In-browser proof verifier');
    expect(html).toContain('Original fixture');
    expect(html).toContain('Tamper registry domain (+1)');
    expect(html).toContain(EXPECTED_LEGACY_VKEY_SHA256.slice(0, 16));
  });
});

describe('PlaygroundVerifier client component full branch coverage', () => {
  it('renders initial state and exercises preset, edit, verify success, policy accept, and error states', async () => {
    const fixture = loadLegacyPlaygroundFixture();
    hookControl.intercept = true;
    hookControl.states = [];
    hookControl.cursor = 0;

    try {
      const renderTree = (pairFn?: Parameters<typeof PlaygroundVerifier>[0]['pairFn']) => {
        hookControl.cursor = 0;
        return PlaygroundVerifier({
          proof: fixture.proof,
          baselineSignals: fixture.publicSignals,
          vkey: fixture.vkey,
          vkeySha256: fixture.vkeySha256,
          pairFn,
        });
      };

      const findAll = (node: unknown, predicate: (el: React.ReactElement) => boolean): React.ReactElement[] => {
        const matches: React.ReactElement[] = [];
        const visit = (current: unknown) => {
          if (Array.isArray(current)) {
            current.forEach(visit);
            return;
          }
          if (current && typeof current === 'object' && 'type' in current && 'props' in current) {
            const el = current as React.ReactElement<{ children?: unknown }>;
            if (predicate(el)) matches.push(el);
            visit(el.props.children);
          }
        };
        visit(node);
        return matches;
      };

      const flush = () => new Promise(resolve => setTimeout(resolve, 10));

      let tree = renderTree(async () => true);
      const buttons = findAll(tree, el => el.type === 'button');
      (buttons[0].props as { onClick: () => void }).onClick();
      await flush();

      tree = renderTree(async () => true);
      expect(JSON.stringify(tree)).toContain('Groth16 pairing: VALID');
      expect(JSON.stringify(tree)).toContain('Policy: REJECTED');

      const presetButtons = findAll(tree, el => el.type === 'button');
      (presetButtons[2].props as { onClick: () => void }).onClick();
      await flush();

      tree = renderTree(async () => false);
      (findAll(tree, el => el.type === 'button')[0].props as { onClick: () => void }).onClick();
      await flush();
      tree = renderTree(async () => false);
      expect(JSON.stringify(tree)).toContain('Groth16 pairing: REJECTED');

      const inputs = findAll(tree, el => el.type === 'input');
      (inputs[8].props as { onChange: (e: { target: { value: string } }) => void }).onChange({
        target: { value: '250' },
      });
      (inputs[9].props as { onChange: (e: { target: { value: string } }) => void }).onChange({
        target: { value: '3000' },
      });
      (inputs[10].props as { onChange: (e: { target: { value: string } }) => void }).onChange({
        target: { value: '10000' },
      });
      tree = renderTree(async () => true);
      expect(JSON.stringify(tree)).toContain('Custom signal edit');
      (findAll(tree, el => el.type === 'button')[0].props as { onClick: () => void }).onClick();
      await flush();
      tree = renderTree(async () => true);
      expect(JSON.stringify(tree)).toContain('Policy: ACCEPTED');

      hookControl.states[2] = true;
      tree = renderTree(async () => {
        throw new Error('synthetic pairing crash');
      });
      expect(JSON.stringify(tree)).toContain('Verifying BN254 pairing');
      (findAll(tree, el => el.type === 'button')[0].props as { onClick: () => void }).onClick();
      await flush();
      tree = renderTree();
      expect(JSON.stringify(tree)).toContain('In-browser pairing failed unexpectedly');
    } finally {
      hookControl.intercept = false;
      hookControl.states = [];
      hookControl.cursor = 0;
    }
  });
});
