import { ImageResponse } from 'next/og';
import { PROJECT_STATUS } from '@clearproof/content';

export const alt = 'clearproof — privacy-focused evidence for regulated crypto transfers';
export const size = { width: 1200, height: 630 };
export const contentType = 'image/png';

export default function OpenGraphImage() {
  return new ImageResponse(
    (
      <div
        style={{
          width: '100%',
          height: '100%',
          display: 'flex',
          flexDirection: 'column',
          justifyContent: 'space-between',
          padding: '64px 72px',
          background: 'linear-gradient(135deg, #090d16 0%, #111827 55%, #0f172a 100%)',
          color: '#f8fafc',
          fontFamily: 'system-ui, -apple-system, sans-serif',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <div style={{ display: 'flex', alignItems: 'center', fontSize: 44, fontWeight: 800, letterSpacing: '-0.03em' }}>
            <span>clear</span>
            <span style={{ color: '#22d3ee' }}>proof</span>
          </div>
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              padding: '10px 20px',
              borderRadius: 9999,
              border: '1px solid rgba(99, 102, 241, 0.5)',
              background: 'rgba(99, 102, 241, 0.14)',
              color: '#c7d2fe',
              fontSize: 22,
              fontWeight: 600,
            }}
          >
            {`v${PROJECT_STATUS.npmVersion} · Apache-2.0 · Pre-audit pilot`}
          </div>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 22 }}>
          <div style={{ fontSize: 56, fontWeight: 800, lineHeight: 1.1, letterSpacing: '-0.03em', maxWidth: 1020 }}>
            Privacy-focused evidence for regulated crypto transfers
          </div>
          <div style={{ fontSize: 26, color: '#94a3b8', lineHeight: 1.4, maxWidth: 980 }}>
            Groth16 transfer-bound proofs, RFC 9180 HPKE counterparty PII envelopes, explained policy decisions, and
            offline-verifiable audit bundles.
          </div>
        </div>

        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            borderTop: '1px solid rgba(148, 163, 184, 0.25)',
            paddingTop: 28,
            fontSize: 22,
            color: '#cbd5e1',
          }}
        >
          <div style={{ display: 'flex', gap: 28 }}>
            <span>{PROJECT_STATUS.proofProfile} (8 signals)</span>
            <span>·</span>
            <span>RFC 9180 HPKE</span>
            <span>·</span>
            <span>EVM Checkpoints</span>
          </div>
          <div style={{ color: '#22d3ee', fontWeight: 700 }}>docs.clearproof.world</div>
        </div>
      </div>
    ),
    { ...size },
  );
}
