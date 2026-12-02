import { Footer, Layout, Navbar } from 'nextra-theme-docs';
import { Analytics } from '@vercel/analytics/next';
import { Head } from 'nextra/components';
import { getPageMap } from 'nextra/page-map';
import 'nextra-theme-docs/style.css';

export const metadata = {
  metadataBase: new URL('https://docs.clearproof.world'),
  title: {
    template: '%s | clearproof docs',
    default: 'clearproof docs',
  },
  description:
    'Development documentation for clearproof: pilot-stage proof components, encrypted transfer information, current limitations and planned workflows.',
  openGraph: {
    type: 'website',
    siteName: 'clearproof docs',
    title: 'clearproof — privacy-focused evidence for crypto transfers',
    description:
      'Apache-2.0 ZK transfer-compliance evidence (Groth16 + RFC 9180 HPKE + EVM checkpoints). Pre-audit pilot with live benchmarks and in-browser verification.',
  },
  twitter: {
    card: 'summary_large_image',
    title: 'clearproof — privacy-focused evidence for crypto transfers',
    description:
      'Apache-2.0 ZK transfer-compliance evidence (Groth16 + RFC 9180 HPKE + EVM checkpoints). Pre-audit pilot with live benchmarks and in-browser verification.',
  },
};

const navbar = (
  <Navbar
    logo={
      <span style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontWeight: 700 }}>
        <img src="/logo.png" alt="" width={28} height={28} />
        <span>clear<span
          style={{
            background: 'linear-gradient(to right, #6366f1, #06b6d4)',
            WebkitBackgroundClip: 'text',
            WebkitTextFillColor: 'transparent',
          }}
        >proof</span></span>
      </span>
    }
  >
    <a href="https://clearproof.world" style={{ fontSize: '0.875rem' }}>
      clearproof.world
    </a>
  </Navbar>
);

const footer = (
  <Footer>
    Apache-2.0 {new Date().getFullYear()} © clearproof contributors ·{' '}
    <a href="/docs/privacy">Privacy</a> ·{' '}
    <a href="/docs/terms">Terms</a> ·{' '}
    <a href="/docs/report-issues">Report an issue</a>
  </Footer>
);

export default async function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" dir="ltr" suppressHydrationWarning>
      <Head />
      <body>
        <Layout
          navbar={navbar}
          editLink={null}
          feedback={{ content: null }}
          pageMap={await getPageMap()}
          footer={footer}
        >
          {children}
        </Layout>
        {process.env.VERCEL === '1' ? <Analytics /> : null}
      </body>
    </html>
  );
}
