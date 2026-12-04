# SEO & AI Search Audit — Clearproof (`docs.clearproof.world` & `www.clearproof.world`)

- **Date**: 2026-12-03
- **Scope**:
  - Local monorepo: `apps/docs`, `packages/content`
  - Live documentation & playground: `https://docs.clearproof.world` (all 46 URLs in `/sitemap.xml` + `/robots.txt`, `/feed.xml`, `/api/content/manifest`, `/404`)
  - Live landing domain: `https://www.clearproof.world` (3 URLs in `/sitemap.xml` + `https://clearproof.world` apex redirect + `/robots.txt`)
- **Framework / Rendering**: Next.js 15 App Router + Nextra 4 (`apps/docs` — SSG for `/`, `/docs/*`, `/playground`; SSR `force-dynamic` for `/explainers*` and `/updates*`) hosted on Vercel
- **Scanner Commands**:
  - `python3 <skill_dir>/scripts/audit_seo.py --repo apps/docs --json`
  - `python3 <skill_dir>/scripts/audit_seo.py --from-sitemap https://docs.clearproof.world/sitemap.xml --max-urls 60 --url https://www.clearproof.world --json`

## Executive Summary

- **Overall Readiness**: **Needs Hardening**
- **P0 Blockers (Fix Immediately)**: 1
- **P1 High-Leverage Fixes**: 8
- **P2 Polish & Growth Opportunities**: 7
- **Scanner Baseline (Live, 48 targets)**: `0` P0, `50` P1 (`46` missing `og:url` on `docs.clearproof.world`, `2` missing canonicals on `/explainers` & `/updates`, `1` missing `og:image` on `www.clearproof.world`, `1` duplicate-host check), `24` P2 (overlong `<title>` on all 24 explainer/update detail pages). Plus `1` P0 uncovered via live Google Search (`site:vercel.app "clearproof"` returning 6 indexed `.vercel.app` duplicate pages).
- **Top 3 Priorities**:
  1. **De-index duplicate `*.vercel.app` deployments (`P0`, Official Spec)**: Add host-conditional `X-Robots-Tag: noindex, nofollow` (or `308` redirect) for non-canonical Vercel hosts in `apps/docs/next.config.mjs` / Vercel Domain settings while keeping them crawlable so Google drops the duplicate `.vercel.app` URLs.
  2. **Ship SSR JSON-LD (`@graph`) + per-page Open Graph/Twitter metadata + missing canonicals (`P1`, Official Spec)**: Add `WebSite` (homepage only, without retired `SearchAction`), `Organization`, `SoftwareApplication`, `BreadcrumbList`, and `TechArticle` JSON-LD; fix `apps/docs/app/layout.tsx` so subpages emit unique `og:title`, `og:description`, `og:url`, and `og:type`; add `alternates.canonical` to `/explainers` & `/updates`; add `og:image` to `www.clearproof.world`.
  3. **Fix title-template double suffix + surface `/explainers` and `/updates` in top-level navigation (`P1`, Official Spec)**: Remove manual ` — clearproof` suffixes in `apps/docs/app/{explainers,updates}/**/page.tsx` (currently rendering `... — clearproof | clearproof docs`, up to 143 chars) and add `/explainers` and `/updates` to `apps/docs/app/_meta.ts` so 56.5% of the site is no longer orphaned from site-wide navigation.

---

## Prioritized Findings Matrix

Every finding explicitly labels its basis:
- **Official Spec / Policy**: Google Search Central, RFC 9309, Schema.org, Open Graph (`ogp.me`), CrUX/web.dev, or official AI crawler documentation.
- **Empirical Study**: Published experimental evidence (e.g., Aggarwal et al., *GEO: Generative Engine Optimization*, KDD 2024).
- **Heuristic / Strategy**: UX/CTR best practices, title/description length guidelines, or keyword/content strategy hypotheses.

| Severity | Area | Basis | Location (File / URL) | Observed Issue | Exact Fix |
|---|---|---|---|---|---|
| **P0** | Canonicalization / Indexing | Official Spec / Policy | Google Search (`site:vercel.app "clearproof"`); `apps/docs/next.config.mjs`; `apps/docs/app/robots.ts` | Six `*.vercel.app` URLs serving Clearproof docs are currently indexed in Google Search alongside `docs.clearproof.world`, splitting canonical signals. Neither `next.config.mjs` nor Vercel host rules emit `X-Robots-Tag: noindex` for non-canonical hosts. | Add a host-conditional header rule in `apps/docs/next.config.mjs` (or Vercel Middleware) setting `X-Robots-Tag: noindex, nofollow` whenever `host` is not `docs.clearproof.world` (or `308` redirect default `.vercel.app` aliases to `https://docs.clearproof.world`). **Do not** block `*.vercel.app` in `robots.txt` until Google has crawled and dropped the `noindex` URLs (`Disallow` + `noindex` trap). |
| **P1** | Structured Data | Official Spec / Policy | `apps/docs/app/layout.tsx`; `apps/docs/app/page.mdx`; `apps/docs/app/explainers/[slug]/page.tsx`; `apps/docs/app/updates/[slug]/page.tsx`; `https://www.clearproof.world/` | **Zero JSON-LD** (`<script type="application/ld+json">`) across all 46 `docs.clearproof.world` pages and all 3 `www.clearproof.world` pages. Missing `WebSite` (Site Names), `Organization`, `BreadcrumbList`, `TechArticle`/`Article`, and `SoftwareApplication`. | Emit SSR JSON-LD `@graph` with stable `@id` URIs: `WebSite` (homepage only; omit retired `SearchAction`) + `Organization` (`sameAs` to GitHub + `www.clearproof.world`) on `/`, `SoftwareApplication` on `/` & `/playground`, `BreadcrumbList` on all nested routes, and `TechArticle` (with `datePublished`, `headline`, `author`, `publisher`) on `/explainers/[slug]` & `/updates/[slug]`. |
| **P1** | Social Metadata | Official Spec / Policy | `apps/docs/app/layout.tsx#L15-L27`; `apps/docs/src/documentation.ts#L25-L29`; `apps/docs/app/explainers/**`; `apps/docs/app/updates/**`; `apps/docs/app/playground/page.tsx` | All 46 `docs.clearproof.world` URLs are **missing `og:url`**, and every subpage inherits the exact same hardcoded homepage `og:title`, `og:description`, `twitter:title`, `twitter:description`, and `og:type: website` (even articles under `/explainers/*` and `/updates/*`). | Remove hardcoded page-level `title`/`description` from root `openGraph`/`twitter` in `layout.tsx`, and populate route-specific `openGraph: { title, description, url, type }` and `twitter: { title, description }` inside `documentationMetadata()`, `playground/page.tsx`, `explainers`, and `updates` (using `type: 'article'` + `publishedTime` on detail pages). |
| **P1** | Social Metadata | Official Spec / Policy | `https://www.clearproof.world/` | Root marketing homepage sets `twitter:card="summary_large_image"` but **omits `og:image` and `twitter:image`**, causing broken or blank social previews on X, LinkedIn, Slack, and Discord. | Add an absolute `1200×630` PNG/WebP `og:image` and `twitter:image` (similar to `apps/docs/app/opengraph-image.tsx`) on `www.clearproof.world`. |
| **P1** | Canonicalization | Official Spec / Policy | `apps/docs/app/explainers/page.tsx#L9-L12`; `apps/docs/app/updates/page.tsx#L9-L12` | Both `/explainers` and `/updates` omit `alternates.canonical`, so live HTML renders **zero `<link rel="canonical">` tags**. | Add `alternates: { canonical: '/explainers' }` and `alternates: { canonical: '/updates' }`. |
| **P1** | Site Structure / Internal Links | Official Spec / Policy | `apps/docs/app/_meta.ts`; `apps/docs/app/docs/_meta.ts` | Neither `/explainers` (16 live articles) nor `/updates` (8 live posts) appears in the top navbar (`app/_meta.ts`) or docs sidebar (`app/docs/_meta.ts`). **26 of 46 sitemap URLs (56.5%)** are reachable only from text bullets on `/` and have zero site-wide navigation links from `/docs/*` or `/playground`. | Add `explainers` and `updates` top-level links to `apps/docs/app/_meta.ts` and cross-link relevant explainers directly from `/docs/circuits`, `/docs/sanctions`, `/docs/security`, and `/docs/evaluate`. |
| **P1** | On-Page / Title Links | Official Spec / Policy | `apps/docs/app/layout.tsx#L9-L12`; `apps/docs/app/explainers/{page.tsx,[slug]/page.tsx}`; `apps/docs/app/updates/{page.tsx,[slug]/page.tsx}` | Root layout sets `title.template: '%s \| clearproof docs'`, while all 4 explainer/update routes manually append ` — clearproof`. Live `<title>` tags render with a **duplicate brand suffix** (`... — clearproof \| clearproof docs`), pushing all 24 detail titles to **74–143 chars** — a documented Google title-link rewrite trigger (repetitive boilerplate). | Remove ` — clearproof` from `title` in `app/explainers/page.tsx`, `app/explainers/[slug]/page.tsx`, `app/updates/page.tsx`, and `app/updates/[slug]/page.tsx` so the layout template applies cleanly once. Optionally support a concise `seoTitle` frontmatter field for >60-char titles. |
| **P1** | AI Crawler Governance & Crawl Hygiene | Official Spec / Policy | `apps/docs/app/robots.ts`; `https://www.clearproof.world/robots.txt`; `apps/docs/app/api/content/*/route.ts` | `robots.txt` on both domains uses only `User-Agent: * / Allow: /`, providing zero separation between AI Search indexing bots and model training crawlers. Additionally, `/api/content/*` JSON routes return `200 OK` without `X-Robots-Tag: noindex`, allowing raw JSON endpoints to be indexed. | Add explicit AI crawler policy in `robots.ts` (recommended: allow `OAI-SearchBot`, `Claude-SearchBot`, `PerplexityBot`, `ChatGPT-User`, `Claude-User`; block training bots `GPTBot`, `ClaudeBot`, `Google-Extended`, `Applebot-Extended`, `CCBot`, `meta-externalagent` — confirm before deploy). Add `X-Robots-Tag: noindex` to `/api/:path*` in `apps/docs/next.config.mjs`. |
| **P1** | Internal Links / Redirects | Official Spec / Policy | `apps/docs/app/layout.tsx#L45`; `https://www.clearproof.world/` | Three cross-domain navigation defects: (1) `docs.clearproof.world` navbar links to `https://clearproof.world` which `308`-redirects to `https://www.clearproof.world/` on every click; (2) `www.clearproof.world` links to `https://docs.clearproof.world/docs/quickstart#quick-verification-example`, a **broken anchor** (actual heading is `#legacy-demo-quick-verification-example`); (3) `www.clearproof.world` omits links to `/playground` and `/updates`. | Update `apps/docs/app/layout.tsx#L45` to `https://www.clearproof.world/`. On `www.clearproof.world`, fix the fragment to `#legacy-demo-quick-verification-example` and add direct links to `https://docs.clearproof.world/playground` and `https://docs.clearproof.world/updates`. |
| **P2** | On-Page / Freshness | Heuristic / Strategy | `apps/docs/app/page.mdx#L4`, `#L47`; `packages/content/content/updates/` | Docs homepage `<title>` is bare `clearproof` (10 chars, missing topic terms), body copy says `"15 source-backed deep technical explainers"` while 16 are live (and a 17th is scheduled for 2026-12-07), and `/updates` stops at `v0.8.0` even though `docs.clearproof.world` is live at `v0.10.0`. | Set homepage title to `title: { absolute: 'clearproof docs — ZK Transfer Compliance Evidence (Groth16, HPKE, EVM)' }`, derive explainer count dynamically (or drop hardcoded count), and publish release notes for `v0.9.0`/`v0.10.0`. |
| **P2** | Core Web Vitals / TTFB | Official Spec / Policy | `apps/docs/app/explainers/{page.tsx,[slug]/page.tsx}`; `apps/docs/app/updates/{page.tsx,[slug]/page.tsx}` | `export const dynamic = 'force-dynamic'` forces `x-vercel-cache: MISS` and `Cache-Control: private, no-cache, no-store` on every request (`338–432 ms` live TTFB), rendering `generateStaticParams()` dead code. | Replace `force-dynamic` with ISR (`revalidate = 300`) or edge-cached responses (`s-maxage=300, stale-while-revalidate=600`) paired with a lightweight middleware pause check when `PUBLISHING_ENABLED=false`. |
| **P2** | On-Page / Snippets | Heuristic / Strategy | `apps/docs/app/playground/page.tsx#L11-L12`; `packages/content/content/{explainers,updates}/*.md` | Meta descriptions on `/playground` (175 chars), `www.clearproof.world` (210 chars), and all 24 explainer/update detail pages (164–502 chars) exceed typical ~155-char SERP display bounds because full multi-sentence `summary` paragraphs are reused verbatim. | Keep full `summary` for visible article intros, and add a helper (or optional `metaDescription` frontmatter field) emitting a crisp `130–155` char description on a sentence boundary. |
| **P2** | E-E-A-T & Feed Discovery | Official Spec / Policy + Heuristic / Strategy | `apps/docs/app/layout.tsx`; `apps/docs/app/explainers/[slug]/page.tsx#L44`; `apps/docs/app/updates/[slug]/page.tsx#L39` | Root layout omits `<link rel="alternate" type="application/rss+xml" href="/feed.xml">` autodiscovery. Explainer/update detail pages render dates as plain text rather than `<time dateTime=...>` and omit visible `author`/publisher attribution (`author=None` in all 17 explainer files). | Add `alternates: { types: { 'application/rss+xml': '/feed.xml' } }` in `layout.tsx`. Render `<time dateTime={item.date}>` and explicit maintainer/organization attribution (`clearproof contributors`, linking to `/docs/contributing` and GitHub). |
| **P2** | Content Consolidation | Heuristic / Strategy | `https://www.clearproof.world/{privacy,terms}` vs. `https://docs.clearproof.world/docs/{privacy,terms}` | Near-duplicate Privacy Policy and Terms of Use pages are indexed on both subdomains with separate self-referencing canonicals. | Low-risk legal boilerplate, but cleaner to host one canonical copy on `www.clearproof.world/{privacy,terms}` and link to it from the `docs.clearproof.world` footer (or point cross-subdomain `rel="canonical"` if keeping both live). |
| **P2** | AI Search / GEO & Discovery | Empirical Study + Official Spec | `apps/docs/app/docs/{page,architecture,gdpr,sanctions}/page.mdx`; `apps/docs/public/`; CI deploy workflow | Strong factual density on `/docs/circuits`, but top-level docs (`/docs`, `/docs/architecture`, `/docs/gdpr`, `/docs/sanctions`) can lead with tighter 2–3 sentence direct answers + structured comparison tables (Aggarwal et al. KDD 2024: concrete stats/citations drive +30–40% generative visibility). No IndexNow push on deploy; no developer `/llms.txt` index. | Add crisp 2–3 sentence direct-answer lead blocks and comparison tables on core docs pages. Wire **IndexNow** into docs deploy CI for fast Bing/Copilot/ChatGPT Search freshness (Google does not participate). Optionally serve `/llms.txt` for IDE coding agents (**not** a Google Search ranking signal). |
| **P2** | CI / Repo Hygiene | Heuristic / Strategy | `apps/docs/playwright-report/*.html` | Local Playwright HTML artifacts sit inside `apps/docs/playwright-report/`, triggering false-positive missing-title/canonical alerts on local repo scans. | Confirm `playwright-report/` remains excluded from Vercel deployments (`.vercelignore` / `.gitignore`) and run `audit_seo.py --strict` in CI against live/staging URLs or built output. |

---

## Site Structure & Per-Page On-Page Review

### Site Structure
- **Canonical Domains**:
  - `https://docs.clearproof.world` (`46` URLs in `/sitemap.xml`: `/` + `19` `/docs/*` + `/playground` + `/explainers` + `16` `/explainers/*` + `/updates` + `8` `/updates/*`). Sitemap is well under the 50,000 URL / 50 MB limits, omits Google-ignored `<priority>`/`<changefreq>`, and uses real content dates for `<lastmod>` on explainers/updates (good!).
  - `https://www.clearproof.world` (`3` URLs in `/sitemap.xml`: `/`, `/privacy`, `/terms`). Apex `https://clearproof.world` returns `308 Permanent Redirect` to `https://www.clearproof.world/`.
- **URL Patterns & Depth**: Clean, lowercase, hyphenated slugs across all 49 URLs. No query-parameter faceted explosions, no `#` hash routes, and real HTTP `404` status on nonexistent paths (`https://docs.clearproof.world/nonexistent-seo-test-404` -> `404`).
- **Navigation Gap**: `apps/docs/app/_meta.ts` only lists `Home`, `Documentation`, and `Playground`. All 26 `/explainers*` and `/updates*` URLs lack site-wide navbar links, creating unnecessary link depth from `/docs/*` and `/playground`.
- **Cross-Page Uniqueness**: Zero duplicate `<title>`, `<meta name="description">`, or `<h1>` tags across all 48 live audited URLs.

### Per-Page On-Page SEO Table (Representative Archetypes + Flagged Routes)

| URL / Route | Title Tag | Meta Description | H1 | Canonical | JSON-LD Types | Key Notes |
|---|---|---|---|---|---|---|
| `https://www.clearproof.world/` | `clearproof: prove the checks passed, keep the data sealed` (57c) | 210c (clear, slight truncation risk) | `Prove the checks passed. Keep the data sealed.` | `https://www.clearproof.world` | None (**P1**) | Missing `og:image` (**P1**); broken `#quick-verification-example` anchor (**P1**); omits `/playground` link |
| `https://docs.clearproof.world/` | `clearproof` (10c — **P2**) | 102c (good) | `clearproof` | `https://docs.clearproof.world` | None (**P1**) | Missing `og:url` (**P1**); says "15 explainers" when 16 are live (**P2**); navbar links to apex `308` redirect (**P1**) |
| `/docs` | `Introduction \| clearproof docs` (31c) | 96c (good) | `Introduction` | `.../docs` | None (**P1**) | Missing `og:url`; inherits homepage `og:title`/`og:description` (**P1**) |
| `/docs/quickstart` | `Quick start \| clearproof docs` (30c) | 105c (good) | `Quick Start` | `.../docs/quickstart` | None (**P1**) | 1,710 words, 14 internal links (strongest hub page); inherits homepage OG tags (**P1**) |
| `/docs/circuits` | `Circuits \| clearproof docs` (27c) | 105c (good) | `Circuits` | `.../docs/circuits` | None (**P1**) | Best GEO/E-E-A-T structure (tables, 95,408 constraints, gas/latency benchmarks); inherits homepage OG tags (**P1**) |
| `/docs/evaluate` | `Evaluate Clearproof \| clearproof docs` (38c) | 112c (good) | `Evaluate Clearproof` | `.../docs/evaluate` | None (**P1**) | Strong evaluation table + honest limitations; inherits homepage OG tags (**P1**) |
| `/playground` | `Proof verification playground \| clearproof docs` (48c) | 175c (**P2**) | `In-browser proof verifier` | `.../playground` | None (**P1**) | Dynamic `import('snarkjs')` protects initial JS/INP (good!); inherits homepage OG tags (**P1**) |
| `/explainers` | `Explainers — clearproof \| clearproof docs` (42c — **P1** dup brand) | 98c (good) | `Explainers` | **Missing (P1)** | None (**P1**) | Missing canonical (**P1**); missing navbar link (**P1**); `force-dynamic` cache MISS (**P2**) |
| `/explainers/frozen-preaudit-circuit-profile` *(rep. of 16)* | `... — clearproof \| clearproof docs` (112c; range across 16: 87–132c — **P1**) | 452c (range: 201–502c — **P2**) | Matches topic cleanly | `.../explainers/...` | None (**P1**) | Double brand suffix (**P1**); `og:type: website` + homepage OG tags (**P1**); no `<time>` / author (**P2**); `force-dynamic` MISS (**P2**) |
| `/updates` | `Updates — clearproof \| clearproof docs` (39c — **P1** dup brand) | 91c (good) | `Updates` | **Missing (P1)** | None (**P1**) | Missing canonical (**P1**); missing navbar link (**P1**); stops at `v0.8.0` while site is `v0.10.0` (**P2**) |
| `/updates/2026-11-30-v080-release` *(rep. of 8)* | `... — clearproof \| clearproof docs` (143c; range across 8: 74–143c — **P1**) | 362c (range: 164–362c — **P2**) | Matches topic cleanly | `.../updates/...` | None (**P1**) | Double brand suffix (**P1**); `og:type: website` + homepage OG tags (**P1**); `force-dynamic` MISS (**P2**) |

---

## Pillar Breakdown

### 1. Technical SEO, Crawlability & Rendering
- **`robots.txt` & Crawlability (`Official Spec / Policy`)**:
  - `https://docs.clearproof.world/robots.txt` (68 bytes, well under RFC 9309's 500 KiB limit) and `https://www.clearproof.world/robots.txt` (67 bytes) both return `200 OK` with `User-Agent: * / Allow: /` and valid `Sitemap:` declarations.
  - No `Disallow` + `noindex` traps exist today, and 404 handling returns true HTTP `404` (`x-next-error-status: 404`) rather than Soft 404 `200 OK`.
  - `/api/content/manifest` (and sibling `/api/content/*` routes) return `200 OK` JSON without `X-Robots-Tag: noindex`. Adding `X-Robots-Tag: noindex` in `apps/docs/next.config.mjs` prevents JSON API endpoints from appearing in search results.
- **Canonicalization (`Official Spec / Policy`)**:
  - **P0 Leak**: Live search `site:vercel.app "clearproof"` confirms 6 `.vercel.app` URLs are indexed in Google Search. Enforce host-based `X-Robots-Tag: noindex, nofollow` (or `308` redirect) for non-canonical hosts without blocking them in `robots.txt`.
  - All 20 `/docs/*` pages, `/playground`, and 24 explainer/update detail pages emit absolute self-referencing `<link rel="canonical">` tags via `metadataBase: new URL('https://docs.clearproof.world')`. Only `/explainers` and `/updates` are missing canonicals (**P1**).
  - Apex `https://clearproof.world` properly `308`-redirects to `https://www.clearproof.world/`, so internal links in `apps/docs/app/layout.tsx#L45` should point directly to `https://www.clearproof.world/`.
- **Rendering & Core Web Vitals (`Official Spec / Policy`)**:
  - **Strengths**: Clean SSR/SSG HTML on all routes (no pure-CSR blank shells), zero external Google Fonts stylesheets (system font stack eliminates external font TLS/FOUT/CLS), explicit `width={28} height={28}` on navbar logo (`apps/docs/app/layout.tsx#L34`), and dynamic `await import('snarkjs')` (`apps/docs/src/playground-verifier.ts#L146`) keeping heavy WASM/prover JS off initial page load.
  - **Weakness**: `force-dynamic` on `/explainers*` and `/updates*` forces `x-vercel-cache: MISS` and `Cache-Control: private, no-cache, no-store` (`338–432 ms` live TTFB vs. `269 ms` `HIT` on `/`). Switching to ISR (`revalidate = 300`) or edge-cached responses with a lightweight pause check improves TTFB and LCP stability.
  - **Note on CrUX**: Check Search Console CWV / CrUX Vis once organic traffic crosses CrUX origin eligibility thresholds.

### 2. Structured Data (JSON-LD) & Social Metadata
- **Active JSON-LD Architecture (`Official Spec / Policy`)**:
  - Both domains currently emit **0 JSON-LD blocks**. Implementing a unified `@graph` with stable `@id` URIs provides immediate entity disambiguation and rich-result / Site Name eligibility:
    - **Homepage only** (`https://www.clearproof.world/` and `https://docs.clearproof.world/`): `WebSite` (`@id`, `name`, `alternateName`, `url`) for Google Site Names — **omit** retired `SearchAction` (Sitelinks Search Box retired Nov 21, 2024).
    - **Site-wide**: `Organization` (`@id: "https://www.clearproof.world/#organization"`, `name: "clearproof"`, `url`, `logo`, `sameAs: ["https://github.com/repfigit/clearproof", "https://docs.clearproof.world"]`).
    - **All nested routes (`/docs/*`, `/playground`, `/explainers/*`, `/updates/*`)**: `BreadcrumbList` (`itemListElement` with 1-based `position`, `name`, absolute `item` URL).
    - **Homepage & `/playground`**: `SoftwareApplication` (`name: "clearproof"`, `applicationCategory: "DeveloperApplication"`, `operatingSystem: "Cross-platform"`, `license: "https://www.apache.org/licenses/LICENSE-2.0"`, `offers: { "@type": "Offer", "price": "0", "priceCurrency": "USD" }`).
    - **`/explainers/[slug]` & `/updates/[slug]`**: `TechArticle` / `Article` (`headline`, `description`, `datePublished`, `url`, `mainEntityOfPage`, `author`, `publisher: { "@id": "...#organization" }`).
- **Retired Rich-Result Guardrail (`Official Spec / Policy`)**: Confirmed zero reliance on retired types (`HowTo`, `FAQPage`, `SearchAction`, `CourseInfo`, `ClaimReview`, `PracticeProblem`, etc.). Do not add them expecting SERP decorations.
- **Open Graph & X Cards (`Official Spec / Policy`)**:
  - `docs.clearproof.world` already generates a clean dynamic `1200×630` PNG via `apps/docs/app/opengraph-image.tsx` and `twitter-image.tsx` (good!).
  - Fix the two P1 gaps: (1) per-page `og:title`, `og:description`, `og:url`, `og:type`, and `twitter:*` on `docs.clearproof.world` instead of inheriting the homepage values across all 46 routes; (2) add a `1200×630` `og:image` and `twitter:image` on `www.clearproof.world`.

### 3. Content Quality, E-E-A-T & Spam-Policy Risk
- **Duplicate Check (`Official Spec / Policy`)**: Zero duplicate `<title>`, `<meta name="description">`, or `<h1>` tags across all 48 live URLs.
- **E-E-A-T & YMYL Assessment (`Official Spec / Policy` — QRG Sept 11, 2025)**:
  - **High-Trust Regulatory/Financial Topic (YMYL-adjacent)**: FATF Travel Rule, OFAC sanctions screening, and GDPR/CCPA data minimization touch Financial Security & Legal Compliance.
  - **Strong Existing Trust Signals**: Clearproof excels at transparency — upfront pre-audit pilot disclosures, exact source commit SHAs (`sourceCommit`) and `claimRefs` on every explainer/update, exact R1CS constraint counts (`95,408`), measured L2 gas/proving benchmarks, live `/docs/privacy`, `/docs/terms`, `/docs/gdpr`, and `security@clearproof.world` / `privacy@clearproof.world` contacts.
  - **Gaps to Close**: Add explicit `<time dateTime=...>` markup and author/maintainer attribution on `/explainers/[slug]` and `/updates/[slug]` (aligned with `/docs/terms` AI-assisted content disclosure: never list an AI model as author byline; credit human contributors/maintainers with verifiable GitHub links).
- **Spam-Policy Compliance (`Official Spec / Policy`)**:
  - **Clean across all 7 active policies**: Zero Scaled Content Abuse (all 16 explainers are 563–1,615 words of original source-backed engineering analysis), zero Doorway Abuse, zero Cloaking, zero Keyword Stuffing, zero Site Reputation Abuse, and zero unqualified paid/affiliate links.
- **Consolidation / Pruning (`Heuristic / Strategy`)**:
  - Do **not** prune any `/docs/*`, `/explainers/*`, or `/updates/*` URLs — every page covers a distinct technical topic with substantive original content.
  - Optionally consolidate `/privacy` and `/terms` on `www.clearproof.world` so both subdomains do not index near-identical legal pages.

### 4. Keyword Opportunities & Competitor SERP Comparison

#### Keyword Opportunities & Content Gaps *(Basis: Heuristic / Strategy)*
Observed from live SERPs for `"zero knowledge" "travel rule" compliance crypto`, `FATF travel rule open source TRP TRISA TAIP-10`, and `GENIUS Act zero knowledge compliance stablecoin PII minimization`.

| Target Keyword Cluster | Search Intent | Current Page / Gap | Recommended Page Type & Unique Data Artifact |
|---|---|---|---|
| `zero knowledge travel rule compliance` / `zk fatf travel rule` | Informational / Evaluation | Partially covered by `/explainers/what-clearproof-does` (brand-led title) | Dedicated pillar guide (`/docs/travel-rule-zk` or re-titled explainer) with side-by-side plaintext relay vs. Groth16 + HPKE architecture table + interactive link to `/playground` |
| `TRP vs TRISA vs TAIP-10` / `open source travel rule protocol` | Technical Comparison | Mentioned inside `/docs` & `/docs/api`, no dedicated comparison page | Technical protocol-interoperability matrix comparing TRP-v3 (HTTP), TRISA v3 (gRPC/mTLS), and TAIP-10 (Ed25519 VP) payload boundaries + reproducible bridge specs |
| `travel rule GDPR data minimization` / `crypto travel rule PII retention` | Regulatory / Architecture | `/docs/gdpr` exists (568 words) | Expand `/docs/gdpr` with explicit 5-year FinCEN / EU Reg 2023/1113 retention vs. GDPR Art. 17(3)(b) / CCPA § 1798.105(d) cryptographic erasure decision table |
| `Groth16 vs fflonk L2 verification gas cost` / `BLS12-381 EIP-2537 verifier` | Technical Research | Buried as 1 paragraph in `/docs/circuits` + GitHub markdown (`docs/internal/FFLONK_BENCHMARK.md`) | Publish dedicated `/docs/benchmarks` (or explainer) presenting the live Sepolia Base/Arbitrum/Optimism gas/calldata/proving-time benchmark tables directly on `docs.clearproof.world` |
| `GENIUS Act zero knowledge stablecoin compliance` | Regulatory / Architecture | No dedicated docs page or explainer | Source-backed technical explainer mapping Treasury's GENIUS Act §9(e) & FinCEN VDC FAQs to concrete cryptographic verification boundaries (strictly stating pre-audit limits) |

#### Competitor / SERP Comparison *(Observed via live crawl + `audit_seo.py`)*

| Target Query | Outranking Domain / URL | Structural / Technical / Proof Advantage | Observable Weaknesses on Competitor | Concrete Counter-Move for Clearproof |
|---|---|---|---|---|
| `travel rule compliance` / `transaction authorization crypto` | `https://notabene.id` | Clear category-defining `<title>` & `<h1>`; emits `Organization` + `WebSite` JSON-LD; strong commercial authority and hub content | Missing `og:url`; **145/146 images omit `width`/`height`** (CLS risk); external Google Fonts | Match their `Organization` + `WebSite` JSON-LD while outperforming them on Core Web Vitals (zero external fonts, zero CLS) and open-source interactive verification (`/playground`) |
| `open source travel rule` / `TRP` | `https://www.openvasp.org/` | High domain authority; emits `Organization` + `WebSite` JSON-LD; explicit OpenVASP/TRISA unification FAQ | Missing `<meta name="description">`; missing `og:description`; 2/3 images omit `width`/`height`; sitemap has ignored `<priority>`/`<changefreq>` | Publish an authoritative TRP-v3 / TRISA v3 / TAIP-10 interop guide with clean metadata, tables, and reproducible open-source test vectors |
| `TRISA developer documentation` | `https://trisa.dev` | Dedicated protocol-named domain + clear `TRISA Developer Documentation` H1/title | Missing `<link rel="canonical">`; broken `hreflang` self-reference; missing `og:image`; `/robots.txt` returns `404`; uncrawlable `javascript:` links | Clean technical SEO + valid `TechArticle`/`BreadcrumbList` JSON-LD + working `/playground` gives Clearproof a markedly cleaner developer docs experience |
| `TAIP-10` / `Transaction Authorization Protocol` | `https://tap.rsvp` | Owns the TAIP spec namespace with concise spec pages | Missing canonical; missing all core OG tags (`og:title`/`description`/`image`/`url`); missing `twitter:card`; `/sitemap.xml` returns `404` | Reference and link primary TAIP-10 specs directly while publishing Clearproof's implementation guide and verifiable test vectors |

### 5. AI Search (GEO / AEO) & Crawler Governance
- **Google AI Overviews & AI Mode Eligibility (`Official Spec / Policy`)**:
  - Both domains are indexed and snippet-eligible (no `nosnippet`, `max-snippet:0`, or unintended `data-nosnippet` directives). Clearproof already appears in grounded web search summaries for `"clearproof" "travel rule"`.
  - **Clarification**: `Google-Extended` in `robots.txt` only opts out of Gemini/Vertex AI model training and non-Search grounding — it has **zero effect** on Google Search AI Overviews or AI Mode.
- **AI Crawler Governance (`Official Spec / Policy`)**:
  - Currently `apps/docs/app/robots.ts` and `www.clearproof.world/robots.txt` allow all bots (`User-Agent: * / Allow: /`).
  - **Recommended Policy (Confirm Before Editing)**: Explicitly **allow AI Search & User-Fetch crawlers** (`OAI-SearchBot`, `ChatGPT-User`, `Claude-SearchBot`, `Claude-User`, `PerplexityBot`) so Clearproof earns citations in ChatGPT Search, Claude Search, and Perplexity, while deciding explicitly whether to **allow or disallow model training bots** (`GPTBot`, `ClaudeBot`, `Google-Extended`, `Applebot-Extended`, `CCBot`, `meta-externalagent`). *(Note: `Perplexity-User` generally ignores `robots.txt` and requires WAF/IP rules if blocking is ever desired.)*
- **Citation Extractability (`Empirical Study` — Aggarwal et al., KDD 2024)**:
  - **What already works well**: `apps/docs/app/docs/circuits/page.mdx` and `packages/content/content/explainers/*.md` contain concrete dated statistics (`95,408` constraints, `32/20/20` tree depths, `225,642` vs `362,824` gas, `47.23 s` vs `2.80 s`), structured tables, inline GitHub spec citations, and zero keyword stuffing — all empirically correlated with +30–40% higher generative visibility.
  - **High-leverage upgrade**: Expose Clearproof's published benchmarks (`docs/internal/FFLONK_BENCHMARK.md`, `docs/internal/FFLONK_L2_COST_MODEL.md`) as first-class SSR HTML pages on `docs.clearproof.world`, and ensure `/docs`, `/docs/architecture`, `/docs/gdpr`, and `/docs/sanctions` open with a crisp 2–3 sentence direct answer directly below `<h1>`.
- **`llms.txt`, `IndexNow` & Measurement (`Official Spec / Policy`)**:
  - **`llms.txt`**: Optional low-cost developer convenience (`/llms.txt` markdown index of `/docs/*` and `/explainers/*` for IDE coding agents). **Google Search explicitly ignores `llms.txt`** — do not treat it as an SEO ranking tactic.
  - **`IndexNow`**: Worth wiring into the `docs.clearproof.world` deploy workflow to notify Bing (which feeds Copilot and ChatGPT Search grounding) immediately on publish. Google does not participate in IndexNow.
  - **Measurement**: Track Google Search Console (index coverage, canonical mismatch on `*.vercel.app`, AI Overviews impressions/clicks — noting AI clicks are folded into Web totals), Vercel edge/server logs for `Googlebot` / `OAI-SearchBot` / `Claude-SearchBot` / `PerplexityBot` `200 OK` rates, and cookieless referrer tracking for `chatgpt.com`, `perplexity.ai`, `claude.ai`, and `copilot.microsoft.com` (aligned with `/docs/privacy`).

---

## Sources Checked

- `apps/docs/app/layout.tsx` — root metadata, OG/Twitter defaults, navbar link (`https://clearproof.world`), footer, logo `<img>`
- `apps/docs/app/robots.ts` — `robots.txt` generator
- `apps/docs/app/sitemap.xml/route.ts` & `apps/docs/src/feed.ts` — dynamic XML sitemap & RSS feed generator
- `apps/docs/next.config.mjs` — security headers, absence of host-conditional `X-Robots-Tag`
- `apps/docs/src/documentation.ts` — metadata helper & 20-page docs inventory
- `apps/docs/app/{_meta.ts,docs/_meta.ts}` — navbar & sidebar navigation structure
- `apps/docs/app/{page.mdx,playground/page.tsx,explainers/page.tsx,explainers/[slug]/page.tsx,updates/page.tsx,updates/[slug]/page.tsx}` — route metadata, canonicals, `force-dynamic`
- `apps/docs/app/{opengraph-image.tsx,twitter-image.tsx}` — 1200×630 social card generation
- `apps/docs/src/playground-verifier.ts` & `apps/docs/app/playground/{regulator-workbench.tsx,verifier-client.tsx}` — dynamic `snarkjs` import & client hydration
- `apps/docs/app/docs/**/page.mdx` (20 files) & `packages/content/content/{explainers,updates}/*.md` (25 files) — word counts, headings, images, frontmatter, anchors
- `https://docs.clearproof.world` (`robots.txt`, `sitemap.xml`, `feed.xml`, `/api/content/manifest`, `/404`, and all 46 sitemap URLs via `audit_seo.py` + raw SSR HTML inspection + TTFB/cache probes)
- `https://clearproof.world` & `https://www.clearproof.world` (`308` redirect check, `robots.txt`, `sitemap.xml`, `/`, `/privacy`, `/terms`, outbound links)
- Live SERP & competitor crawls: `https://notabene.id`, `https://www.openvasp.org/`, `https://trisa.dev`, `https://tap.rsvp`, and Google Search queries (`site:vercel.app "clearproof"`, `"clearproof" "travel rule"`, `"zero knowledge" "travel rule" compliance crypto`, `FATF travel rule open source TRP TRISA TAIP-10`, `GENIUS Act zero knowledge compliance stablecoin PII minimization`)

## Rerun Inputs

```yaml
workflow: ammontech-seo
mode: audit
repo: apps/docs
site: https://docs.clearproof.world
secondary_site: https://www.clearproof.world
keywords:
  - zero knowledge travel rule compliance
  - FATF travel rule open source TRP TRISA TAIP-10
  - travel rule GDPR data minimization
  - Groth16 vs fflonk L2 verification gas cost
  - GENIUS Act zero knowledge compliance stablecoin PII minimization
competitors:
  - https://notabene.id
  - https://www.openvasp.org
  - https://trisa.dev
  - https://tap.rsvp
output: markdown
```

## Verification Checklist (Post-Fix)

- [ ] `python3 <skill_dir>/scripts/audit_seo.py --from-sitemap https://docs.clearproof.world/sitemap.xml --max-urls 60 --url https://www.clearproof.world --strict` exits `0`
- [ ] `curl -sSI` on any `*.vercel.app` deployment URL returns `X-Robots-Tag: noindex, nofollow` (or `308` redirect to `https://docs.clearproof.world`)
- [ ] `npm run build` & `npm test` in `apps/docs` pass, and raw SSR HTML on `/`, `/docs/circuits`, `/playground`, `/explainers`, `/explainers/*`, `/updates`, and `/updates/*` contains unique `<title>`, `<link rel="canonical">`, per-page `og:*`/`twitter:*`, and valid JSON-LD `<script type="application/ld+json">`
- [ ] Google Rich Results Test + Schema Markup Validator (`validator.schema.org`) report `0` errors on `WebSite`, `Organization`, `SoftwareApplication`, `BreadcrumbList`, and `TechArticle`
- [ ] Google Search Console URL Inspection confirms rendered HTML, canonical selection (`docs.clearproof.world` over `*.vercel.app`), and Site Name
- [ ] Vercel/edge logs confirm `200 OK` for `Googlebot`, `OAI-SearchBot`, `Claude-SearchBot`, and `PerplexityBot`, and `X-Robots-Tag: noindex` on `/api/content/*`
