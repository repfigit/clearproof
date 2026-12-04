# Legal & Launch Compliance Checklist (Non-Code Action Items)

**Operator:** `clearproof contributors` *(pre-audit open-source pilot; form LLC before any commercial / paid launch)*
**Product / Suite:** `Clearproof` (`clearproof.world`, `docs.clearproof.world`, `@clearproof/*` on npm, `repfigit/clearproof` on GitHub)
**Last Updated:** `2026-12-03` (`v0.10.0`)

> **Not Legal Advice:** This operational checklist tracks the offline trademark, entity, email, licensing, regulatory, and counsel tasks that cannot be completed in code alone.

---

## 1. Trademark & Name-Collision Clearance (Item #10 — Clear Before Commercial Launch)

- [x] **Automated Preflight Screening (2026-12-03):** Ran `audit_repo_compliance.py --name "Clearproof" --domain clearproof.world --check-registries` — verdict **YELLOW**:
  - No embedded third-party trademarks in brand, domain, or package slugs.
  - `@clearproof/*` npm scope owned and published (`0.10.0`); `clearproof.world` owned.
  - `github.com/clearproof` is an unrelated personal user account created in 2016 (`JN`, 7 repos, no blog/bio).
- [ ] **USPTO Trademark Search:** Search [tmsearch.uspto.gov](https://tmsearch.uspto.gov/) in Nice International Classes **009** (software/SDK/CLI), **036** (fintech/compliance), **042** (SaaS/APIs), and **045** (regulatory/compliance services) for exact, substring, and phonetic variants (`Clearproof`, `Clear Proof`, `Klearproof`, `Clearproofs`).
- [ ] **International Search (EU / Global):** Run [EUIPO eSearch Plus](https://euipo.europa.eu/eSearch/) and [WIPO Global Brand Database](https://branddb.wipo.int/) clearance checks before marketing to EU/UK/APAC VASPs.
- [ ] **Common-Law & Domain Check:** Search Google, Product Hunt, G2, and active `.com`/`.io`/`.ai`/`.dev` domains to confirm no active business in fintech/compliance/ZK software holds prior common-law rights in `Clearproof`.
- [ ] **Nominative Fair Use Verification:** Keep all references to Fireblocks, BitGo, Anchorage Digital, Coinbase Prime, HashiCorp Vault, OpenVASP TRP, TRISA, Ethereum, and Vercel strictly descriptive with non-affiliation notices (now documented in `/docs/terms` and `THIRD_PARTY_NOTICES.md`).
- [ ] **State Trade Name (DBA) Filing & Recordkeeping:** Save dated USPTO/EUIPO search screenshots; file a state DBA under the operating LLC once formed and before commercial invoicing.

---

## 2. Design, Assets & Open-Source License Hygiene (Items #11, #12 & #13)

- [x] **No Leftover Scaffold SVGs or Government Seals:** Verified `apps/docs/public/` contains only original `logo.png` (no `next.svg`/`vercel.svg` or government seals).
- [x] **Zero External Font CDNs:** Verified `0` runtime references to Google Fonts or external font CDNs.
- [x] **Automated License Gate:** `npm run check:licenses` (`scripts/check_licenses.py`) enforces workspace `"license"` fields and blocks undocumented AGPL/GPL/LGPL/SSPL/`UNKNOWN` dependencies while documenting reviewed exceptions in `THIRD_PARTY_NOTICES.md`.
- [ ] **Commercial `snarkjs` (GPL-3.0) Strategy:** Before any closed-source or commercial SaaS distribution of `@clearproof/proof` or `apps/docs`, confirm with IP counsel whether to keep GPL-3.0 `snarkjs` cleanly separated (e.g., Apache-2.0 / MIT verifier or subprocess isolation) or distribute under GPL-3.0-compatible terms.

---

## 3. Contact Email, DNS & Entity Hygiene (Items #1, #19)

- [x] **Verify Registrar Email Forwarding End-to-End (Verified 2026-12-03):** `clearproof.world` uses Namecheap forwarding MX (`eforward1..5.registrar-servers.com`), SPF `~all`, and DMARC `p=none; rua=mailto:security@clearproof.world`. Test emails delivered cleanly from an external inbox.
- [ ] **Upgrade Mail & DMARC Before Commercial Launch:** Migrate from registrar forwarding to native custom-domain email (e.g., Proton Mail / Google Workspace / Fastmail with DKIM + SPF) so replies originate from `@clearproof.world`, then tighten DMARC from `p=none` to `p=quarantine` / `p=reject`.
- [ ] **LLC Formation & Banking Separation (Before Paid Pilot / Commercial Revenue):**
  - Form or assign a dedicated LLC, register `Clearproof` DBA if needed, and update `clearproof contributors` in `/docs/privacy`, `/docs/terms`, and footers to the exact formed LLC name.
  - Keep all hosting (Vercel), cloud, domain, and future Stripe payouts strictly inside LLC business bank accounts (zero personal commingling).
  - Accept vendor DPAs (Vercel, GitHub, database/KMS hosts) under the LLC.
  - If sharing a Stripe account across multiple projects under the same LLC, keep account-level Business/Public details and the `is_default: true` Billing Portal neutral to the parent LLC and use a dedicated `STRIPE_PORTAL_CONFIGURATION_ID` for Clearproof (or a dedicated Stripe sub-account).

---

## 4. Pre-Scale Attorney Review, Audit & Insurance (Item #20)

Before onboarding paying VASPs, entering live paid pilots (Gate F4), or enabling production authorization (Gate F5), complete:

- [ ] **Independent Security Audit & Multi-Party Ceremony:** See `docs/audit/AUDIT_READINESS_DOSSIER.md` (circuits, Solidity contracts, KMS/WORM/quorum cryptography, audited multi-party trusted setup).
- [ ] **Technology & Regulatory Counsel Review (1–3 hours):**
  - Sign-off on `/docs/terms`, `/docs/privacy`, liability caps, governing law/venue, and commercial SaaS/subscription cancellation & refund rules (FTC / CA ARL) before launching paid tiers.
  - **GPL-3.0 (`snarkjs`/`circomlib`) vs. Apache-2.0** boundary review for `@clearproof/proof`, `apps/docs`, and enterprise customer deployments.
  - **FATF R.16 / FinCEN / EU TFR (Regulation 2023/1113) / BSA § 5318(g)(2) SAR anti-tipping-off** and **GDPR Art. 17(3)(b) / CCPA § 1798.105(d)** statutory retention vs. cryptographic erasure review.
  - Standard 2-page **B2B Data Processing Addendum (DPA)** and Master Services Agreement (MSA) for VASP pilots.
- [ ] **Business Insurance:** Obtain quotes for **Tech E&O + Cyber Liability** insurance before accepting paid commercial or regulated VASP customers.
