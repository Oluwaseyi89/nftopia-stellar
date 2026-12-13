# nftopia-frontend — Issue Title Backlog

Minimal issue titles + one-line descriptions, grouped by concern, generated from a codebase study on 2026-09-21. Source list for expanding into full GitHub issues (see repo issue template pattern: Summary / Discord link / Problem Statement / Required Changes / Acceptance Criteria / Directory). Suggested label(s) in parentheses — never apply "Stellar Wave", "GrantFox", "GrantFox OSS", "Maybe Rewarded", "Official Campaign", "Official Campaign | FWC26", "Third Campaign", "duplicate", "invalid", "question", "wontfix", "good first issue", or "help wanted" to anything sourced from this file.

Note: the Starknet-to-Stellar migration is already effectively complete (only one stale type reference remains) — this corrects an outdated claim in the repo root's `NEW_ISSUES.md`.

Total entries: 109 (25 entries used to create GitHub issues #535-#542, #576-#580, and #653-#664 have been removed to avoid duplication; 7 further entries used to draft issues in ~/Documents/Local_NFTopiaStellar_Issue.txt (2026-11-18) have been removed; 9 further entries used to create GitHub issues #824-#832 (2026-12-13) have been removed)

## Legacy Starknet Cleanup (1)
- [ ] **Audit wallet store naming for Starknet-era leftovers** — Confirm no other store/util still names things after the old Starknet integration post-migration. (frontend, Typescript)

## AI Assistant Chat (7)
- [ ] **Add AI chat entry point to the global layout** — Decide and implement where the assistant is surfaced (floating button, marketplace sidebar, etc.). (frontend, Next.js)
- [ ] **Add AI chat accessibility support (screen reader live region for streamed replies)** — Streaming text needs ARIA live-region handling so screen readers don't read every token. (frontend)

## Marketplace Browsing & Discovery (7)
- [ ] **Add infinite-scroll virtualization for large marketplace result sets** — Confirm large listings pages use windowing/virtualization, not full DOM render. (frontend)
- [ ] **Add marketplace empty-state variants for zero-results-after-filter vs. zero-listings** — Confirm these two states are visually distinct, matching the mobile empty-state pattern. (frontend)
- [ ] **Add trending/featured collections carousel to homepage** — Confirm homepage surfaces trending content, not just static sections. (frontend)

## NFT Detail & Minting (7)
- [ ] **Add NFT ownership/transfer history timeline to the detail page** — Confirm the detail page visualizes provenance, not just current owner. (frontend)
- [ ] **Add social share buttons to NFT detail pages** — No share affordance confirmed on `app/[locale]/marketplace/[nftId]/page.tsx`. (frontend)
- [ ] **Add drag-and-drop multi-file batch minting UI** — Confirm `lib/file_drop_zone` supports batch upload for collection minting, not just single NFT. (frontend)
- [ ] **Add minting progress/status stepper for multi-step mint transactions** — Confirm users get clear step-by-step feedback (upload → metadata → sign → confirm) during minting. (frontend)
- [ ] **Add metadata attribute rarity display on NFT detail** — Confirm attribute rarity percentages are shown, not just raw trait values. (frontend)

## Auctions & Bidding (5)
- [ ] **Add outbid notification toast on the auction detail page** — Users actively viewing an auction should be notified immediately when outbid. (frontend)
- [ ] **Add auction auto-extend countdown indicator** — If backend adds anti-sniping auto-extend, frontend needs to visually reflect an extended countdown. (frontend)
- [ ] **Add reserve-price and buy-now indicators to auction cards** — Confirm auction cards distinguish reserve-not-met and buy-now-available states. (frontend)
- [ ] **Add bid history pagination on auction detail** — Popular auctions could have long bid histories needing pagination, not a single unbounded list. (frontend)

## Creator Dashboard (6)
- [ ] **Add bulk listing management (multi-select edit/delist) to creator dashboard** — Confirm creators can act on multiple listings at once, not one-by-one. (frontend)
- [ ] **Add royalty earnings breakdown chart to creator dashboard** — Confirm `StatsCardsRow.tsx`/`ActivityFeed.tsx` include a royalty-specific view. (frontend)
- [ ] **Add collection verification status and appeal UI in creator dashboard** — Once backend adds a re-submission flow, dashboard needs a corresponding status/appeal UI. (frontend)
- [ ] **Add creator co-pilot draft-listing UI once `POST /ai/copilot/draft-listing` ships** — Placeholder/planned integration point for the backend's planned `creator-copilot` tool set. (frontend)
- [ ] **Add CSV/export of creator sales and royalty history** — No export option confirmed for creators wanting offline reporting. (frontend)
- [ ] **Add A/B-tested onboarding checklist for first-time creators** — Confirm new creators get a guided setup flow, tying into existing `lib/experiments`. (frontend)

## Wallet & Auth (5)
- [ ] **Add multi-wallet switching UI for users with several connected wallets** — Confirm the wallet store supports and surfaces switching, not just a single active wallet. (frontend)
- [ ] **Add session expiry warning modal mirroring the mobile app's planned equivalent** — Keep auth UX consistent between mobile and web. (frontend)
- [ ] **Add Albedo wallet connection error handling and retry UI** — `@albedo-link/intent` integration should have clear failure/retry states. (frontend)
- [ ] **Add hardware wallet (Ledger) support evaluation and UI stub** — No hardware wallet path confirmed; scope and document feasibility. (frontend)

## Personalization & Social (5)
- [ ] **Add activity feed UI consuming `GET feed`** — Confirm a personalized activity feed page/widget exists on the frontend. (frontend, graphql)
- [ ] **Add creator suggestions widget consuming `GET suggestions`** — No 'creators you might like' surfaced on the frontend yet. (frontend)
- [ ] **Add block/mute user UI once backend supports it** — Placeholder UI for a future block/mute capability distinct from unfollow. (frontend)
- [ ] **Add in-app rating/feedback prompt for web** — No equivalent to the planned mobile rating prompt exists for web users. (frontend)

## Settings & Preferences (5)
- [ ] **Add notification category mute controls to creator-dashboard/settings** — Confirm granular per-category notification toggles, not just a single on/off. (frontend)
- [ ] **Add data export (GDPR) self-service UI** — Confirm a user-facing UI exists for the backend's data export/account deletion capability referenced in existing issues. (frontend)
- [ ] **Add account deletion confirmation flow** — Confirm a full self-service account deletion UI with safeguards exists. (frontend)
- [ ] **Add language switcher visible outside creator-dashboard settings** — Confirm locale switching is discoverable from the main nav, not buried in dashboard settings. (frontend)

## Notifications (Web) (3)
- [ ] **Add real-time notification badge count in the header** — Confirm unread count updates live via WebSocket, not just on page load. (frontend)

## Telemetry & Experiments (5)
- [ ] **Add experiment results viewer for `lib/experiments`** — Confirm there's a way to review A/B test outcomes without querying PostHog directly. (frontend, telemetry)
- [ ] **Add telemetry reliability layer test coverage audit** — Confirm `lib/telemetry/reliability` retry/non-blocking-dispatch logic has full test coverage. (frontend, telemetry, test)
- [ ] **Add consent-aware telemetry gating (cookie/analytics consent banner)** — Confirm PostHog tracking respects user consent choices, especially for EU users. (frontend, telemetry)
- [ ] **Add telemetry event schema documentation generator** — No auto-generated reference of all tracked event names/payloads from `lib/telemetry/events.ts`. (frontend, telemetry, documentation)

## PWA & Offline (4)
- [ ] **Add install-to-homescreen prompt for supported browsers** — Confirm a custom PWA install prompt exists rather than relying solely on browser defaults. (frontend)
- [ ] **Add offline asset caching strategy audit for marketplace images** — Confirm service worker caching rules are tuned for NFT image-heavy pages. (frontend)

## Accessibility (4)
- [ ] **Add keyboard navigation audit for the NFT card grid** — Confirm grid items are reachable and operable via keyboard alone. (frontend)
- [ ] **Add reduced-motion support for `framer-motion`/`gsap` animations** — Confirm animations respect `prefers-reduced-motion`. (frontend)
- [ ] **Add focus trap audit for all modal/dialog components in `components/ui`** — Confirm every dialog traps and restores focus correctly. (frontend)

## Performance (3)
- [ ] **Add Core Web Vitals monitoring dashboard** — Confirm LCP/CLS/INP are tracked in production via PostHog or a dedicated RUM tool. (frontend, telemetry)
- [ ] **Add server-side data prefetching audit for marketplace and collection pages** — Confirm all server components fetch data server-side rather than waterfalling client fetches. (frontend, Next.js)

## SEO & Metadata (3)
- [ ] **Add structured data (JSON-LD) for collection pages** — Confirm `app/[locale]/collection/[id]/page.tsx` includes JSON-LD like the NFT detail page does. (frontend)
- [ ] **Add Open Graph image generation per NFT for social sharing previews** — Confirm dynamic OG images exist for NFT detail pages shared externally. (frontend)
- [ ] **Add canonical URL handling across locale variants** — Confirm `next-intl` locale routes set correct canonical tags to avoid duplicate-content SEO issues. (frontend)

## Testing (Jest/e2e) (6)
- [ ] **Raise Jest coverage for `lib/stores` beyond current spot checks** — Confirm all Zustand stores (`preferences-store.ts`, marketplace/auth/nft stores) have dedicated unit tests. (frontend, test)
- [ ] **Add visual regression testing for `components/ui` design system** — No confirmed snapshot/visual-diff testing exists for shared UI components. (frontend, test)
- [ ] **Add contract tests between frontend GraphQL queries and backend schema** — Confirm `codegen.ts` output is validated against the live schema in CI to catch drift. (frontend, graphql, test)
- [ ] **Add test coverage for `lib/telemetry/adapters`** — Confirm each analytics adapter (PostHog, etc.) is unit tested in isolation. (frontend, telemetry, test)

## Documentation (3)
- [ ] **Document the `lib/stores` architecture and store-composition conventions** — No single doc explains how `features/*/store` and `lib/stores` relate. (frontend, documentation)
- [ ] **Document the experiments/feature-flag workflow end-to-end** — No doc walks through defining, shipping, and analyzing an experiment via `lib/experiments`. (frontend, documentation)
- [ ] **Expand `i18n-README.md` with a translation-contribution workflow** — Confirm the doc covers how a contributor adds a new locale end-to-end. (frontend, documentation)

## Payments & Checkout UX (8)
- [ ] **Add bulk offer review dashboard for creators with many pending offers** — Confirm creators aren't limited to reviewing offers one NFT at a time. (frontend)
- [ ] **Add payout/withdrawal history screen for creator earnings** — Confirm creators can see a full ledger of royalty/sale payouts. (frontend)

## Component Library & Design System (8)
- [ ] **Set up Storybook (or equivalent) for `components/ui`** — No isolated component catalog exists for design review and reuse. (frontend, documentation)
- [ ] **Document design tokens (color, spacing, typography) as a single source of truth** — Confirm Tailwind config and any duplicated hardcoded values are reconciled. (frontend, documentation)
- [ ] **Audit `ThemeToggle.tsx` dark/light consistency across all pages** — Confirm every page/component respects theme switching, not just core layout. (frontend)
- [ ] **Add command palette (Cmd+K) for power-user navigation** — No quick-navigation/search shortcut exists for frequent users. (frontend)
- [ ] **Add keyboard shortcut reference/help overlay** — No discoverable list of keyboard shortcuts exists. (frontend)
- [ ] **Audit modal/dialog stacking behavior for nested modals** — Confirm opening a modal from within another modal behaves predictably. (frontend)
- [ ] **Add skip-to-content link and landmark role audit** — Confirm accessible page structure for keyboard/screen-reader users to bypass repetitive nav. (frontend)
- [ ] **Audit focus-visible styling consistency across interactive elements** — Confirm focus rings are consistent and visible app-wide, not just on form inputs. (frontend)

## Security & Compliance (4)
- [ ] **Add sanitization audit for user-generated bio/description fields** — Confirm rich text or markdown rendering of user content is XSS-safe. (frontend)
- [ ] **Add cookie consent banner distinct from the telemetry consent gating** — Confirm a visible cookie banner exists for regulatory compliance, not just internal consent flags. (frontend)
- [ ] **Add terms-of-service version acknowledgment tracking** — Confirm users are prompted to re-accept updated terms, with a version record. (frontend)
- [ ] **Add CSRF/cookie security review for auth flows using cookies** — Confirm SameSite/Secure flags and CSRF protections are verified for production. (frontend)

## Price Intelligence & Alerts (8)
- [ ] **Add price history chart for individual NFTs** — Confirm past sale prices are visualized, not just listed as text. (frontend)
- [ ] **Add price-drop alert subscription for favorited NFTs/collections** — No confirmed way for a user to be notified when a saved item's price changes. (frontend)
- [ ] **Add saved-search alerts (new listings matching a saved filter)** — No confirmed notification when new inventory matches a user's saved search. (frontend)
- [ ] **Add 'similar NFTs' recommendation widget on detail pages** — Confirm a recommendation section exists to aid discovery. (frontend, graphql)
- [ ] **Add recently-sold comparables section on NFT detail** — Helps buyers gauge fair pricing against recent comparable sales. (frontend)
- [ ] **Add trending tags/attributes widget on the marketplace home** — No confirmed surfacing of trending traits/tags across the marketplace. (frontend)
- [ ] **Add collection floor-price sparkline in marketplace listing cards** — Compact trend indicator directly on browse cards, not just the collection page. (frontend)

## Offers Management (6)
- [ ] **Add offer expiration countdown display** — Confirm offers show a clear time-remaining indicator. (frontend)
- [ ] **Add offer notification badge on the header for sellers with pending offers** — Confirm pending-offer count is visible without navigating into the dashboard. (frontend)
- [ ] **Add offer history log per NFT (accepted/rejected/expired)** — Confirm a full audit trail of offer activity is visible to the NFT owner. (frontend)
- [ ] **Add minimum-offer-amount validation client-side** — Confirm offers below a sensible threshold are rejected before submission. (frontend)
- [ ] **Add batch-accept UI for creators with multiple compatible offers** — Confirm creators can act on several offers at once where applicable. (frontend)
- [ ] **Add offer withdrawal confirmation dialog** — Confirm withdrawing a pending offer requires explicit confirmation to avoid mis-clicks. (frontend)

## Media & Rich Content Support (7)
- [ ] **Add video NFT playback support on detail and card views** — Confirm the marketplace properly previews/plays video-type NFT media, not just images. (frontend)
- [ ] **Add audio NFT playback support with a persistent mini-player** — Confirm audio NFTs have dedicated player controls. (frontend)
- [ ] **Add 3D/AR model preview support for applicable NFT media types** — Confirm glTF/USDZ or similar 3D asset types render correctly if supported by minting. (frontend)
- [ ] **Add lazy-loaded high-resolution image zoom on NFT detail** — Confirm users can zoom into full-resolution artwork without loading it on initial page render. (frontend)
- [ ] **Add Open Graph video preview tags for video NFTs shared externally** — Confirm social share previews handle non-image media correctly. (frontend)
- [ ] **Add media type badge (image/video/audio/3D) on marketplace cards** — Confirm users can distinguish media type before opening a listing. (frontend)
- [ ] **Add fallback poster frame for video NFTs before playback starts** — Confirm a static preview shows while video loads, avoiding blank cards. (frontend)

## Browser/Cross-cutting Reliability (8)
- [ ] **Add custom 404 and 500 error pages with brand-consistent styling** — Confirm both exist and aren't default Next.js fallbacks. (frontend)
- [ ] **Add multi-tab wallet-state synchronization** — Confirm wallet connection/balance state stays in sync across multiple open tabs. (frontend)
- [ ] **Add WebSocket reconnect handling for real-time features** — Confirm any live-update sockets (notifications, bids) reconnect gracefully after a network blip. (frontend)
- [ ] **Add cross-browser compatibility test pass (Safari, Firefox, mobile browsers)** — Confirm wallet connection and core flows work outside Chromium-based browsers. (frontend, test)
- [ ] **Add print stylesheet for receipts/certificates** — Confirm a clean print layout exists for purchase records. (frontend)
- [ ] **Audit `robots.txt` and manifest/favicon completeness** — Confirm PWA manifest and crawler directives are correctly configured for production. (frontend)
- [ ] **Add graceful fallback when `firebase` services are unreachable** — Confirm Firebase-dependent features degrade without breaking the page. (frontend)

## Developer Experience & Tooling (7)
- [ ] **Evaluate React 18 → 19 upgrade path given `nftopia-admin` already uses React 19** — Confirm cross-app dependency alignment plan. (frontend, documentation)
- [ ] **Modernize ESLint config to flat config format matching `eslint.config.mjs`** — Confirm `eslintrc.json` legacy config isn't duplicating/conflicting with the flat config. (frontend)
- [ ] **Add Storybook or Ladle visual testing pipeline to CI** — Once a component catalog exists, wire visual regression checks into CI. (frontend, docker, test)
- [ ] **Document the `codegen.ts`/GraphQL codegen workflow for contributors** — Confirm a clear doc exists for regenerating types after a schema change. (frontend, graphql, documentation)
- [ ] **Add pre-commit hook for lint/type-check/format** — Confirm contributors get fast local feedback before pushing. (frontend, docker)
- [ ] **Add bundle analyzer report generation to CI artifacts** — Confirm bundle composition is inspectable per PR, not just measured locally. (frontend, docker)
- [ ] **Document environment variable requirements in a single reference** — Confirm all required `.env` keys (Firebase, PostHog, GraphQL endpoint, etc.) are documented in one place. (frontend, documentation)

## Onboarding & Growth (6)
- [ ] **Add guided first-time-user product tour** — Confirm new users get an optional walkthrough of core marketplace features. (frontend)
- [ ] **Add referral program UI (invite link, tracking, rewards display)** — No confirmed referral feature exists on the frontend. (frontend)
- [ ] **Add newsletter/updates signup capture** — No confirmed email capture for platform announcements. (frontend)
- [ ] **Add empty-wallet onboarding CTA guiding first purchase/mint** — Confirm new users with no NFTs get clear next-step guidance, not just an empty page. (frontend)
- [ ] **Add social proof widgets (recent sales ticker, active user count) to homepage** — Confirm the homepage surfaces platform activity to build trust for new visitors. (frontend)
- [ ] **Add creator verification badge tooltip explaining verification criteria** — Confirm verified badges are self-explanatory to visitors unfamiliar with the program. (frontend)

