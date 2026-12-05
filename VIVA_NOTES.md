# ScholarShield Viva Notes

## Phase 0: Audit and setup

### What changed
- Moved the database fully to PostgreSQL: new migration, `DATABASE_URL` and `DIRECT_URL` in `.env` and `.env.example`.
- Stopped tracking `.env` in git.
- Replaced `next lint` (removed in Next.js 16) with the ESLint command line tool.
- Set `turbopack.root` in `next.config.mjs`.
- Corrected the README (JavaScript, Next.js 16, PostgreSQL) and restored its formatting.

### Syllabus units
- **Unit I** (Project Structure, Development Workflow): project setup, git, lint, build, README.
- **Unit IV**: environment variables and database connectivity.

### How it works, in simple words
- **Prisma schema** (`prisma/schema.prisma`) describes the tables. A **migration** is the SQL that creates or changes those tables. SQL differs between databases, so the old SQLite migration could not be used with PostgreSQL.
- **`.env`** holds settings that differ per computer. It is kept out of git. `.env.example` shows which settings are needed, without real values.
- **`DATABASE_URL`** is what the app connects with. **`DIRECT_URL`** is what migrations connect with. They differ only when a connection pooler sits in front of the database.
- **`turbopack.root`** tells the bundler where the project starts, so it ignores lockfiles in parent folders.
- **Lint** reads the code without running it and reports likely mistakes. The rules come from `eslint-config-next`, loaded by `eslint.config.mjs` (the "flat config" format).

### Likely viva questions

**Q1. Why did you move from SQLite to PostgreSQL?**
SQLite is a single file on disk. Serverless hosting does not keep a writable disk between requests, so a database server is needed for cloud deployment.

**Q2. Why were tests failing while the build passed?**
The schema expected a `postgresql://` URL but `.env` had a `file:` URL. The build only generated the Prisma client and did not run a query that needed the database. Tests did run queries.

**Q3. Why must `.env` not be committed?**
It can hold passwords and keys, and git keeps history, so a committed secret stays readable even after the file is removed. Untracking the file does not remove it from older commits.

## Phase 1: Security and bug fixes

### What changed
- `GET` and `PATCH /api/report-scam` need an ADMIN session. Reporter emails are no longer returned.
- The hardcoded admin key and the `adminKey` URL parameter are gone.
- The login page no longer shows demo passwords. Seed passwords come from `.env`.
- Payment detection works clause by clause, and covers rupee demands, UPI IDs and some Hindi written in English letters.
- Dashboard API search and risk filter now work together, ignoring upper/lower case.
- Score caps shown in the UI come from `MAX_CONTRIBUTIONS`.

### Syllabus units
**To confirm.** My reading: Route Handlers, authentication and validation. Please map these to your INT257 unit numbers.

### How it works, in simple words
- **Authentication vs authorization:** `requireAdmin` in `lib/auth.js` reads the session cookie. No valid session gives **401** (who are you?). A valid session with the wrong role gives **403** (you may not do this).
- **`select` in Prisma:** we list the columns to return. A column that is not listed, such as `reporterEmail`, never leaves the database query.
- **Clauses:** the text is split at `. ! ? ;`, new lines, "but", "however", and commas before words like "pay". Each clause is checked alone, so "Do not miss it!" cannot cancel "Pay the fee". Within a clause, a "no" or "not" shortly before the match cancels it.
- **AND of ORs:** each filter is added to a list, and Prisma requires all of them (`AND`). Inside one filter, any option may match (`OR`).
- **Caps:** each analyzer has a maximum. The five maximums add up to 115, so the total is limited to 100.

### Known limits
The payment checks are patterns, not understanding. A demand worded differently can be missed.

### Likely viva questions

**Q1. Why check the role on the server when the UI can hide the button?**
Anyone can call an API directly without using the UI. Only a server check actually protects the data.

**Q2. Why was a hardcoded fallback secret dangerous?**
It was in the source code, so anyone who could read the repository could act as admin. Passing it in the URL also leaves it in server logs and browser history.

**Q3. What was wrong with the search and filter code?**
Both wrote to `where.OR`, so the second assignment replaced the first and the risk filter silently disappeared.

---

## Batch 1: Security

### What changed
- [app/report-scam/page.js](app/report-scam/page.js) now queries only `status: "VERIFIED"` community reports and uses an explicit Prisma `select` that omits `reporterEmail` and `evidenceNotes`.
- Created [lib/mask.js](lib/mask.js) (`maskEmail`, `maskUpiId`, `maskPhone`, `maskTextIdentifiers`, `sanitizeScanReportForViewer`, `sanitizeAnalysisForViewer`, `sanitizeReportListItem`) and applied it on the server in `/report/[id]`, `/dashboard`, `/api/reports`, and `/api/analyze` for non-admin visitors (`rawText` is `null` unless signed in as `ADMIN`).
- [lib/scraper.js](lib/scraper.js) now fails **closed** when `dns.promises.lookup` fails or returns no addresses, and uses Node `http.request`/`https.request` with a custom `lookup` callback pinned to the pre-validated IP address (including after every redirect hop) to prevent DNS rebinding.
- [lib/analyzers/domain-analyzer.js](lib/analyzers/domain-analyzer.js) validates domains with `isValidPublicDomainForRdap` before querying `https://rdap.org/domain/...`.
- [lib/rate-limit.js](lib/rate-limit.js) adds `getClientIp(req)`, ignoring client-supplied `x-forwarded-for` unless `VERCEL=1` or `TRUST_PROXY=true` is configured by the platform.
- [lib/auth.js](lib/auth.js) adds `getSessionUser`, `getServerSessionUser`, and `verifySameOrigin(req)` (checking `Origin`, `Referer`, and `Sec-Fetch-Site`), applied on `PATCH /api/report-scam`, `POST /api/auth/login`, and `POST /api/auth/logout`.
- `POST /api/report-scam` ([app/api/report-scam/route.js](app/api/report-scam/route.js)) now checks `VERIFIED`, `PENDING_REVIEW`, and `REJECTED` before inserting, preventing duplicate spam or re-queuing reviewed domains.
- Added [tests/batch1-security.test.js](tests/batch1-security.test.js) and mocked DNS/transport in `tests/ssrf.test.js`, `tests/analyzers.test.js`, and `tests/samples.test.js` instead of relying on fail-open DNS.

### Syllabus units
- **Unit III** (route handlers), **Unit IV** (authentication, roles, protected routes, database), **Unit VI** (security, testing).

### How it works, in simple words
- **Server-side masking:** React Server Components serialize their props into HTML/flight data sent to the browser. By masking emails (`le***@scam-domain.xyz`), phone numbers (`+91 98xxxxxx10`), and UPI IDs (`co***@okaxis`) and replacing `rawText` with `null` on the server before rendering or returning JSON, ordinary visitors never download private scraped text—only a verified `ADMIN` session receives full values.
- **DNS pinning against rebinding:** Checking DNS once and then calling `fetch(url)` leaves a gap where an attacker's DNS record could switch from a public IP to `127.0.0.1` between the two lookups. Pinning the socket's `lookup` callback to the already-validated IP forces the TCP/TLS connection to hit that exact IP while still verifying the HTTPS certificate for the real hostname.
- **Origin check (CSRF guard):** Browsers send an `Origin` header on cross-site `POST`/`PATCH` requests. Even if a victim's browser automatically attaches their `HttpOnly` session cookie, `verifySameOrigin` rejects requests whose `Origin` (or `Referer`) does not match our own site with HTTP `403`.

### Likely viva questions

**Q1. Why is hiding `rawText` inside the React component not enough without server-side masking?**
Any prop passed from a Server Component (`app/report/[id]/page.js`) to a Client Component (`ReportView`), or returned from `/api/reports`, is sent over the network in the page payload or JSON response. Anyone using DevTools or `curl` could still read it unless we strip and mask it on the server first.

**Q2. Why could you not just replace the URL host with the IP address in `fetch()` to prevent DNS rebinding?**
For `https://` URLs, TLS verifies the certificate against the hostname (SNI). Connecting to `https://93.184.216.34/` causes a certificate hostname mismatch error. Passing a pinned `lookup` callback to `https.request` keeps the real hostname for TLS verification while forcing the socket to connect only to the validated IP.

**Q3. Why is trusting `x-forwarded-for.split(",")[0]` unsafe for rate limiting?**
A client can send any fake `X-Forwarded-For: 1.2.3.4` header on every request to pretend to be a new user and bypass brute-force limits. We only trust platform-overwritten headers (`x-vercel-forwarded-for` on Vercel, or the proxy-appended rightmost hop when `TRUST_PROXY=true`).


---

## Batch 2: Correctness

### What changed
- **Consistent risk levels & filtering:**
  - Updated [components/dashboard-table.js](components/dashboard-table.js) (exported `filterAndSortReports`) and [app/api/reports/route.js](app/api/reports/route.js) to derive and filter verdicts from `riskScore` using `classifyRiskLevel(riskScore)` / score range bounds (`< 25`, `25–49`, `50–74`, `>= 75`) instead of comparing stale stored verdict strings like `"SAFE"`, `"SUSPICIOUS"`, or `"HIGH_RISK"`.
  - Updated [app/report/[id]/page.js](app/report/[id]/page.js) so `generateMetadata` and `formattedReport` derive the risk level from `classifyRiskLevel(report.riskScore)`.
- **Aligned seed data & analyzer shapes:**
  - Updated [prisma/seed.js](prisma/seed.js) so all seeded `ScanReport` records use `classifyRiskLevel(riskScore)` verdicts (`LOWER_RISK`, `MODERATE_RISK`, `CRITICAL_RISK`), valid confidence levels (`SUBSTANTIAL`, `PARTIAL`), and the exact live engine `analyzerResults` structure (`analyzerName`, `rawScore`, `score`, `maxContribution`, `scoreContribution`, `flags`, `evidence`) plus full flag objects with `category` and `status`.
  - Fixed [app/report/[id]/page.js](app/report/[id]/page.js) fallback `defaultAnalyzerResult` to use `MAX_CONTRIBUTIONS.language` (`35`) instead of `10`.
- **Transparent scoring breakdown & floor explanations:**
  - All five analyzers ([domain-analyzer.js](lib/analyzers/domain-analyzer.js), [payment-analyzer.js](lib/analyzers/payment-analyzer.js), [fake-org-analyzer.js](lib/analyzers/fake-org-analyzer.js), [copied-content-analyzer.js](lib/analyzers/copied-content-analyzer.js), [suspicious-language-analyzer.js](lib/analyzers/suspicious-language-analyzer.js)) now return an uncapped `rawScore`, and `domain-analyzer` returns `score: 0` when no domain is supplied.
  - Updated [lib/risk.js](lib/risk.js) to compute `categorySum` and attach `scoreOverride` (`TRUST_CEILING_ZERO`, `CRITICAL_FLOOR_80`, `HIGH_FLOOR_65`) into `metadata`.
  - Updated [components/report-view.js](components/report-view.js) to render `{result?.rawScore ?? result?.score ?? 0} pts` for **Uncapped Raw Flags Sum** and show a **Minimum Score Floor Applied** banner explaining when a floor of `80` or `65` raised the final score above the sum of category caps.
- **Shared dashboard & stats computation:**
  - Created [lib/stats.js](lib/stats.js) (`CATEGORY_LABELS`, `buildDashboardStats`, `getDashboardStats`) so both [app/api/stats/route.js](app/api/stats/route.js) and [app/dashboard/page.js](app/dashboard/page.js) aggregate across all `ScanReport` rows with matching category labels instead of computing `/api/stats` vs `take: 100` separately.
- **Deduplicated brand impersonation & improved bilingual/clause checks:**
  - Removed duplicate `BRAND_DOMAIN_IMPERSONATION` flags in [domain-analyzer.js](lib/analyzers/domain-analyzer.js) (keeps single `BRAND_HIJACKING`) and [fake-org-analyzer.js](lib/analyzers/fake-org-analyzer.js) (keeps single `ORG_DOMAIN_MISMATCH`).
  - Extracted shared `splitIntoClauses` in [lib/analyzers/clauses.js](lib/analyzers/clauses.js). [suspicious-language-analyzer.js](lib/analyzers/suspicious-language-analyzer.js) now evaluates negation and advisory warning phrases (e.g., `"Beware of messages asking you to share your OTP"`) per clause.
  - Updated [payment-analyzer.js](lib/analyzers/payment-analyzer.js) to split by clause, detect UPI handles without the `"UPI:"` prefix when paired with payment context (while ignoring `.tld` emails like `@harvard.edu`, `@gmail.com`, `@chevening.org`), match `"rupaye 499"` word order, and detect Devanagari Hindi and Odia fee demands (plus English, Hindi, and Odia `"no fee"` negations).
- Added [tests/batch2-correctness.test.js](tests/batch2-correctness.test.js) covering all Batch 2 fixes.

### Syllabus units
- **Unit II** (React Client Components, reusable helpers & UI state in `DashboardTable` / `ReportView`), **Unit III** (App Router Server Components, shared server data utilities in `lib/stats.js`, API route handlers in `/api/reports` and `/api/stats`), **Unit IV** (Prisma query filters and seed data consistency), **Unit VI** (Vitest unit & integration testing, NLP/heuristic correctness).

### How it works, in simple words
- **Score as single source of truth:** Instead of trusting old stored text labels (`SAFE`, `SUSPICIOUS`, `HIGH_RISK`), both SQL queries (`/api/reports`) and React table filters (`filterAndSortReports`) map `riskScore` directly to `LOWER_RISK` (`< 25`), `MODERATE_RISK` (`25–49`), `HIGH_RISK` (`50–74`), and `CRITICAL_RISK` (`>= 75`).
- **One shared stats module:** `app/dashboard/page.js` used to take only the latest 100 rows and divide by `totalScans` while `/api/stats` queried all rows with different chart labels. Moving the aggregation into `lib/stats.js` guarantees the page and the JSON endpoint show identical KPIs and chart category names.
- **Minimum score floors:** One severe fraud signal (like an OTP demand `CRITICAL` flag contributing `+35` from Language) can still indicate high danger even if other analyzers found nothing (`categorySum = 35`). Rule B sets a minimum floor of `80` for any `CRITICAL` flag (and Rule C sets `65` for 2+ `HIGH` flags). Showing this `scoreOverride` banner in `ReportView` explains why `35 != 80` transparently.
- **Clause-level checking & UPI suffix matching:** Splitting text into clauses before matching prevents `"Never share your OTP"` from cancelling `"Share your ATM PIN now"`. For UPI IDs like `grant@okaxis`, requiring a payment verb/noun in the same clause AND excluding addresses with standard domain extensions (`.edu`, `.com`, `.org`) avoids false positives on normal contact emails.

### Likely viva questions

**Q1. Why filter `/api/reports` by numeric `riskScore` ranges instead of checking the stored `verdict` string column?**
`classifyRiskLevel(riskScore)` is the single definition of risk tiers (`0–24`, `25–49`, `50–74`, `75–100`). Older database rows or manually inserted records might store legacy verdict strings like `"SAFE"`, `"SUSPICIOUS"`, or `"HIGH_RISK"` for score `92`. Filtering `riskScore` directly handles every historical record consistently without needing a risky batch rewrite first.

**Q2. What bug existed between `/dashboard` KPIs and `/api/stats` when more than 100 scans were in the database?**
`app/dashboard/page.js` used `take: 100` to fetch at most 100 rows, summed those 100 rows' `riskScore` values, and then divided by `totalScans` (`count()` across the whole table, e.g., `120`), shrinking the average score and flagged percentage artificially and using inconsistent chart category names. Extracting `getDashboardStats()` into `lib/stats.js` ensures both read the same full dataset and labels.

**Q3. How do you detect unprefixed UPI handles like `grant@okaxis` without falsely flagging `admissions@harvard.edu` or `help@gmail.com`?**
Normal emails almost always end with a public DNS top-level domain after `@` (like `.edu`, `.com`, `.org`, `.in`), whereas Indian UPI VPAs use bank handle suffixes (`@okaxis`, `@ybl`, `@oksbi`, `@paytm`) with no dot after `@`. We only flag `user@handle` when there is no dot in the handle suffix AND the same clause mentions payment/transfer words (`pay`, `send`, `fee`, `rupees`, etc.).


---

## Batch 3: Scam DNA core

### What changed
- **Prisma schema & PostgreSQL migration (`20261205172729_add_scam_dna`):**
  - Updated [prisma/schema.prisma](prisma/schema.prisma) with three models:
    - `ScamFamily` (`id`, unique `slug`, `title`, `status` defaulting to `"PENDING"` for `PENDING | APPROVED | REJECTED`, `summary`, timestamps, `reports`)
    - `Identifier` (`id`, `type` for `UPI | PHONE | EMAIL | DOMAIN`, normalized `value`, unique `[type, value]`)
    - `ScanIdentifier` join table (`scanReportId`, `identifierId`, `rawMatch`, unique `[scanReportId, identifierId]`)
  - Added `scamFamilyId`, `dnaMatchInfo`, `scamFamily` relation, and `identifiers` relation to `ScanReport`.
- **Identifier extraction & normalization ([lib/dna/extract.js](lib/dna/extract.js)):**
  - Implemented `extractScamIdentifiers`, `extractUpiIds`, `extractIndianPhones` (`normalizeIndianPhone` normalizing valid Indian mobile numbers to `+91XXXXXXXXXX`), `extractEmails`, and `extractDomains` (`normalizeDomain`).
  - Kept UPI handles (`grant@okaxis`) strictly separate from dot-domain email addresses (`admissions@harvard.edu`, `help@gmail.com`).
  - Added `isOfficialOrWhitelistedDomain` (reusing `legit-scholarships.json` and `accredited-orgs.js`) and `isSharedHostDomain` (`SHARED_HOST_DOMAINS`: `gmail.com`, `forms.gle`, `bit.ly`, `sites.google.com`, etc.) so official sites and shared platforms never link unrelated reports by hostname, while full scammer email addresses (`scammer@gmail.com`) still link.
- **Scam DNA clustering, thresholds & family merging ([lib/dna/match.js](lib/dna/match.js)):**
  - Implemented `linkScanReportToScamDna` with `DNA_SIMILARITY_THRESHOLD = 0.5` and minimum length guards (`MIN_SIMILARITY_TOKENS = 15`, `MIN_SIMILARITY_CHARS = 80`) reusing `tokenizeText`, `generateShingles`, and `calculateJaccardSimilarity` from [lib/analyzers/copied-content-analyzer.js](lib/analyzers/copied-content-analyzer.js).
  - Enforces `isSuspiciousForDna` so `LOWER_RISK` / official scans never join a `ScamFamily`.
  - Runs family creation, joining, and multi-family merging inside `prisma.$transaction`, moving all reports into one surviving `ScamFamily` and deleting absorbed empty families when a new report bridges existing families.
- **Non-blocking scan integration & server-side masked report UI:**
  - Updated [lib/engine.js](lib/engine.js) to run `linkScanReportToScamDna` in a `try/catch` after saving the `ScanReport`, ensuring a DNA failure never breaks a scan.
  - Added `maskIdentifierValue` and `sanitizeDnaDataForViewer` to [lib/mask.js](lib/mask.js) and updated [app/report/[id]/page.js](app/report/[id]/page.js) + [components/report-view.js](components/report-view.js) to explain why reports matched (identifier type/masked value and 3-gram similarity percentage) while hiding `REJECTED` clusters and masking all UPI/phone/email values on the server for non-admins.
- Added [tests/batch3-scam-dna.test.js](tests/batch3-scam-dna.test.js) (10 tests verifying extraction, UPI/email separation, anti-false-link guards, 0.5 Jaccard linking, family merging, error resilience, and server-side masking).

### Syllabus units
- **Unit III** (server-side analysis & matching pipeline after scan, dynamic report page data loading), **Unit IV** (PostgreSQL relational database modeling with Prisma many-to-many join table and atomic `$transaction` merges), **Unit VI** (security via server-side PII masking before serialization, Vitest integration testing).

### How it works, in simple words
- **Why normalize identifiers first:** Scammers write the same Indian phone number as `09876543210`, `98765-43210`, or `+91 98765 43210`. `normalizeIndianPhone` converts all of them to `+919876543210` before saving to `Identifier`, so Prisma finds an exact index match immediately.
- **Why full email links but `gmail.com` does not:** Thousands of people use `gmail.com` or `forms.gle`, so linking by those hostnames would falsely connect unrelated listings. By indexing the full email (`scammer@gmail.com`) in `Identifier` (`EMAIL`) and ignoring shared hosts in `extractDomains`, only scans reusing that exact mailbox link.
- **How two families merge like connected components:** If Family A (`R1`, `R2`) and Family B (`R3`, `R4`) exist separately and a new report `R5` shares a UPI ID with `R1` and a phone number with `R3`, `linkScanReportToScamDna` reassigns all `ScanReport` rows from the absorbed family to the surviving family inside one PostgreSQL transaction and removes the empty duplicate family.

### Likely viva questions

**Q1. Why use a join table (`ScanIdentifier`) between `ScanReport` and `Identifier` instead of storing a comma-separated string column on `ScanReport`?**
With a normalized `Identifier` table (`@@unique([type, value])`) and `ScanIdentifier` join table, finding every other report sharing a UPI ID or phone number uses an indexed SQL lookup rather than scanning and parsing JSON/strings on every row in the database, and automatically prevents duplicate `(scanReportId, identifierId)` links.

**Q2. How do you make sure a bug or database hiccup in Scam DNA matching never breaks the scholarship scanner?**
In `lib/engine.js`, the `ScanReport` is persisted first, and `linkScanReportToScamDna(createdReport.id)` runs afterwards wrapped in its own `try/catch`. Even if an identifier lookup or merge throws an error, `runScholarshipAnalysis` logs the error and still returns the completed risk report and `reportId` to the student.

**Q3. How does your extractor avoid confusing `grant@okaxis` with an email address or `admissions@harvard.edu` with a UPI ID?**
Internet email domains always contain at least one dot (`@harvard.edu`, `@gmail.com`), while Indian UPI VPA handles have a dotless PSP suffix (`@okaxis`, `@ybl`, `@oksbi`). `extractUpiIds` uses a negative lookahead forbidding a dot-label after the handle and checks known UPI suffixes or payment words nearby, while `extractEmails` requires a valid dotted domain and skips whitelisted `.edu`/`.gov`/official domains.


---

## Batch 4: Family pages and `/admin`

### What changed
- **Server-side masked family data layer ([lib/dna/family.js](lib/dna/family.js)):**
  - Added `getApprovedFamilyIds`, `getApprovedFamiliesList`, `getPublicApprovedFamilyById`, `getPublicMaskedMemberSummary`, `getAdminFamiliesList`, and `getAdminCommunityReports`.
  - Public helpers enforce `status: "APPROVED"` so `PENDING` and `REJECTED` scam families return `null` (`404` via `notFound()`).
  - All queries use explicit Prisma `select` omitting `rawText`, `rawMatch`, and `reporterEmail`, and mask UPI IDs, phone numbers, emails, and descriptions on the server before reaching client props or JSON responses.
- **Public family pages, nested layout, ISR, `@modal` parallel/intercepting routes & lazy SVG graph:**
  - [app/family/page.js](app/family/page.js): ISR directory (`revalidate = 60`) listing moderator-approved campaigns.
  - [app/family/[id]/layout.js](app/family/[id]/layout.js): Nested layout for `/family/[id]` receiving `{ children, modal }`.
  - [app/family/[id]/page.js](app/family/[id]/page.js) & [app/family/[id]/default.js](app/family/[id]/default.js): ISR cluster page (`generateStaticParams`, `revalidate = 60`) rendering matched identifiers, chronological activity timeline, reported member cards, and `<FamilyGraphLoader>` (`"reported"`, never `"proven scammer"`).
  - [app/family/[id]/@modal/default.js](app/family/[id]/@modal/default.js), [app/family/[id]/@modal/(.)members/[reportId]/page.js](app/family/[id]/@modal/(.)members/[reportId]/page.js), and [app/family/[id]/members/[reportId]/page.js](app/family/[id]/members/[reportId]/page.js): Clicking a member opens `<FamilyModal><MaskedMemberSummary isModal/></FamilyModal>` via client-side interception, while direct navigation or refresh loads the full member summary page cleanly.
  - [components/family-graph.js](components/family-graph.js) & [components/family-graph-loader.js](components/family-graph-loader.js): Responsive SVG connection graph lazy-loaded inside a Client Component with `next/dynamic(..., { ssr: false })`.
- **Admin moderation console & API:**
  - [app/admin/page.js](app/admin/page.js) & [components/admin-console.js](components/admin-console.js): Server-protected moderation dashboard (`getServerSessionUser`, redirects to `/login?next=/admin` when logged out, blocks non-`ADMIN` accounts without querying data) with server-masked Scam DNA Families and Community Reports moderation queues.
  - [app/api/admin/families/route.js](app/api/admin/families/route.js): Admin-protected `GET` (server-masked) and `PATCH` (`verifySameOrigin`, `requireAdmin`, Zod validation, calls `revalidatePath("/family")` and `revalidatePath("/family/[id]")`).
  - [app/api/report-scam/route.js](app/api/report-scam/route.js): Calls `revalidatePath("/report-scam")` and `revalidatePath("/admin")` after `VERIFY`/`REJECT`.
  - [components/navbar.js](components/navbar.js): Added `Campaigns` (`/family`) navigation link and `Admin Moderation` (`/admin`) link in the dropdown menu for signed-in `ADMIN` users.
- Added [tests/batch4-family-admin.test.js](tests/batch4-family-admin.test.js) covering approved-only visibility, `revalidatePath`, server masking, parallel/intercepting modal + direct routes, lazy loading, and `/admin` authorization.

### Syllabus units
- **Unit I** (nested layout in `app/family/[id]/layout.js`, routing under `/family` and `/admin`)
- **Unit II** (ISR with `generateStaticParams`, `export const revalidate = 60`, and on-demand `revalidatePath`)
- **Unit IV** (server-side role checks on `/admin` and `/api/admin/families`, PostgreSQL queries)
- **Unit V** (`next/dynamic` lazy loading for `<FamilyGraph>`, dynamic `generateMetadata`)
- **Unit VI** (parallel `@modal` slot, intercepting route `(.)members/[reportId]`, `default.js`, server-side identifier masking, testing)

### How it works, in simple words
- **ISR + `revalidatePath`:** Public `/family/[id]` pages are statically cached for fast responses (`revalidate = 60`). Because we pre-approve families before listing them and never read user cookies on `/family/[id]`, Next.js can safely cache them. When an admin approves a family in `/admin`, `PATCH /api/admin/families` calls `revalidatePath` so `/family` and `/family/[id]` refresh immediately.
- **Parallel & intercepting `@modal` routes:** Inside `app/family/[id]/layout.js`, `{modal}` renders alongside `{children}`. On normal visits, `@modal/default.js` returns `null`. When clicking a reported listing link (`/family/[id]/members/[reportId]`), Next.js matches `@modal/(.)members/[reportId]/page.js` instead of replacing the cluster view behind it. Refreshing or sharing that exact URL falls through to `app/family/[id]/members/[reportId]/page.js`.
- **Why `next/dynamic(..., { ssr: false })` lives in a Client Component:** Next.js 16 disallows `ssr: false` inside Server Components. Putting `next/dynamic` inside `components/family-graph-loader.js` (`"use client"`) defers the SVG graph bundle while keeping `app/family/[id]/page.js` as a fast Server Component.

### Likely viva questions

**Q1. Why do you still need `default.js` inside `@modal` and `[id]` when using Parallel Routes?**
During client-side (soft) navigation, Next.js preserves the active state of other parallel slots. On a full page refresh (hard navigation), Next.js cannot recover unmatched slot state from memory, so `@modal/default.js` returning `null` prevents a 404 when no modal is open.

**Q2. Why could `/family/[id]` break ISR if its modal intercepted `/report/[id]` instead of `/family/[id]/members/[reportId]`?**
In Next.js 16, all parallel slots at the same route segment level share rendering mode—if one slot reads dynamic `cookies()`, sibling slots cannot stay static/ISR. Keeping `/family/[id]` and `@modal/(.)members/[reportId]` strictly `APPROVED`-only and always server-masked allows clean ISR caching without `cookies()`.

**Q3. How do you protect `/admin` against someone bypassing client UI restrictions?**
Every layer checks the session on the server: `app/admin/page.js` checks `getServerSessionUser()` before fetching any records (redirecting unauthenticated visitors and returning Access Denied for non-admins), while `/api/admin/families` and `/api/report-scam` enforce `verifySameOrigin` and `requireAdmin` on every request.
