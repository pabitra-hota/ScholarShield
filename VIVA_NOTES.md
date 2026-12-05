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
