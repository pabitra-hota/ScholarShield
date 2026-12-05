# ScholarShield 🛡️
### Automated Scholarship Scam Detection & Scam DNA Portal
*INT257 (Modern Web Application Development) • Next.js 16, React 19, JavaScript, Prisma (SQLite locally / PostgreSQL on Vercel), Tailwind CSS, Recharts, Vitest*

- **Live Demo (Vercel):** https://scholarshield-five.vercel.app
- **Repository:** https://github.com/pabitra-hota/ScholarShield

---

## 1. Project Overview

ScholarShield is a full-stack web application built to help students and evaluators spot scholarship advance-fee fraud, brand impersonation, and phishing campaigns.

Users paste a scholarship website URL and/or announcement text. ScholarShield runs SSRF-protected HTML extraction, evaluates the content across **5 heuristic analyzers**, computes a **0–100 Risk Score** (`LOWER_RISK`, `MODERATE_RISK`, `HIGH_RISK`, `CRITICAL_RISK`), and automatically links related high-risk scans (`riskScore >= 25`) into masked **Scam DNA Families** so students can see *"who else has this scammer targeted?"* without exposing raw scan text or unmasked PII.

### Core Architecture Flow

```mermaid
flowchart TD
    User["Student / Evaluator"] -->|Input URL and/or Text| UI["Scholarship Checker (app/page.js)"]
    UI -->|POST /api/analyze| Engine["Analysis Coordinator (lib/engine.js)"]

    subgraph DataCollection ["Safe Data Collection (SSRF-Protected)"]
        Engine --> Scraper["Cheerio Scraper (lib/scraper.js)"]
        Scraper -->|DNS Resolution + CIDR Guard| SSRF{"Is Private / Loopback IP?"}
        SSRF -->|Yes| Block["Block Request (SSRF Prevention)"]
        SSRF -->|No| Fetch["Fetch HTML (8s timeout, 2MB cap)"]
        Fetch --> Cheerio["Extract Text, Links, Meta & Emails"]
    end

    subgraph ModularAnalyzers ["5 Independent Scam Analyzers"]
        Cheerio --> DA["1. Domain Analyzer (Cap: 25)"]
        Cheerio --> PA["2. Payment Demand Analyzer (Cap: 25)"]
        Cheerio --> FOA["3. Fake Org Analyzer (Cap: 15)"]
        Cheerio --> CCA["4. Copied Content Analyzer (Cap: 15)"]
        Cheerio --> SLA["5. Suspicious Language Analyzer (Cap: 35)"]
    end

    DA --> Aggregator["Risk Aggregator (lib/risk.js)"]
    PA --> Aggregator
    FOA --> Aggregator
    CCA --> Aggregator
    SLA --> Aggregator

    Aggregator --> CompositeScore["Final Risk Score (0-100) & Verdict"]
    CompositeScore --> DB[("SQLite (prisma/dev.db) / PostgreSQL (Vercel)")]
    CompositeScore -->|riskScore >= 25| DNA["Scam DNA Clustering (lib/scam-dna-db.js)"]
    DNA --> DB

    DB --> ReportPage["Report Detail Page (/report/[id])"]
    DB --> FamilyPages["Scam DNA Families (/family & /family/[familyId])"]
    DB --> Dashboard["Analytics Dashboard (/dashboard)"]

    CommunityUser["Community Submission"] -->|POST /api/report-scam| CommunityReport["Community Reports (PENDING_REVIEW)"]
    KnownBad["KnownBadDomain Blacklist"] -.->|Feeds Domain Checks| DA
```

---

## 2. Tech Stack & Engineering Decisions

| Component | Technology | Architecture Rationale |
| :--- | :--- | :--- |
| **Framework** | **Next.js 16 (App Router, Turbopack)** | Server Components by default, ISR (`revalidate = 60`), `generateStaticParams`, `generateMetadata`, Server Actions, and parallel + intercepting modal routes (`@modal/(..)report/[id]`). |
| **Language** | **JavaScript (ES Modules)** | Plain, readable code across analyzers, DB queries, and API handlers (`jsconfig.json`). |
| **Database & ORM** | **Prisma 6 + SQLite (Local) / PostgreSQL (Vercel)** | Local zero-setup `prisma/dev.db` with versioned SQLite migrations for coursework/viva, and Vercel PostgreSQL compatibility in production. |
| **Authentication** | **Custom `scrypt` + `HttpOnly` Sessions** | Supports both **Log In** (`/api/auth/login`) and **Sign Up** (`/api/auth/register`) with `crypto.scrypt` salted password hashes and DB-backed session cookies. |
| **Styling & Theme** | **Tailwind CSS + `next-themes`** | Responsive light/dark UI with accessible components. |
| **Data Visualization** | **Recharts + Custom SVG Graph** | Dashboard analytics charts via Recharts and lazy-loaded (`next/dynamic`) Scam DNA SVG connection graph. |
| **Scraping & SSRF Guard** | **Cheerio + Native Fetch + DNS Lookup** | Extracts page text, metadata, forms, and emails while blocking loopback/private IPs and limiting payload size/timeout. |
| **Validation & Testing** | **Zod + Vitest** | Runtime schema validation on all API inputs & Server Actions, plus **7 Vitest suites (83 tests)**. |

---

## 3. Quick Start & Setup Instructions

ScholarShield runs locally from a clean clone using SQLite (`prisma/dev.db`).

### Prerequisites
- Node.js 20.11+ (tested on Node 22)
- npm 9+

### 1. Clone & Install Dependencies
```bash
git clone https://github.com/pabitra-hota/ScholarShield.git
cd ScholarShield
npm install
```

### 2. Configure Environment Variables
```bash
cp .env.example .env
```
Set a 12+ character password for each `SEED_*_PASSWORD` variable in `.env` (the seed script stops if any is missing or shorter than 12 characters):
```env
DATABASE_URL="file:./dev.db"
NEXT_PUBLIC_APP_URL="http://localhost:3000"
SEED_ADMIN_PASSWORD="..."
SEED_AUDITOR_PASSWORD="..."
SEED_STUDENT_PASSWORD="..."
```

### 3. Apply Migrations, Seed & Backfill Scam DNA
```bash
npx prisma migrate deploy
npm run seed
npm run backfill:dna
```
> **Warning:** `npm run seed` clears existing scans, community reports, users, and sessions before inserting demo data.

### 4. Verify with Tests, Lint & Build
```bash
npm test
npm run lint
npm run build
```

### 5. Start Development Server
```bash
npm run dev
```
Open [http://localhost:3000](http://localhost:3000) in your browser.

---

## 4. App Routes & API Endpoints

### Pages (App Router)
- `/` — Scholarship Checker (`app/page.js`)
- `/dashboard` — Scan analytics, Recharts visualizations & searchable history (`app/dashboard/page.js`)
- `/family` — Scam DNA clustered families directory with ISR `revalidate = 60` (`app/family/page.js`)
- `/family/[familyId]` — Family detail page with masked identifiers, timeline, lazy-loaded SVG graph (`next/dynamic`), WhatsApp share, `"I got this too"` Server Action + `useOptimistic`, `generateStaticParams`, and `generateMetadata`
- `/family/@modal/(..)report/[id]` — Parallel + intercepting modal preview when opening a member report from a family page (`app/family/layout.js` + `default.js`)
- `/report/[id]` — Full scan breakdown & Scam DNA match card (`app/report/[id]/page.js`)
- `/report-scam` — Community suspicious URL submission form & recent feed (`app/report-scam/page.js`)
- `/learn` — Scam prevention guide, FAQ & accredited directory (`app/learn/page.js`)
- `/login` — **Log In** & **Sign Up** portal (`/login?mode=signup`)

### API Routes (`app/api/`) & Server Action
- `POST /api/analyze` — Scrape (if URL provided), run all 5 analyzers, store `ScanReport`, and link Scam DNA (`app/api/analyze/route.js`)
- `GET /api/reports` — Search & filter scans (`search` and `verdict` combined with `AND`)
- `GET /api/stats` — Aggregate scan counts, verdict breakdown & category stats
- `POST /api/report-scam` & `GET /api/report-scam` — Submit `PENDING_REVIEW` community reports (deduplicates pending domains; `GET` never returns `reporterEmail`)
- `GET /api/family/[familyId]` — Masked Scam DNA family JSON endpoint
- `POST /api/auth/register` — Create a new `USER` account and open an `HttpOnly` session cookie
- `POST /api/auth/login` — Authenticate an existing account and set session cookie
- `POST /api/auth/logout` — Delete active session and clear cookie
- `GET /api/auth/me` — Check current signed-in user session
- `incrementMeTooAction` (`app/family/[familyId]/actions.js`) — Zod-validated Server Action for `"I got this too"` with `revalidatePath`

---

## 5. The 5 Modular Scam Analyzers & Risk Scoring

Each analyzer under `lib/analyzers/` produces bounded findings and score contributions, combined additively by `aggregateRisk` in `lib/risk.js` (capped per analyzer, total capped to `0–100`):

| Analyzer | Module | Cap | Primary Signals |
| :--- | :--- | ---: | :--- |
| **Domain** | `domain-analyzer.js` | 25 | Levenshtein typosquatting ($\le 2$) against 25+ accredited domains, brand hijacking, risky TLDs (`.xyz`, `.top`, `.click`, etc.), RDAP domain age (`< 90` / `< 180` days), `KnownBadDomain` blacklist |
| **Payment** | `payment-analyzer.js` | 25 | Application/processing fee demands, Rs/₹ amounts, UPI IDs, Hinglish demands (`499 rupaye jama karein`), wire/crypto/gift cards, WhatsApp/Telegram routing, with clause-scoped negation filtering |
| **Fake Organization** | `fake-org-analyzer.js` | 15 | Free webmail contacts (`@gmail.com`, `@yahoo.com`, etc.), fabricated grant boards, accredited org vs domain mismatch, missing physical address/phone |
| **Copied Content** | `copied-content-analyzer.js` | 15 | 3-gram word shingling & Jaccard similarity $J(A,B)$ against official scholarship corpus |
| **Suspicious Language** | `suspicious-language-analyzer.js` | 35 | Urgency countdowns, guaranteed approval claims, OTP/PIN/Aadhaar/SSN/passport requests, excessive caps/punctuation |

### Post-Aggregation Rules & Verdicts (`lib/risk.js`, `lib/types.js`)
1. **Trusted official domain:** Official whitelisted domain with no suspicious findings forces score `0`.
2. **Critical override:** Any `CRITICAL` finding ensures score $\ge 80$.
3. **High-severity combination:** Two or more `HIGH` findings ensure score $\ge 65$.

| Score Range | Verdict |
| :--- | :--- |
| `0–24` | `LOWER_RISK` |
| `25–49` | `MODERATE_RISK` |
| `50–74` | `HIGH_RISK` |
| `75–100` | `CRITICAL_RISK` |

---

## 6. SSRF Protection & Safe Scraping (`lib/scraper.js`)

1. Allows only `http:` and `https:` URLs.
2. Blocks `localhost`, `*.local`, `*.internal`, `*.arpa`, IPv6 `::1`, and private/link-local CIDR blocks (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `0.0.0.0/8`).
3. Performs DNS lookup before fetching to guard against DNS rebinding.
4. Enforces an 8-second `AbortController` timeout and 2MB response cap before parsing HTML with Cheerio.

---

## 7. Scam DNA & Database Schema (`prisma/schema.prisma`)

ScholarShield's **Scam DNA** (`lib/scam-dna.js` & `lib/scam-dna-db.js`) links recurring campaigns across submissions:
- **Identifier extraction:** Extracts UPI IDs, normalized `+91`/10-digit phone numbers, emails, and non-whitelisted domains from the full combined text before the 5,000-character `ScanReport.rawText` truncation. Whitelisted official scholarship domains and emails on those domains are ignored.
- **Family linking & merging:** Scans with `riskScore >= 25` join or form a `ScamFamily` (minimum 2 distinct scans) when sharing an identifier or reaching 3-gram Jaccard text similarity $\ge 0.5$ against the latest 500 eligible scans. Identical re-submissions (`contentHash`) do not inflate member counts, and scans connecting two existing families merge them inside `prisma.$transaction`.
- **Privacy & disclaimers:** Phone numbers, UPI IDs, and emails are masked everywhere on `/family`, `/family/[familyId]`, the SVG graph, WhatsApp share text, `/api/family/[familyId]`, and the modal (e.g., `98xxxxxx21`). Raw scan text is never exposed on family pages, and every family displays *"Automated match, not verified"*.
- **"I got this too" limitation:** Repeat clicks are limited with an `HttpOnly` browser cookie (`scholarshield_metoo`) in a Zod-validated Server Action; **this cookie check is not abuse-proof** because a user can clear cookies, use incognito mode, or switch browsers to vote again.

```prisma
// Database: SQLite (prisma/dev.db)
datasource db {
  provider = "sqlite"
  url      = env("DATABASE_URL")
}

model ScanReport {
  id              String       @id @default(cuid())
  url             String?
  domain          String?
  title           String?
  targetOrg       String?
  rawText         String
  riskScore       Int
  verdict         String
  confidence      String
  summary         String
  topReasons      String
  analyzerResults String
  flags           String
  metadata        String?
  familyId        String?
  family          ScamFamily?  @relation(fields: [familyId], references: [id], onDelete: SetNull)
  familyReason    String?
  contentHash     String?
  identifiers     Identifier[]
  createdAt       DateTime     @default(now())
  updatedAt       DateTime     @updatedAt
}

model CommunityReport {
  id            String   @id @default(cuid())
  url           String
  domain        String
  orgName       String?
  scamType      String
  description   String
  evidenceNotes String?
  reporterEmail String?
  status        String   @default("PENDING_REVIEW")
  createdAt     DateTime @default(now())
}

model KnownBadDomain {
  id            String   @id @default(cuid())
  domain        String   @unique
  reason        String
  source        String
  reportedCount Int      @default(1)
  createdAt     DateTime @default(now())
  updatedAt     DateTime @updatedAt
}

model LegitScholarship {
  id             String   @id @default(cuid())
  name           String
  slug           String   @unique
  officialDomain String
  organization   String
  country        String
  coverage       String
  officialUrl    String
  description    String
  verified       Boolean  @default(true)
  createdAt      DateTime @default(now())
}

model User {
  id           String    @id @default(cuid())
  email        String    @unique
  name         String?
  passwordHash String
  role         String    @default("USER")
  createdAt    DateTime  @default(now())
  updatedAt    DateTime  @updatedAt
  sessions     Session[]
}

model Session {
  id        String   @id @default(cuid())
  token     String   @unique
  userId    String
  user      User     @relation(fields: [userId], references: [id], onDelete: Cascade)
  expiresAt DateTime
  createdAt DateTime @default(now())
}

model ScamFamily {
  id          String       @id @default(cuid())
  title       String
  links       String       @default("[]")
  meTooCount  Int          @default(0)
  scans       ScanReport[]
  identifiers Identifier[]
  createdAt   DateTime     @default(now())
  updatedAt   DateTime     @updatedAt
}

model Identifier {
  id           String      @id @default(cuid())
  type         String
  value        String
  maskedValue  String
  scanReportId String
  scanReport   ScanReport  @relation(fields: [scanReportId], references: [id], onDelete: Cascade)
  familyId     String?
  family       ScamFamily? @relation(fields: [familyId], references: [id], onDelete: SetNull)
  createdAt    DateTime    @default(now())

  @@unique([scanReportId, type, value])
}
```

---

## 8. Team Roles

* **🧠 Pabitra — Backend, Scam Detection Engine & API Engineer:** 5 analyzers (`lib/analyzers/`), scoring & orchestrator (`lib/engine.js`, `lib/risk.js`, `lib/types.js`), SSRF scraper (`lib/scraper.js`), Scam DNA engine (`lib/scam-dna.js`, `lib/scam-dna-db.js`), Prisma schema (`prisma/schema.prisma`, `lib/prisma.js`), auth & rate limiting (`lib/auth.js`, `lib/rate-limit.js`), all 9 API routes (`app/api/`), and `incrementMeTooAction` (`app/family/[familyId]/actions.js`).
* **🎨 Soumi — Frontend, App Router UI/UX & Interactive Components:** Global shell & boundaries (`app/layout.js`, `globals.css`, `loading.js`, `error.js`, `not-found.js`), core pages (`/`, `/dashboard`, `/learn`, `/login`, `/report-scam`, `/report/[id]`), Scam DNA pages + `@modal` parallel/intercepting route (`app/family/**`), and interactive UI components (`components/`).
* **⚙️ Argo — DevOps, Database Setup, Datasets & QA Testing:** Next.js 16 & toolchain config (`next.config.mjs`, Tailwind, ESLint, Vitest), SQLite migrations, seed & backfill scripts (`prisma/seed.js`, `prisma/backfill-scam-dna.js`), accredited/sample datasets (`lib/data/`), **7 Vitest suites / 83 tests** (`tests/`), docs, and QA reports (`qa-report/`).

---

## 9. Viva & Academic Presentation Guide

1. **Home Checker (`/`):** Submit a safe listing (*"Chevening is the UK Government's global scholarship programme. The application process is free and there is no application fee."*) -> **Lower Risk**. Then submit two scams sharing a UPI ID (e.g. `demo-grant@okaxis`) with different URLs/org names -> **Critical Risk** + linked Scam DNA card.
2. **Scam DNA (`/family` & `/family/[familyId]`):** Inspect masked identifiers (`98xxxxxx21`), timeline, lazy-loaded SVG graph, WhatsApp share preview, `"I got this too"` optimistic counter, and click a member scan to open the intercepting modal (`/family` -> `/report/[id]`).
3. **Dashboard (`/dashboard`), Report Scam (`/report-scam`) & Auth (`/login`):** Filter dashboard reports, submit a suspicious URL (`PENDING_REVIEW`, `reporterEmail` never exposed via `GET /api/report-scam`), and demonstrate creating a new account under **Sign Up** (`/login?mode=signup`) or logging in with seeded accounts (`admin@scholarshield.org`, `auditor@scholarshield.org`, `student@scholarshield.org` using `SEED_*_PASSWORD` values in `.env`).

---

## 10. Limitations & Future Scope

### Current Limitations
1. **JavaScript-Rendered SPAs:** Cheerio fetches static HTML without running client-side JavaScript; client-only portals may require manual text pasting.
2. **Public RDAP Limits:** Free `rdap.org` lookups can be rate-limited or offline; domain age falls back neutrally (`DOMAIN_AGE_UNAVAILABLE`) when unavailable.
3. **Rule-Based & English/Hinglish Patterns:** Heuristics target English listings plus common Hinglish payment phrases (`499 rupaye jama karein`).
4. **Cookie-Based "I got this too" Limit:** Prevented per browser via an `HttpOnly` cookie, which is not abuse-proof across cleared cookies or incognito sessions.

### Future Scope
- Browser extension for inline scholarship portal checks.
- Multilingual classifier support beyond English/Hinglish.
- Institutional DNS TXT / webhook verification for university financial aid offices.

---

## 11. License

Built for INT257 coursework (**MIT License**).
