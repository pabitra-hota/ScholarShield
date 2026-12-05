# ScholarShield 🛡️
### Automated Scholarship Scam Detection & Verification Portal
*University Continuous Assessment Project • Next.js 16, JavaScript, Prisma (SQLite), Tailwind CSS, Vitest*

---

## 1. Project Overview

ScholarShield is a full-stack, modular web application engineered to protect students and applicants from scholarship advance-fee fraud, brand impersonation, and phishing scams. 

Applicants paste a scholarship website URL and/or its text announcement. ScholarShield runs safe, SSRF-protected data collection, passes the content through **5 modular scam analyzers**, and computes a composite **0–100 Risk Score** categorized into **Lower Risk (0–24)**, **Moderate Risk (25–49)**, **High Risk (50–74)**, or **Critical Risk (75–100)** with evidence-backed diagnostic explanations and an actionable safety checklist.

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
        Cheerio --> DA["1. Domain Analyzer (Weight: 25%)"]
        Cheerio --> PA["2. Payment Demand Analyzer (Weight: 25%)"]
        Cheerio --> FOA["3. Fake Org Analyzer (Weight: 15%)"]
        Cheerio --> CCA["4. Copied Content Analyzer (Weight: 15%)"]
        Cheerio --> SLA["5. Suspicious Language Analyzer (Weight: 20%)"]
    end
    
    DA --> Aggregator["Risk Aggregator (lib/risk.js)"]
    PA --> Aggregator
    FOA --> Aggregator
    CCA --> Aggregator
    SLA --> Aggregator
    
    Aggregator --> Override{"Critical Safety Overrides"}
    Override -->|Upfront Fee / Crypto / Spoofing| HighRiskLock["Force High Risk (Score >= 75)"]
    Override -->|Standard Weighted Sum| CompositeScore["Final Risk Score (0-100) & Verdict"]
    
    HighRiskLock --> DB[("SQLite Database (prisma/dev.db)")]
    CompositeScore --> DB
    
    DB --> ReportPage["Detailed Report Page (/report/[id])"]
    DB --> Dashboard["Analytics Dashboard (/dashboard)"]
    
    CommunityUser["Community Submission"] -->|POST /report-scam| CommunityReport["Community Blacklist Feed"]
    CommunityReport -.->|Feeds Known Bad Domains| DA
```

---

## 2. Tech Stack & Engineering Decisions

| Component | Technology | Architecture Rationale |
| :--- | :--- | :--- |
| **Framework** | **Next.js 16 (App Router)** | Strict React Server Components (RSC) by default for zero client bundle bloat; Client Components used only for interactive charts, form states, and theme toggling. |
| **Language** | **JavaScript (ES modules)** | Plain, readable code across analyzers, database queries, and API route handlers. Request bodies are validated at runtime with Zod. |
| **Database & ORM** | **Prisma ORM with SQLite** | Local zero-setup `prisma/dev.db` file with versioned SQLite migrations. |
| **Styling & Theme** | **Tailwind CSS + next-themes** | Accessible modern design system, responsive layouts, accessible semantic HTML, and Dark/Light mode toggle. |
| **Data Visualization**| **Recharts** | Real-time SVG charts for risk distribution (Donut), top fraud categories (Bar), and scan history trends (Area). |
| **Data Extraction** | **Cheerio + Native Fetch** | Fast HTML parsing without spinning heavy headless browsers, accompanied by custom SSRF guardrails. |
| **Validation** | **Zod** | End-to-end schema validation on incoming scan payloads and community scam reports. |
| **Testing** | **Vitest** | Fast unit test suite covering all 5 analyzers, edge cases, and SSRF security checks. |
| **APIs** | **Free Public Endpoints Only** | No paid API keys or external subscriptions required. Uses free public RDAP protocol for domain age lookups with offline fallbacks. |

---

## 3. Quick Start & Setup Instructions

ScholarShield runs locally from a clean clone using SQLite (`prisma/dev.db`).

### Prerequisites
- Node.js 20.11 or newer (tested on Node 22)
- npm 9+

### 1. Clone & Install Dependencies
```bash
git clone <repository-url>
cd scholarshield
npm install
```

### 2. Configure Environment Variables
```bash
cp .env.example .env
```
Choose a password (12+ characters) for each `SEED_*_PASSWORD` line; the seed stops without them.
```env
DATABASE_URL="file:./dev.db"
NEXT_PUBLIC_APP_URL="http://localhost:3000"
```

### 3. Run Database Migrations, Seed & Backfill Scam DNA
```bash
npx prisma migrate deploy
npm run seed
npm run backfill:dna
```
> **Warning:** `npm run seed` deletes existing scans, reports, users and sessions before inserting demo data.
>
> **What this does:**
> - Applies the SQLite schema migrations to `prisma/dev.db`.
> - Seeds 25 verified legitimate world-renowned scholarships (Fulbright, Chevening, DAAD, MEXT, Erasmus Mundus, etc.).
> - Seeds 15 known malicious look-alike domains and scam tropes.
> - Seeds initial community reports and representative scan reports, and links matching scans into Scam DNA families via `npm run backfill:dna`.

### 4. Run Unit Test Suite
```bash
npm test
```
Runs the Vitest test suite verifying every analyzer, similarity algorithms, Levenshtein distance, SSRF guards, Scam DNA linking/masking, and acceptance criteria.

### 5. Start Development Server
```bash
npm run dev
```
Open [http://localhost:3000](http://localhost:3000) in your browser.

---

## 4. The 5 Modular Scam Analyzers: Logic & Mechanics

Each analyzer is implemented in an isolated module under `lib/analyzers/` returning `{ score, weight, flags, evidence, details }`.

### 1. Domain Analyzer (`lib/analyzers/domain-analyzer.js`) — Cap: 25 points
- **Typosquatting Detection:** Implements standard dynamic programming **Levenshtein Distance** against all 25 verified official domains:
  $$\text{dist}(s_1, s_2) \le 2 \implies \text{Flagged as Typosquatting Look-alike}$$
  *(e.g., detecting `chevening.com` vs `chevening.org`, or `daab.de` vs `daad.de`)*.
- **Brand Hijacking:** Flags domains embedding protected brands (e.g., `fulbright`, `chevening`, `daad`, `mext`, `erasmus`) when hosted on unofficial root domains (e.g., `fulbright-grants.xyz`).
- **High-Risk TLD Verification:** Identifies throwaway TLDs statistically associated with disposable phishing campaigns (`.xyz`, `.top`, `.click`, `.loan`, `.work`, `.icu`, `.buzz`, `.cam`, etc.).
- **Structural Heuristics:** Flags excessive domain hyphenation (3 or more hyphens, informational) and deep subdomain chains (4 or more labels).
- **Public RDAP Age Lookup:** Queries free public RDAP (`https://rdap.org/domain/{domain}`) to identify domains registered less than 90 days ago (+10) or less than 180 days ago (+5).
- **Community Blacklist Integration:** Cross-references submitted URLs against the `KnownBadDomain` table.

### 2. Payment Demand Analyzer (`lib/analyzers/payment-analyzer.js`) — Cap: 25 points
*The Golden Rule of Scholarships: "Scholarships give you money; they never ask you for money."*
- **Application & Handling Fees:** Flags fee solicitation terms (`application fee`, `processing charge`, `registration fee`, `dossier fee`, `evaluation fee`).
- **Direct Demands:** Flags a rupee amount needed to activate an award, a UPI ID in the announcement, and common Hindi-in-English-letters demands (`499 rupaye jama karein`).
- **Exoneration Context Filter:** Checks one clause at a time and ignores negated phrases (e.g., *"no application fee"*, *"completely free of charge"*, *"never asks for payment"*), preventing false positives on legitimate listings.
- **Refundable Deposit Scam Trope:** Detects requests for *"refundable security guarantee"*, *"attendance deposit"*, or *"bond"*.
- **Untraceable Wire Transmitters:** Flags Western Union, MoneyGram, and Ria transfer demands.
- **Cryptocurrency Demands:** Identifies Bitcoin, USDT, Ethereum, Tron TRC-20, and hex wallet addresses (`0x...`).
- **Gift Card Demands:** Flags retail vouchers (Amazon, Apple iTunes, Steam, Google Play, Razer Gold).
- **Off-Platform Chat Routing:** Flags instructions to conduct payment negotiations via WhatsApp or Telegram.

### 3. Fake Organization Analyzer (`lib/analyzers/fake-org-analyzer.js`) — Cap: 15 points
- **Free Webmail Contact Alert:** Flags official scholarship contacts utilizing commercial free email providers (`@gmail.com`, `@yahoo.com`, `@hotmail.com`, `@outlook.com`, `@proton.me`). Legitimate granting authorities operate on dedicated `.gov`, `.edu`, or institutional domains.
- **Fabricated Authority Heuristics:** Catches grandiose fictitious bureaus (*"International Scholarship Disbursal Commission"*, *"World Education Grant Office"*, *"Central Youth Allocation Board"*).
- **Registry Cross-Referencing:** If an applicant claims association with a recognized entity (e.g. *Fulbright Foreign Student Program*), the analyzer checks whether the host domain matches the accredited registry.
- **Physical Address & Telephone Detection:** Verifies the presence of verifiable street identifiers, postal codes, and headquarters contact details.

### 4. Copied Content Analyzer (`lib/analyzers/copied-content-analyzer.js`) — Cap: 15 points
- **3-Gram Word Shingling:** Tokenizes text into lowercase n-gram tuples after stripping common English stop words.
- **Jaccard Similarity Index:**
  $$J(A, B) = \frac{|A \cap B|}{|A \cup B|}$$
  Compares the scanned listing's shingle set $A$ against the corpus shingle sets $B$ of the 25 verified legitimate scholarships.
- **Plagiarism vs. Authenticity Rule** (applies when $J(A, B) \ge 0.25$):
  - On the **official domain**: authentic text confirmed (0 points).
  - On **another domain**: +8 points (MEDIUM), or +12 points (HIGH) when $J(A, B) > 0.40$.

### 5. Suspicious Language Analyzer (`lib/analyzers/suspicious-language-analyzer.js`) — Cap: 35 points
- **High-Pressure Artificial Urgency:** Detects countdown manipulation (*"apply within 24 hours"*, *"deadline expires tonight"*, *"only 3 spots left"*).
- **Unrealistic Guarantees:** Detects *"100% guaranteed approval"*, *"everyone wins"*, *"no GPA required"*, and *"no essay needed"*.
- **Sensitive PII & Financial Solicitations:** Flags phishing for banking login passwords, ATM PINs, OTP codes, card CVVs, Social Security Numbers (SSN), Aadhaar numbers, and passport scans.
- **Spam Formatting Heuristics:** Calculates uppercase shout-word ratios and excessive exclamation clusters (*"!!!"*).

---

## 5. Risk Aggregator & Safety Overrides

The **Risk Aggregator (`lib/risk.js`)** limits each analyzer to its cap and **adds** the results. It is not a weighted average.

| Analyzer | Cap |
| :--- | ---: |
| Domain | 25 |
| Payment | 25 |
| Organization | 15 |
| Content | 15 |
| Language | 35 |
| **Sum of caps** | **115** |

The caps live in `MAX_CONTRIBUTIONS`. Because they add up to more than 100, the final score is limited to the range 0–100.

### Rules applied after adding
1. **Trusted official domain:** if the domain is verified as official and there are no suspicious findings, the score is 0.
2. **Critical finding:** otherwise, if any finding is CRITICAL, the score is at least 80.
3. **Two or more HIGH findings:** otherwise, the score is at least 65.

### Risk levels
| Score | Level |
| :--- | :--- |
| 0–24 | `LOWER_RISK` |
| 25–49 | `MODERATE_RISK` |
| 50–74 | `HIGH_RISK` |
| 75–100 | `CRITICAL_RISK` |

---

## 6. SSRF Protection & Safe Web Scraping

ScholarShield implements multi-layer SSRF (Server-Side Request Forgery) protection in `lib/scraper.js`:
1. **Protocol Restriction:** Only `http:` and `https:` schemes are permitted.
2. **Localhost & Reserved Hostname Blocking:** Rejects `localhost`, `*.local`, `*.internal`, `*.arpa`, and IPv6 `::1`.
3. **Private IP Range Validation:** Blocks loopback and private IPv4/IPv6 CIDR subnets:
   - `127.0.0.0/8` (Loopback)
   - `10.0.0.0/8` (Private Class A)
   - `172.16.0.0/12` (Private Class B)
   - `192.168.0.0/16` (Private Class C)
   - `169.254.0.0/16` (Link-Local)
   - `0.0.0.0/8`
4. **DNS Rebinding Prevention:** Performs an asynchronous DNS lookup before connecting to ensure the resolved IP does not route to internal infrastructure.
5. **Payload Limiter & Timeout:** Maximum 2MB stream size cap and an 8-second `AbortController` timeout to prevent Denial-of-Service attacks.

---

## 7. Scam DNA & Database Models (Prisma & SQLite)

ScholarShield's **Scam DNA** feature (`lib/scam-dna.js` and `lib/scam-dna-db.js`) answers *"who else has this scammer targeted?"*:
- **Identifier extraction:** Extracts UPI IDs, normalized phone numbers (`+91` and spacing), emails, and non-whitelisted domains from the full combined text before the 5,000-character database cut. Official/whitelisted scholarship domains and emails are ignored.
- **Family linking & merging:** Scans with `riskScore >= 25` link into a `ScamFamily` (minimum 2 distinct scans) if they share an identifier or reach 3-gram Jaccard text similarity `>= 0.5` against the latest 500 eligible scans. Identical re-submissions (`contentHash`) do not inflate counts, and scans bridging two families merge them inside `prisma.$transaction`.
- **Privacy & disclaimers:** Phone numbers, UPI IDs, and emails are masked everywhere on `/family`, `/family/[familyId]`, the SVG connection graph, WhatsApp share text, `/api/family/[familyId]`, and the intercepting modal (e.g., `98xxxxxx21`), raw scan text is never exposed on family pages, and every family is labeled *"Automated match, not verified"*.
- **"I got this too" limitation:** Repeat clicks are limited using an `HttpOnly` browser cookie (`scholarshield_metoo`) in a Zod-validated Server Action; **this cookie check is not abuse-proof** because a user can clear cookies, use incognito mode, or switch browsers to vote again.

```prisma
// Scan Results
model ScanReport {
  id              String   @id @default(cuid())
  url             String?
  domain          String?
  title           String?
  targetOrg       String?
  rawText         String
  riskScore       Int
  verdict         String   // SAFE | SUSPICIOUS | HIGH_RISK
  confidence      String   // LOW | MEDIUM | HIGH
  summary         String
  topReasons      String   // JSON string array
  analyzerResults String   // JSON serialized breakdown
  flags           String   // JSON serialized array
  metadata        String?  // JSON: SSL, age, emails
  createdAt       DateTime @default(now())
}

// Community Submissions
model CommunityReport {
  id             String   @id @default(cuid())
  url            String
  domain         String
  orgName        String?
  scamType       String
  description    String
  evidenceNotes  String?
  reporterEmail  String?
  status         String   @default("VERIFIED")
  createdAt      DateTime @default(now())
}

// Malicious Domains Blacklist
model KnownBadDomain {
  id             String   @id @default(cuid())
  domain         String   @unique
  reason         String
  source         String
  reportedCount  Int      @default(1)
  createdAt      DateTime @default(now())
}

// Verified Global Scholarships Directory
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
}
```

---

## 8. Viva & Academic Presentation Guide

### Step 1: Home page (`/`)
Show the two inputs (website URL and pasted text) and the five analyzer cards with their caps.

### Step 2: Scan a genuine scholarship
Paste: *"Chevening is the UK Government's global scholarship programme. The application process is free and there is no application fee."* Click the analyze button. Expect a **Lower Risk** result.

### Step 3: Scan an advance-fee scam
Paste: *"Guaranteed $15,000 grant! Only 5 spots left. Pay the $75 processing fee by Western Union today."* Expect a **Critical Risk** result. Open the Payment and Language cards to show the matched text.

### Step 4: Dashboard (`/dashboard`)
Show the charts, then search and filter the scan table.

### Step 5: Community reporting (`/report-scam`) and Learn (`/learn`)
Submit a suspicious URL. It is stored as `PENDING_REVIEW` and is **not** blacklisted until verified.

### Accounts
`npm run seed` creates `admin@scholarshield.org`, `auditor@scholarshield.org` and `student@scholarshield.org`. Their passwords are the `SEED_*_PASSWORD` values in your `.env`.

---

## 9. Limitations & Future Scope

### Current Limitations
1. **JavaScript-Rendered Content (SPAs):** Fast Cheerio-based scraping extracts raw HTML without executing client-side client JavaScript frameworks. Single Page Applications (SPAs) rendering all text client-side may return limited visible text unless pasted manually.
2. **Dynamic RDAP Rate Limits:** Free public RDAP endpoints (`rdap.org`) apply IP rate limiting; in restricted network environments, domain age gracefully falls back to neutral scores.
3. **Multilingual Content:** Current regex and n-gram shingling models are optimized for English-language scholarship listings.

### Future Scope & Roadmap
- **Browser Extension:** A lightweight Chrome/Firefox extension that automatically checks scholarship application portals and injects a real-time safety badge.
- **Transformer NLP Classifier:** Fine-tuning a lightweight BERT/RoBERTa model on student fraud corpora for nuanced tone classification.
- **Multilingual Expansion:** Expanding heuristics and stop-word dictionaries to Spanish, French, German, and Arabic international scholarship drives.
- **Institution Webhook Verification:** Enabling university financial aid offices to claim and officially verify their scholarship listings via DNS TXT records.

---

## 10. License & Credits

Built for University Continuous Assessment coursework. 
- **License:** MIT License.
- **Author:** ScholarShield Academic Team.

