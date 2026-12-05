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
