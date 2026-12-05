# ScholarShield Viva Notes

## Phase 0: Audit and setup

### What changed
- Moved the database fully to PostgreSQL: new migration, `DATABASE_URL` and `DIRECT_URL` in `.env` and `.env.example`.
- Stopped tracking `.env` in git.
- Replaced `next lint` (removed in Next.js 16) with the ESLint command line tool.
- Set `turbopack.root` in `next.config.mjs`.
- Corrected the README (JavaScript, Next.js 16, PostgreSQL) and restored its formatting.

### Syllabus unit
Project setup and tooling. **To confirm:** which INT257 unit this belongs to.

### How it works, in simple words
- **Prisma schema** (`prisma/schema.prisma`) describes the tables. A **migration** is the SQL that creates or changes those tables. SQL differs between databases, so the old SQLite migration could not be used with PostgreSQL.
- **`.env`** holds settings that differ per computer. It is kept out of git. `.env.example` shows which settings are needed, without real values.
- **`DATABASE_URL`** is what the app connects with. **`DIRECT_URL`** is what migrations connect with. They differ only when a connection pooler sits in front of the database.
- **`turbopack.root`** tells the bundler where the project starts, so it ignores lockfiles in parent folders.
- **Lint** reads the code without running it and reports likely mistakes. `ESLINT_USE_FLAT_CONFIG=false` tells ESLint 9 to read the older `.eslintrc.json` file. This is temporary, because ESLint 10 removes that format.

### Likely viva questions

**Q1. Why did you move from SQLite to PostgreSQL?**
SQLite is a single file on disk. Serverless hosting does not keep a writable disk between requests, so a database server is needed for cloud deployment.

**Q2. Why were tests failing while the build passed?**
The schema expected a `postgresql://` URL but `.env` had a `file:` URL. The build only generated the Prisma client and did not run a query that needed the database. Tests did run queries.

**Q3. Why must `.env` not be committed?**
It can hold passwords and keys, and git keeps history, so a committed secret stays readable even after the file is removed. Untracking the file does not remove it from older commits.
