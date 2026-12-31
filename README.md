<p align="center"><img src="docs/banner.svg" alt="Yellow punched card for ScholarShield: finds the scam in a scholarship offer" width="640"></p>

<p align="center">
  <a href="https://scholarshield-five.vercel.app">Live demo</a> |
  <a href="#run-it-locally">Run it locally</a> |
  <a href="docs/DETAILS.md">Technical details</a> |
  <a href="LICENSE">MIT license</a>
</p>

Fake scholarships ask students for a "processing fee" and disappear. ScholarShield reads a scholarship link or message, gives it a risk score from 0 to 100 and shows the reasons. If two scams share a phone number, UPI ID, email or domain, it links them into one family so you can see who else was targeted.

![ScholarShield home page](docs/preview.png)

## Try it

Paste this into the checker on the live demo:

```text
Congratulations! You won a Rs 50,000 scholarship. Pay Rs 499 to release it. UPI: demo-grant@okaxis. Last date: today.
```

It scores 65, high risk, because it asks for money and gives a UPI ID.

## How the score works

Five checks run on every submission. Each one can add points up to its cap, and the total stops at 100.

| Check | Looks for | Cap |
|---|---|---:|
| Domain | Misspelled copies of official sites, new domains, risky endings such as `.xyz` | 25 |
| Payment | Fees, UPI IDs, gift cards, crypto, and Hinglish demands such as "499 rupaye jama karein" | 25 |
| Organization | Free email addresses, invented boards, a name that doesn't match its domain | 15 |
| Copied content | Text lifted from real scholarship pages | 15 |
| Language | Countdowns, guaranteed approval, requests for OTP or Aadhaar | 35 |

A score of 25 to 49 is moderate risk, 50 to 74 is high and 75 or more is critical.

## Scam DNA

Scans that score 25 or more are compared with each other. A shared identifier, or text that is at least 50% similar, puts them in the same family. Phone numbers, UPI IDs and emails are masked on every family page. Each family carries the label "Automated match, not verified".

## Run it locally

You need Node.js 20.11 or newer.

```bash
git clone https://github.com/pabitra-hota/ScholarShield.git
cd ScholarShield
npm install
cp .env.example .env
```

Set the three `SEED_*_PASSWORD` values in `.env` (12 characters or more), then:

```bash
npx prisma migrate deploy
npm run seed
npm run backfill:dna
npm run dev
```

Open http://localhost:3000. `npm run seed` deletes existing scans, reports and users before it adds demo data. `npm test` runs the Vitest suites.

## How it is built

Next.js 16 (App Router), React 19 and plain JavaScript, with Prisma on SQLite, Tailwind CSS, Recharts and Zod. The page fetcher blocks private and local addresses, stops after 8 seconds and reads at most 2 MB. Routes, schema and scoring rules are in [docs/DETAILS.md](docs/DETAILS.md).

## Limits

- The score is an automated first check. Confirm any offer with your college or the official website.
- Pages that need JavaScript to load can't be read from the link. Paste their text instead.
- The rules cover English and some Hinglish.

## Team

Built for INT257 (Modern Web Application Development) at Lovely Professional University.

- [Pabitra Ranjan Hota](https://github.com/pabitra-hota): detection engine, API, Scam DNA, database schema
- [Soumi Maiti](https://github.com/Soumimaiti2006): interface, pages, components
- [Argho Ghosh](https://github.com/ankur-argho): project setup, datasets, seed scripts, testing

## License

[MIT](LICENSE)
