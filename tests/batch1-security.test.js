import dns from "dns";
import http from "http";
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import { NextRequest } from "next/server";
import { prisma } from "../lib/prisma";
import { createSession, SESSION_COOKIE_NAME } from "../lib/auth";
import { GET as reportsGET } from "../app/api/reports/route";
import { GET as statsGET } from "../app/api/stats/route";
import { POST as analyzePOST } from "../app/api/analyze/route";
import { POST as reportScamPOST, PATCH as reportScamPATCH } from "../app/api/report-scam/route";
import { POST as loginPOST } from "../app/api/auth/login/route";
import { POST as logoutPOST } from "../app/api/auth/logout/route";
import { validateSafeUrl, scrapeScholarshipPage } from "../lib/scraper";
import { fetchDomainAgeDays } from "../lib/analyzers/domain-analyzer";
import * as rateLimit from "../lib/rate-limit";

// Note: Next.js Server Component pages contain JSX; we test their exported components
// alongside the API routes so we verify actual server props before and after fixes.
import ReportScamPage from "../app/report-scam/page";
import ReportPage from "../app/report/[id]/page";
import DashboardPage from "../app/dashboard/page";

const MARKER = "batch1sec";
const ADMIN_EMAIL = `${MARKER}-admin@test.local`;
const USER_EMAIL = `${MARKER}-user@test.local`;

const SECRET_EMAIL = "leaked.handler@scam-domain.xyz";
const SECRET_PHONE = "+91 9876543210";
const SECRET_UPI = "collector@okaxis";
const SECRET_RAW_TEXT = `Exclusive grant! Send Rs 499 to UPI: ${SECRET_UPI} or call ${SECRET_PHONE} or email ${SECRET_EMAIL}.`;

const VERIFIED_DOMAIN = `${MARKER}-verified.xyz`;
const PENDING_DOMAIN = `${MARKER}-pending.xyz`;
const REJECTED_DOMAIN = `${MARKER}-rejected.xyz`;

let adminToken = "";
let userToken = "";
let testScanId = "";
let mockCookiesMap = new Map();

vi.mock("next/headers", () => ({
    cookies: async () => ({
        get: (name) => {
            const value = mockCookiesMap.get(name);
            return value ? { name, value } : undefined;
        },
    }),
    headers: async () => new Headers(),
}));

async function cleanUp() {
    await prisma.user.deleteMany({ where: { email: { in: [ADMIN_EMAIL, USER_EMAIL] } } });
    await prisma.scanReport.deleteMany({ where: { title: { startsWith: MARKER } } });
    await prisma.communityReport.deleteMany({
        where: { domain: { in: [VERIFIED_DOMAIN, PENDING_DOMAIN, REJECTED_DOMAIN] } },
    });
    await prisma.knownBadDomain.deleteMany({
        where: { domain: { in: [VERIFIED_DOMAIN, PENDING_DOMAIN, REJECTED_DOMAIN] } },
    });
}

function makeReq(path, options = {}, token = null) {
    const headers = new Headers(options.headers || {});
    if (token) {
        headers.set("cookie", `${SESSION_COOKIE_NAME}=${token}`);
    }
    return new NextRequest(`http://localhost:3000${path}`, { ...options, headers });
}

beforeAll(async () => {
    await cleanUp();
    const admin = await prisma.user.create({
        data: { email: ADMIN_EMAIL, name: "Batch1 Admin", passwordHash: "unused", role: "ADMIN" },
    });
    const user = await prisma.user.create({
        data: { email: USER_EMAIL, name: "Batch1 User", passwordHash: "unused", role: "USER" },
    });
    adminToken = (await createSession(admin.id)).token;
    userToken = (await createSession(user.id)).token;

    await prisma.communityReport.createMany({
        data: [
            {
                url: `https://${VERIFIED_DOMAIN}/apply`,
                domain: VERIFIED_DOMAIN,
                orgName: `${MARKER} Verified Scam`,
                scamType: "APPLICATION_FEE",
                description: "Verified scam asking for upfront fee.",
                evidenceNotes: "SECRET_VERIFIED_EVIDENCE_NOTE",
                reporterEmail: "verified.reporter@test.local",
                status: "VERIFIED",
            },
            {
                url: `https://${PENDING_DOMAIN}/apply`,
                domain: PENDING_DOMAIN,
                orgName: `${MARKER} Pending Scam`,
                scamType: "OTHER",
                description: "Unreviewed pending submission.",
                evidenceNotes: "SECRET_PENDING_EVIDENCE_NOTE",
                reporterEmail: "pending.reporter@test.local",
                status: "PENDING_REVIEW",
            },
            {
                url: `https://${REJECTED_DOMAIN}/apply`,
                domain: REJECTED_DOMAIN,
                orgName: `${MARKER} Rejected Report`,
                scamType: "OTHER",
                description: "False report that was rejected.",
                evidenceNotes: "SECRET_REJECTED_EVIDENCE_NOTE",
                reporterEmail: "rejected.reporter@test.local",
                status: "REJECTED",
            },
        ],
    });

    const scan = await prisma.scanReport.create({
        data: {
            url: `https://${VERIFIED_DOMAIN}/grant`,
            domain: VERIFIED_DOMAIN,
            title: `${MARKER} Grant Contact ${SECRET_EMAIL}`,
            targetOrg: `${MARKER} Org`,
            rawText: SECRET_RAW_TEXT,
            riskScore: 85,
            verdict: "CRITICAL_RISK",
            confidence: "SUBSTANTIAL",
            summary: `Contact ${SECRET_EMAIL}, call ${SECRET_PHONE}, pay UPI: ${SECRET_UPI}`,
            topReasons: JSON.stringify([
                `Payment demand to ${SECRET_UPI} via phone ${SECRET_PHONE}`,
                `Free contact email ${SECRET_EMAIL}`,
            ]),
            analyzerResults: JSON.stringify({
                domain: { analyzerName: "Domain Analyzer", score: 25, maxContribution: 25, scoreContribution: 25, flags: [], evidence: [] },
                payment: {
                    analyzerName: "Payment Demand Analyzer",
                    score: 25,
                    maxContribution: 25,
                    scoreContribution: 25,
                    flags: [
                        {
                            id: "UPI_ID_PAYMENT_REQUEST",
                            category: "PAYMENT",
                            severity: "HIGH",
                            status: "SUSPICIOUS",
                            title: "Direct UPI ID",
                            description: `Pay via ${SECRET_UPI} or call ${SECRET_PHONE}`,
                            evidence: `Matched: "${SECRET_UPI}" in "...${SECRET_RAW_TEXT}..."`,
                            scoreContribution: 12,
                        },
                    ],
                    evidence: [`Found UPI: ${SECRET_UPI} and phone ${SECRET_PHONE}`],
                },
                fakeOrg: {
                    analyzerName: "Organization Verification",
                    score: 15,
                    maxContribution: 15,
                    scoreContribution: 15,
                    flags: [
                        {
                            id: "FREE_EMAIL_CONTACT",
                            category: "FAKE_ORG",
                            severity: "MEDIUM",
                            status: "SUSPICIOUS",
                            title: "Unofficial Email",
                            description: `Email ${SECRET_EMAIL} is unverified.`,
                            evidence: `Contact: ${SECRET_EMAIL}`,
                            scoreContribution: 5,
                        },
                    ],
                    evidence: [`Email ${SECRET_EMAIL}`],
                },
                content: { analyzerName: "Copied Content Analyzer", score: 0, maxContribution: 15, scoreContribution: 0, flags: [], evidence: [] },
                language: { analyzerName: "Suspicious Language Analyzer", score: 20, maxContribution: 35, scoreContribution: 20, flags: [], evidence: [] },
            }),
            flags: JSON.stringify([
                {
                    id: "UPI_ID_PAYMENT_REQUEST",
                    category: "PAYMENT",
                    severity: "HIGH",
                    status: "SUSPICIOUS",
                    title: "Direct UPI ID",
                    description: `Pay via ${SECRET_UPI} or call ${SECRET_PHONE}`,
                    evidence: `Matched: "${SECRET_UPI}" in "...${SECRET_RAW_TEXT}..."`,
                    scoreContribution: 12,
                },
                {
                    id: "FREE_EMAIL_CONTACT",
                    category: "FAKE_ORG",
                    severity: "MEDIUM",
                    status: "SUSPICIOUS",
                    title: "Unofficial Email",
                    description: `Email ${SECRET_EMAIL} is unverified.`,
                    evidence: `Contact: ${SECRET_EMAIL}`,
                    scoreContribution: 5,
                },
            ]),
            metadata: JSON.stringify({
                domain: VERIFIED_DOMAIN,
                url: `https://${VERIFIED_DOMAIN}/grant`,
                sslStatus: "AVAILABLE",
                contactEmails: [SECRET_EMAIL],
                textLength: SECRET_RAW_TEXT.length,
            }),
        },
    });
    testScanId = scan.id;
});

afterAll(cleanUp);

afterEach(() => {
    vi.restoreAllMocks();
    mockCookiesMap = new Map();
});

describe("Batch 1.1: Public /report-scam page shows VERIFIED only without reporterEmail or evidenceNotes", () => {
    it("excludes PENDING_REVIEW, REJECTED, reporterEmail, and evidenceNotes", async () => {
        const tree = await ReportScamPage();
        const serialized = JSON.stringify(tree);
        expect(serialized).toContain(VERIFIED_DOMAIN);
        expect(serialized).not.toContain(PENDING_DOMAIN);
        expect(serialized).not.toContain(REJECTED_DOMAIN);
        expect(serialized).not.toContain("verified.reporter@test.local");
        expect(serialized).not.toContain("pending.reporter@test.local");
        expect(serialized).not.toContain("rejected.reporter@test.local");
        expect(serialized).not.toContain("SECRET_VERIFIED_EVIDENCE_NOTE");
    });
});

describe("Batch 1.2: Server-side masking on /dashboard, /report/[id], /api/reports, and /api/stats", () => {
    it("never exposes rawText or full email/phone/UPI on /report/[id] to unauthenticated or USER sessions", async () => {
        for (const token of [null, userToken]) {
            mockCookiesMap = new Map(token ? [[SESSION_COOKIE_NAME, token]] : []);
            const tree = await ReportPage({ params: Promise.resolve({ id: testScanId }) });
            const serialized = JSON.stringify(tree);
            expect(serialized).not.toContain(SECRET_RAW_TEXT);
            expect(serialized).not.toContain(SECRET_EMAIL);
            expect(serialized).not.toContain("9876543210");
            expect(serialized).not.toContain(SECRET_UPI);
        }
    });

    it("allows ADMIN sessions to view full values on /report/[id]", async () => {
        mockCookiesMap = new Map([[SESSION_COOKIE_NAME, adminToken]]);
        const tree = await ReportPage({ params: Promise.resolve({ id: testScanId }) });
        const serialized = JSON.stringify(tree);
        expect(serialized).toContain(SECRET_RAW_TEXT);
        expect(serialized).toContain(SECRET_EMAIL);
        expect(serialized).toContain("9876543210");
        expect(serialized).toContain(SECRET_UPI);
    });

    it("masks identifiers on /dashboard and /api/reports for non-admins, and never leaks rawText", async () => {
        mockCookiesMap = new Map();
        const dashTree = await DashboardPage();
        const dashSerialized = JSON.stringify(dashTree);
        expect(dashSerialized).not.toContain(SECRET_RAW_TEXT);
        expect(dashSerialized).not.toContain(SECRET_EMAIL);
        expect(dashSerialized).not.toContain("9876543210");
        expect(dashSerialized).not.toContain(SECRET_UPI);

        const apiRes = await reportsGET(makeReq(`/api/reports?search=${MARKER}`));
        expect(apiRes.status).toBe(200);
        const apiText = JSON.stringify(await apiRes.json());
        expect(apiText).not.toContain(SECRET_RAW_TEXT);
        expect(apiText).not.toContain(SECRET_EMAIL);
        expect(apiText).not.toContain("9876543210");
        expect(apiText).not.toContain(SECRET_UPI);

        const statsRes = await statsGET(makeReq("/api/stats"));
        expect(statsRes.status).toBe(200);
        const statsText = JSON.stringify(await statsRes.json());
        expect(statsText).not.toContain(SECRET_RAW_TEXT);
        expect(statsText).not.toContain(SECRET_EMAIL);
        expect(statsText).not.toContain("9876543210");
        expect(statsText).not.toContain(SECRET_UPI);

        const analyzeRes = await analyzePOST(
            makeReq("/api/analyze", {
                method: "POST",
                headers: { "content-type": "application/json" },
                body: JSON.stringify({ text: SECRET_RAW_TEXT, targetOrg: MARKER }),
            })
        );
        expect(analyzeRes.status).toBe(200);
        const analyzeText = JSON.stringify(await analyzeRes.json());
        expect(analyzeText).not.toContain(SECRET_RAW_TEXT);
        expect(analyzeText).not.toContain(SECRET_EMAIL);
        expect(analyzeText).not.toContain("9876543210");
        expect(analyzeText).not.toContain(SECRET_UPI);
    });
});

describe("Batch 1.3: SSRF fail-closed DNS and DNS rebinding protection in lib/scraper.js", () => {
    it("fails closed when DNS lookup fails", async () => {
        vi.spyOn(dns.promises, "lookup").mockRejectedValue(Object.assign(new Error("ENOTFOUND"), { code: "ENOTFOUND" }));
        const res = await validateSafeUrl("https://nonexistent-scholarship-domain.example/apply");
        expect(res.safe).toBe(false);
    });

    it("prevents DNS rebinding by connecting directly to the validated IP without a second DNS lookup", async () => {
        // Start a local HTTP test server; we'll point DNS lookup to 93.184.216.34 on call 1
        // and 127.0.0.1 on call 2, and inspect what lookup returns / what address http.request uses.
        const lookupSpy = vi
            .spyOn(dns.promises, "lookup")
            .mockResolvedValueOnce([{ address: "93.184.216.34", family: 4 }])
            .mockResolvedValueOnce([{ address: "127.0.0.1", family: 4 }]);

        let usedLookupAddress = null;
        vi.spyOn(http, "request").mockImplementation((urlOrOpts, optsOrCb, maybeCb) => {
            const opts = typeof optsOrCb === "function" ? urlOrOpts : optsOrCb;
            const cb = typeof optsOrCb === "function" ? optsOrCb : maybeCb;
            if (typeof opts.lookup === "function") {
                opts.lookup("rebinding.example", { all: false }, (_err, addr) => {
                    usedLookupAddress = addr;
                });
            }
            const EventEmitter = require("events");
            const req = new EventEmitter();
            req.end = () => {
                const res = new EventEmitter();
                res.statusCode = 200;
                res.statusMessage = "OK";
                res.headers = { "content-type": "text/html" };
                cb(res);
                res.emit("data", Buffer.from("<html><title>Test</title><body>Hello scholarship</body></html>"));
                res.emit("end");
            };
            req.destroy = () => {};
            req.setTimeout = () => {};
            return req;
        });

        const scraped = await scrapeScholarshipPage("http://rebinding.example/apply");
        expect(lookupSpy).toHaveBeenCalledTimes(1);
        expect(usedLookupAddress).toBe("93.184.216.34");
        expect(scraped.visibleText).toContain("Hello scholarship");
    });

    it("re-validates and blocks redirect targets that resolve to private IPs", async () => {
        vi.spyOn(dns.promises, "lookup")
            .mockResolvedValueOnce([{ address: "93.184.216.34", family: 4 }])
            .mockResolvedValueOnce([{ address: "127.0.0.1", family: 4 }]);

        vi.spyOn(http, "request").mockImplementation((_urlOrOpts, optsOrCb, maybeCb) => {
            const cb = typeof optsOrCb === "function" ? optsOrCb : maybeCb;
            const EventEmitter = require("events");
            const req = new EventEmitter();
            req.end = () => {
                const res = new EventEmitter();
                res.statusCode = 302;
                res.statusMessage = "Found";
                res.headers = { location: "http://internal-redirect.example/admin" };
                res.resume = () => {};
                cb(res);
                res.emit("end");
            };
            req.destroy = () => {};
            req.setTimeout = () => {};
            return req;
        });

        const scraped = await scrapeScholarshipPage("http://public-hop.example/start");
        expect(scraped.fetchError).toMatch(/SSRF|private|reserved/i);
    });
});

describe("Batch 1.4: Domain validation before rdap.org lookup", () => {
    it("never calls rdap.org for IPs, local/internal hostnames, or invalid domains", async () => {
        const fetchSpy = vi.spyOn(globalThis, "fetch");
        for (const bad of ["localhost", "127.0.0.1", "169.254.169.254", "db.internal", "app.local", "bad domain.com"]) {
            const age = await fetchDomainAgeDays(bad);
            expect(age).toBeNull();
        }
        expect(fetchSpy).not.toHaveBeenCalled();
    });
});

describe("Batch 1.5: Rate limiting cannot be spoofed via x-forwarded-for", () => {
    beforeEach(() => {
        rateLimit.clearRateLimits();
    });
    afterAll(() => {
        rateLimit.clearRateLimits();
    });
    it("ignores client x-forwarded-for outside trusted proxy and trusts platform header when configured", async () => {
        expect(typeof rateLimit.getClientIp).toBe("function");

        const origVercel = process.env.VERCEL;
        const origTrust = process.env.TRUST_PROXY;
        try {
            delete process.env.VERCEL;
            delete process.env.TRUST_PROXY;
            const spoofedReq = makeReq("/api/auth/login", {
                headers: { "x-forwarded-for": "1.2.3.4" },
            });
            expect(rateLimit.getClientIp(spoofedReq)).not.toBe("1.2.3.4");

            process.env.VERCEL = "1";
            const vercelReq = makeReq("/api/auth/login", {
                headers: {
                    "x-forwarded-for": "1.2.3.4, 198.51.100.44",
                    "x-vercel-forwarded-for": "198.51.100.44",
                },
            });
            expect(rateLimit.getClientIp(vercelReq)).toBe("198.51.100.44");
        }
        finally {
            if (origVercel === undefined) delete process.env.VERCEL;
            else process.env.VERCEL = origVercel;
            if (origTrust === undefined) delete process.env.TRUST_PROXY;
            else process.env.TRUST_PROXY = origTrust;
        }
    });

    it("blocks the 6th login attempt even when x-forwarded-for changes each request", async () => {
        let saw429 = false;
        for (let i = 1; i <= 6; i++) {
            const req = makeReq("/api/auth/login", {
                method: "POST",
                headers: { "x-forwarded-for": `203.0.113.${i}`, "content-type": "application/json" },
                body: JSON.stringify({ email: "nobody@test.local", password: "wrongpassword" }),
            });
            const res = await loginPOST(req);
            if (res.status === 429) {
                saw429 = true;
            }
        }
        expect(saw429).toBe(true);
    });
});

describe("Batch 1.6: Origin check on cookie-authenticated state-changing routes", () => {
    it("rejects cross-origin and null Origin on PATCH /api/report-scam and POST /api/auth/logout", async () => {
        const report = await prisma.communityReport.findFirst({ where: { domain: PENDING_DOMAIN } });

        for (const badOrigin of ["https://evil.example", "null"]) {
            const patchRes = await reportScamPATCH(
                makeReq(
                    "/api/report-scam",
                    {
                        method: "PATCH",
                        headers: { origin: badOrigin, "content-type": "application/json" },
                        body: JSON.stringify({ reportId: report.id, action: "VERIFY" }),
                    },
                    adminToken
                )
            );
            expect(patchRes.status).toBe(403);

            const logoutRes = await logoutPOST(
                makeReq("/api/auth/logout", { method: "POST", headers: { origin: badOrigin } }, userToken)
            );
            expect(logoutRes.status).toBe(403);
        }

        // Session must still remain active after blocked cross-origin logout attempt
        const activeSession = await prisma.session.findUnique({ where: { token: userToken } });
        expect(activeSession).not.toBeNull();

        // Same-origin requests succeed
        const sameOriginLogout = await logoutPOST(
            makeReq("/api/auth/logout", { method: "POST", headers: { origin: "http://localhost:3000" } }, userToken)
        );
        expect(sameOriginLogout.status).toBe(200);
        // Recreate userToken so other tests or cleanups are unaffected
        userToken = (await createSession(activeSession.userId)).token;
    });
});

describe("Batch 1.7: Duplicate community reports handle VERIFIED and REJECTED", () => {
    it("does not create a new PENDING_REVIEW row when domain is already VERIFIED or REJECTED", async () => {
        const beforeVerifiedCount = await prisma.communityReport.count({ where: { domain: VERIFIED_DOMAIN } });
        const verifiedRes = await reportScamPOST(
            makeReq("/api/report-scam", {
                method: "POST",
                headers: { "content-type": "application/json" },
                body: JSON.stringify({
                    url: `https://${VERIFIED_DOMAIN}/duplicate`,
                    scamType: "APPLICATION_FEE",
                    description: "Trying to submit an already verified scam domain again.",
                }),
            })
        );
        expect(verifiedRes.status).toBe(200);
        const verifiedBody = await verifiedRes.json();
        expect(verifiedBody.duplicate).toBe(true);
        expect(verifiedBody.status).toBe("VERIFIED");
        expect(await prisma.communityReport.count({ where: { domain: VERIFIED_DOMAIN } })).toBe(beforeVerifiedCount);

        const beforeRejectedCount = await prisma.communityReport.count({ where: { domain: REJECTED_DOMAIN } });
        const rejectedRes = await reportScamPOST(
            makeReq("/api/report-scam", {
                method: "POST",
                headers: { "content-type": "application/json" },
                body: JSON.stringify({
                    url: `https://${REJECTED_DOMAIN}/duplicate`,
                    scamType: "OTHER",
                    description: "Trying to re-queue a previously rejected domain report.",
                }),
            })
        );
        expect(rejectedRes.status).toBe(200);
        const rejectedBody = await rejectedRes.json();
        expect(rejectedBody.duplicate).toBe(true);
        expect(rejectedBody.status).toBe("REJECTED");
        expect(await prisma.communityReport.count({ where: { domain: REJECTED_DOMAIN } })).toBe(beforeRejectedCount);
    });
});
