import dns from "dns";
import http from "http";
import https from "https";
import { EventEmitter } from "events";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import { prisma } from "../lib/prisma";
import { createSession, SESSION_COOKIE_NAME } from "../lib/auth";
import { extractScamIdentifiers, normalizeIndianPhone, normalizeDomain } from "../lib/dna/extract";
import { linkScanReportToScamDna, DNA_SIMILARITY_THRESHOLD } from "../lib/dna/match";
import { runScholarshipAnalysis } from "../lib/engine";
import ReportPage from "../app/report/[id]/page";

const MARKER = "batch3dna";
const createdReportIds = [];
const createdFamilyIds = [];
const createdUserIds = [];
let mockAdminCookieValue = undefined;

vi.mock("next/headers", () => ({
    cookies: async () => ({
        get: (name) => (name === SESSION_COOKIE_NAME && mockAdminCookieValue ? { value: mockAdminCookieValue } : undefined),
    }),
    headers: async () => new Headers(),
}));

async function trackReport(data) {
    const row = await prisma.scanReport.create({ data });
    createdReportIds.push(row.id);
    return row;
}

async function cleanUpCreatedRows() {
    const trackedReports = await prisma.scanReport.findMany({
        where: {
            OR: [
                { id: { in: createdReportIds } },
                { title: { startsWith: MARKER } },
            ],
        },
        select: {
            id: true,
            scamFamilyId: true,
            identifiers: { select: { identifierId: true } },
        },
    });

    const reportIdsToDelete = trackedReports.map((r) => r.id);
    const candidateFamilyIds = Array.from(
        new Set([
            ...createdFamilyIds,
            ...trackedReports.map((r) => r.scamFamilyId).filter(Boolean),
        ])
    );
    const candidateIdentifierIds = Array.from(
        new Set(trackedReports.flatMap((r) => r.identifiers.map((x) => x.identifierId)))
    );

    if (reportIdsToDelete.length > 0) {
        await prisma.scanReport.deleteMany({
            where: { id: { in: reportIdsToDelete } },
        });
    }
    if (candidateFamilyIds.length > 0) {
        await prisma.scamFamily.deleteMany({
            where: {
                id: { in: candidateFamilyIds },
                reports: { none: {} },
            },
        });
    }
    if (candidateIdentifierIds.length > 0) {
        await prisma.identifier.deleteMany({
            where: {
                id: { in: candidateIdentifierIds },
                reports: { none: {} },
            },
        });
    }
    if (createdUserIds.length > 0) {
        await prisma.user.deleteMany({
            where: { id: { in: createdUserIds } },
        });
    }
}

beforeAll(async () => {
    await cleanUpCreatedRows();
});

afterAll(async () => {
    await cleanUpCreatedRows();
});

beforeEach(() => {
    mockAdminCookieValue = undefined;
    vi.spyOn(dns.promises, "lookup").mockResolvedValue([{ address: "93.184.216.34", family: 4 }]);
    const mockTransport = () => {
        const req = new EventEmitter();
        req.setTimeout = () => {};
        req.destroy = () => {};
        req.end = () => {
            process.nextTick(() => req.emit("error", new Error("Mocked offline HTTP in Batch 3 test")));
        };
        return req;
    };
    vi.spyOn(http, "request").mockImplementation(mockTransport);
    vi.spyOn(https, "request").mockImplementation(mockTransport);
    vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error("Mocked offline RDAP in Batch 3 test"));
});

afterEach(() => {
    mockAdminCookieValue = undefined;
    vi.restoreAllMocks();
});

describe("Batch 3.1: Identifier extraction & normalization (lib/dna/extract.js)", () => {
    it("extracts and normalizes UPI IDs separately from normal emails", () => {
        const extracted = extractScamIdentifiers({
            text: "Pay processing fee Rs 499 to Grant.Award@OKAXIS or contact helpdesk@fake-portal.xyz and admissions@harvard.edu",
            url: "https://www.Fake-Portal.XYZ/apply",
        });

        const upis = extracted.filter((i) => i.type === "UPI").map((i) => i.value);
        const emails = extracted.filter((i) => i.type === "EMAIL").map((i) => i.value);
        const domains = extracted.filter((i) => i.type === "DOMAIN").map((i) => i.value);

        expect(upis).toEqual(["grant.award@okaxis"]);
        expect(emails).toContain("helpdesk@fake-portal.xyz");
        expect(emails).not.toContain("grant.award@okaxis");
        // Official .edu contact should be excluded
        expect(emails).not.toContain("admissions@harvard.edu");
        expect(domains).toEqual(["fake-portal.xyz"]);
    });

    it("normalizes Indian phone numbers across formats to +91XXXXXXXXXX", () => {
        expect(normalizeIndianPhone("+91 98765 43210")).toBe("+919876543210");
        expect(normalizeIndianPhone("09876543210")).toBe("+919876543210");
        expect(normalizeIndianPhone("98765-43210")).toBe("+919876543210");
        expect(normalizeIndianPhone("+1 555 123 4567")).toBeNull();

        const extracted = extractScamIdentifiers({
            text: "WhatsApp 09876543210 or https://wa.me/919123456789. Award is Rs 50000 in 2025.",
        });
        const phones = extracted.filter((i) => i.type === "PHONE").map((i) => i.value);
        expect(phones).toContain("+919876543210");
        expect(phones).toContain("+919123456789");
        expect(phones).toHaveLength(2);
    });

    it("ignores official domains and shared hosts (gmail.com, forms.gle, bit.ly, sites.google.com) while preserving full emails", () => {
        expect(normalizeDomain("https://www.Chevening.ORG/apply")).toBe("chevening.org");
        const extracted = extractScamIdentifiers({
            url: "https://forms.gle/scamForm123",
            text: "Apply via https://bit.ly/fake1 or https://sites.google.com/view/grant or email coordinator99@gmail.com. Also see https://fulbrightonline.org and info@chevening.org.",
        });

        const typesAndValues = extracted.map((i) => `${i.type}:${i.value}`);
        expect(typesAndValues).toContain("EMAIL:coordinator99@gmail.com");
        expect(typesAndValues).not.toContain("DOMAIN:gmail.com");
        expect(typesAndValues).not.toContain("DOMAIN:forms.gle");
        expect(typesAndValues).not.toContain("DOMAIN:bit.ly");
        expect(typesAndValues).not.toContain("DOMAIN:sites.google.com");
        expect(typesAndValues).not.toContain("DOMAIN:fulbrightonline.org");
        expect(typesAndValues).not.toContain("EMAIL:info@chevening.org");
    });
});

describe("Batch 3.2: Scam DNA matching, family creation, anti-false-link guards & merges", () => {
    it("exports DNA_SIMILARITY_THRESHOLD = 0.5", () => {
        expect(DNA_SIMILARITY_THRESHOLD).toBe(0.5);
    });

    it("links two suspicious scans sharing the same UPI ID under different orgs and domains into a PENDING family", async () => {
        const res1 = await runScholarshipAnalysis({
            url: "https://merit-award-one.xyz/apply",
            targetOrg: "Alpha Youth Trust",
            text: "You are selected for Alpha Merit Scholarship. Pay Rs 499 document verification fee via UPI: grantdesk99@okaxis before midnight.",
        });
        createdReportIds.push(res1.reportId);

        const res2 = await runScholarshipAnalysis({
            url: "https://apex-fellowship-two.top/claim",
            targetOrg: "Apex Education Council",
            text: "Congratulations from Apex Education Council! Activate your scholarship disbursement now by paying Rs 499 processing fee to grantdesk99@okaxis today.",
        });
        createdReportIds.push(res2.reportId);

        const [r1, r2] = await Promise.all([
            prisma.scanReport.findUnique({ where: { id: res1.reportId }, include: { scamFamily: true } }),
            prisma.scanReport.findUnique({ where: { id: res2.reportId }, include: { scamFamily: true } }),
        ]);

        expect(r1?.scamFamilyId).toBeTruthy();
        expect(r2?.scamFamilyId).toBe(r1?.scamFamilyId);
        expect(r2?.scamFamily?.status).toBe("PENDING");
        createdFamilyIds.push(r1.scamFamilyId);

        // Ensure both linked reports explain why they matched AND mask identifiers for non-admin visitors
        const publicTree1 = await ReportPage({ params: Promise.resolve({ id: res1.reportId }) });
        const publicHtml1 = renderToStaticMarkup(publicTree1);
        expect(publicHtml1).toContain("Scam DNA");
        expect(publicHtml1).toContain("gr***@okaxis");
        expect(publicHtml1).not.toContain("grantdesk99@okaxis");

        const publicTree = await ReportPage({ params: Promise.resolve({ id: res2.reportId }) });
        const publicHtml = renderToStaticMarkup(publicTree);
        expect(publicHtml).toContain("Scam DNA");
        expect(publicHtml).toContain("gr***@okaxis");
        expect(publicHtml).not.toContain("grantdesk99@okaxis");

        // Admin user can see full unmasked identifier
        const adminUser = await prisma.user.create({
            data: {
                email: `${MARKER}-admin-${Date.now()}@scholarshield.org`,
                name: "DNA Admin",
                passwordHash: "hash",
                role: "ADMIN",
            },
        });
        createdUserIds.push(adminUser.id);
        const sessionObj = await createSession(adminUser.id);
        mockAdminCookieValue = sessionObj.token;
        const adminTree = await ReportPage({ params: Promise.resolve({ id: res2.reportId }) });
        const adminHtml = renderToStaticMarkup(adminTree);
        expect(adminHtml).toContain("grantdesk99@okaxis");
    });

    it("does NOT link two genuine scholarships (LOWER_RISK) even if text is long or shares official domains", async () => {
        const res1 = await runScholarshipAnalysis({
            url: "https://foreign.fulbrightonline.org/program-a",
            targetOrg: "Fulbright Commission",
            text: "The Fulbright Foreign Student Program enables graduate students, young professionals and artists from abroad to study and conduct research in the United States without any fee.",
        });
        createdReportIds.push(res1.reportId);

        const res2 = await runScholarshipAnalysis({
            url: "https://foreign.fulbrightonline.org/program-b",
            targetOrg: "Fulbright Commission",
            text: "The Fulbright Foreign Student Program enables graduate students, young professionals and artists from abroad to study and conduct research in the United States. Zero fees required.",
        });
        createdReportIds.push(res2.reportId);

        const [r1, r2] = await Promise.all([
            prisma.scanReport.findUnique({ where: { id: res1.reportId } }),
            prisma.scanReport.findUnique({ where: { id: res2.reportId } }),
        ]);

        expect(r1?.riskScore).toBe(0);
        expect(r2?.riskScore).toBe(0);
        expect(r1?.scamFamilyId).toBeNull();
        expect(r2?.scamFamilyId).toBeNull();
    });

    it("does NOT falsely link two suspicious scans on shared hosts (gmail.com, forms.gle, bit.ly) or very short text", async () => {
        const rShort1 = await trackReport({
            url: "https://forms.gle/alpha111",
            title: `${MARKER} Short Form 1`,
            rawText: "Pay processing fee today urgent.",
            riskScore: 65,
            verdict: "HIGH_RISK",
            confidence: "LIMITED",
            summary: "Fee demand",
            topReasons: "[]",
            analyzerResults: "{}",
            flags: "[]",
        });
        await linkScanReportToScamDna(rShort1.id);

        const rShort2 = await trackReport({
            url: "https://bit.ly/beta222",
            title: `${MARKER} Short Form 2`,
            rawText: "Pay processing fee today urgent.",
            riskScore: 65,
            verdict: "HIGH_RISK",
            confidence: "LIMITED",
            summary: "Fee demand",
            topReasons: "[]",
            analyzerResults: "{}",
            flags: "[]",
        });
        await linkScanReportToScamDna(rShort2.id);

        const [check1, check2] = await Promise.all([
            prisma.scanReport.findUnique({ where: { id: rShort1.id } }),
            prisma.scanReport.findUnique({ where: { id: rShort2.id } }),
        ]);
        expect(check1?.scamFamilyId).toBeNull();
        expect(check2?.scamFamilyId).toBeNull();

        // Separate Gmail addresses on gmail.com must not link on gmail.com domain either
        const rMail1 = await trackReport({
            title: `${MARKER} Mail 1`,
            rawText: "First distinct scholarship grant portal ask money transfer by visiting portal and email alphaone@gmail.com for ticket number.",
            riskScore: 70,
            verdict: "HIGH_RISK",
            confidence: "PARTIAL",
            summary: "Scam",
            topReasons: "[]",
            analyzerResults: "{}",
            flags: "[]",
        });
        await linkScanReportToScamDna(rMail1.id);

        const rMail2 = await trackReport({
            title: `${MARKER} Mail 2`,
            rawText: "Another unrelated youth fellowship contest demands caution deposit before verification, write betatwo@gmail.com to claim spot.",
            riskScore: 70,
            verdict: "HIGH_RISK",
            confidence: "PARTIAL",
            summary: "Scam",
            topReasons: "[]",
            analyzerResults: "{}",
            flags: "[]",
        });
        await linkScanReportToScamDna(rMail2.id);

        const [mailCheck1, mailCheck2] = await Promise.all([
            prisma.scanReport.findUnique({ where: { id: rMail1.id } }),
            prisma.scanReport.findUnique({ where: { id: rMail2.id } }),
        ]);
        expect(mailCheck1?.scamFamilyId).toBeNull();
        expect(mailCheck2?.scamFamilyId).toBeNull();
    });

    it("links two detailed suspicious reports via 3-gram Jaccard similarity >= 0.5 and renders percentage on report page", async () => {
        const textA =
            "Congratulations student! You have been selected for the National Merit Achievement Award of Rs 50,000 for 2026 academic tuition support. Submit your verification deposit through our portal within twenty four hours to avoid cancellation of your scholarship seat immediately.";
        const textB =
            "Congratulations student! You have been selected for the National Merit Achievement Award of Rs 50,000 for 2026 academic tuition support. Submit your verification deposit through our portal within twenty four hours to claim this fellowship offer now.";

        const repA = await trackReport({
            url: "https://merit-portal-a.xyz/offer",
            domain: "merit-portal-a.xyz",
            title: `${MARKER} Similarity A`,
            rawText: textA,
            riskScore: 80,
            verdict: "CRITICAL_RISK",
            confidence: "PARTIAL",
            summary: "Fee demand",
            topReasons: "[]",
            analyzerResults: "{}",
            flags: "[]",
        });
        await linkScanReportToScamDna(repA.id);

        const repB = await trackReport({
            url: "https://fellowship-portal-b.top/offer",
            domain: "fellowship-portal-b.top",
            title: `${MARKER} Similarity B`,
            rawText: textB,
            riskScore: 80,
            verdict: "CRITICAL_RISK",
            confidence: "PARTIAL",
            summary: "Fee demand",
            topReasons: "[]",
            analyzerResults: "{}",
            flags: "[]",
        });
        const matchOut = await linkScanReportToScamDna(repB.id);

        const [afterA, afterB] = await Promise.all([
            prisma.scanReport.findUnique({ where: { id: repA.id } }),
            prisma.scanReport.findUnique({ where: { id: repB.id } }),
        ]);
        expect(afterA?.scamFamilyId).toBeTruthy();
        expect(afterB?.scamFamilyId).toBe(afterA?.scamFamilyId);
        expect(matchOut.matchedBy).toContain("TEXT_SIMILARITY");
        createdFamilyIds.push(afterA.scamFamilyId);

        const reportTree = await ReportPage({ params: Promise.resolve({ id: repB.id }) });
        const html = renderToStaticMarkup(reportTree);
        expect(html).toMatch(/similarity/i);
        expect(html).toMatch(/\d+%/);
    });

    it("merges two existing ScamFamilies when a new report connects them", async () => {
        // Family 1 connected by UPI A
        const r1 = await trackReport({
            title: `${MARKER} Merge R1`,
            rawText: "First cluster site asking fee via upimerge1@okaxis right now.",
            riskScore: 85,
            verdict: "CRITICAL_RISK",
            confidence: "PARTIAL",
            summary: "Scam",
            topReasons: "[]",
            analyzerResults: "{}",
            flags: "[]",
        });
        await linkScanReportToScamDna(r1.id);

        const r2 = await trackReport({
            title: `${MARKER} Merge R2`,
            rawText: "Second notice in cluster 1 sends funds to upimerge1@okaxis today.",
            riskScore: 85,
            verdict: "CRITICAL_RISK",
            confidence: "PARTIAL",
            summary: "Scam",
            topReasons: "[]",
            analyzerResults: "{}",
            flags: "[]",
        });
        await linkScanReportToScamDna(r2.id);

        // Family 2 connected by Phone B
        const r3 = await trackReport({
            title: `${MARKER} Merge R3`,
            rawText: "Cluster 2 notice contacts WhatsApp +91 98111 22334 for grant clearance.",
            riskScore: 80,
            verdict: "CRITICAL_RISK",
            confidence: "PARTIAL",
            summary: "Scam",
            topReasons: "[]",
            analyzerResults: "{}",
            flags: "[]",
        });
        await linkScanReportToScamDna(r3.id);

        const r4 = await trackReport({
            title: `${MARKER} Merge R4`,
            rawText: "Another message in cluster 2 says call 09811122334 for scholarship payment.",
            riskScore: 80,
            verdict: "CRITICAL_RISK",
            confidence: "PARTIAL",
            summary: "Scam",
            topReasons: "[]",
            analyzerResults: "{}",
            flags: "[]",
        });
        await linkScanReportToScamDna(r4.id);

        const [fam1Row, fam2Row] = await Promise.all([
            prisma.scanReport.findUnique({ where: { id: r1.id }, select: { scamFamilyId: true } }),
            prisma.scanReport.findUnique({ where: { id: r3.id }, select: { scamFamilyId: true } }),
        ]);
        expect(fam1Row?.scamFamilyId).toBeTruthy();
        expect(fam2Row?.scamFamilyId).toBeTruthy();
        expect(fam1Row?.scamFamilyId).not.toBe(fam2Row?.scamFamilyId);
        createdFamilyIds.push(fam1Row.scamFamilyId, fam2Row.scamFamilyId);

        // Bridge report connects UPI A and Phone B
        const rBridge = await trackReport({
            title: `${MARKER} Bridge R5`,
            rawText: "Pay fee to upimerge1@okaxis or message +91-98111-22334 to unlock award.",
            riskScore: 90,
            verdict: "CRITICAL_RISK",
            confidence: "PARTIAL",
            summary: "Scam",
            topReasons: "[]",
            analyzerResults: "{}",
            flags: "[]",
        });
        const bridgeResult = await linkScanReportToScamDna(rBridge.id);
        expect(bridgeResult.mergedFamilyCount).toBeGreaterThanOrEqual(2);

        const allFive = await prisma.scanReport.findMany({
            where: { id: { in: [r1.id, r2.id, r3.id, r4.id, rBridge.id] } },
            select: { id: true, scamFamilyId: true },
        });
        const distinctFamilies = new Set(allFive.map((x) => x.scamFamilyId));
        expect(distinctFamilies.size).toBe(1);
        const survivingFamilyId = allFive[0].scamFamilyId;
        expect(survivingFamilyId).toBeTruthy();
    });

    it("does NOT break scan if DNA matching throws an error", async () => {
        vi.spyOn(prisma.identifier, "upsert").mockRejectedValue(new Error("Simulated DNA database outage"));
        const res = await runScholarshipAnalysis({
            url: "https://resilient-scam-test.xyz/apply",
            targetOrg: "Resilience Check Trust",
            text: "Pay Rs 499 processing fee to resilient99@okaxis to release your scholarship.",
        });
        createdReportIds.push(res.reportId);

        expect(res.reportId).toBeTruthy();
        expect(res.analysis.riskScore).toBeGreaterThanOrEqual(50);
    });
});
