import fs from "fs";
import path from "path";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from "vitest";
import { NextRequest } from "next/server";
import { prisma } from "../lib/prisma";
import { GET as reportsGET } from "../app/api/reports/route";
import { GET as statsGET } from "../app/api/stats/route";
import { analyzeDomain } from "../lib/analyzers/domain-analyzer";
import { analyzeFakeOrganization } from "../lib/analyzers/fake-org-analyzer";
import { analyzePaymentDemands } from "../lib/analyzers/payment-analyzer";
import { analyzeSuspiciousLanguage } from "../lib/analyzers/suspicious-language-analyzer";
import { analyzeCopiedContent } from "../lib/analyzers/copied-content-analyzer";
import { aggregateRisk, MAX_CONTRIBUTIONS } from "../lib/risk";
import { ReportView } from "../components/report-view";
import { DashboardTable, filterAndSortReports } from "../components/dashboard-table";
import ReportPage from "../app/report/[id]/page";
import DashboardPage from "../app/dashboard/page";

const MARKER = "batch2corr";
let corruptedScanId = "";
let legacyHighScanId = "";
let legacySafeScanId = "";

vi.mock("next/headers", () => ({
    cookies: async () => ({
        get: () => undefined,
    }),
    headers: async () => new Headers(),
}));

async function cleanUp() {
    await prisma.scanReport.deleteMany({
        where: { title: { startsWith: MARKER } },
    });
}

beforeAll(async () => {
    await cleanUp();
    const corrupt = await prisma.scanReport.create({
        data: {
            title: `${MARKER} Corrupt JSON`,
            rawText: "Sample",
            riskScore: 10,
            verdict: "LOWER_RISK",
            confidence: "LIMITED",
            summary: "Sample",
            topReasons: "[]",
            analyzerResults: "not-valid-json",
            flags: "[]",
        },
    });
    corruptedScanId = corrupt.id;

    // Legacy verdict strings mismatched with score (e.g. score 92 stored as HIGH_RISK, score 6 as SAFE)
    const legacyHigh = await prisma.scanReport.create({
        data: {
            title: `${MARKER} Legacy Score92`,
            rawText: "Sample",
            riskScore: 92,
            verdict: "HIGH_RISK",
            confidence: "SUBSTANTIAL",
            summary: "Legacy high",
            topReasons: "[]",
            analyzerResults: "{}",
            flags: "[]",
        },
    });
    legacyHighScanId = legacyHigh.id;

    const legacySafe = await prisma.scanReport.create({
        data: {
            title: `${MARKER} Legacy Score6`,
            rawText: "Sample",
            riskScore: 6,
            verdict: "SAFE",
            confidence: "SUBSTANTIAL",
            summary: "Legacy safe",
            topReasons: "[]",
            analyzerResults: "{}",
            flags: "[]",
        },
    });
    legacySafeScanId = legacySafe.id;
});

afterAll(cleanUp);

afterEach(() => {
    vi.restoreAllMocks();
});

describe("Batch 2.1 & 2.2: Risk level derived from riskScore & seed data completeness", () => {
    it("filters legacy SAFE/HIGH_RISK rows by classifyRiskLevel(riskScore) in /api/reports", async () => {
        const res = await reportsGET(
            new NextRequest(`http://localhost:3000/api/reports?search=${MARKER}&verdict=CRITICAL_RISK`)
        );
        const body = await res.json();
        const ids = body.reports.map((r) => r.id);
        expect(ids).toContain(legacyHighScanId);
        expect(ids).not.toContain(legacySafeScanId);
        expect(body.reports.find((r) => r.id === legacyHighScanId)?.verdict).toBe("CRITICAL_RISK");
    });

    it("DashboardTable supports score-derived verdict filtering when given legacy verdicts", () => {
        // Test the actual table rendering + verify seed.js consistency
        const seedSource = fs.readFileSync(path.join(process.cwd(), "prisma", "seed.js"), "utf-8");
        expect(seedSource).not.toContain('verdict: "SAFE"');
        expect(seedSource).not.toContain('verdict: "SUSPICIOUS"');
        expect(seedSource).toContain("scoreContribution");
        // Verify DashboardTable source derives level from classifyRiskLevel for verdict filtering
        const tableSource = fs.readFileSync(
            path.join(process.cwd(), "components", "dashboard-table.js"),
            "utf-8"
        );
        expect(tableSource).not.toContain("r.verdict !== selectedVerdict");
        // Verify filterAndSortReports uses riskScore rather than stale stored verdict strings
        const sampleRows = [
            {
                id: legacySafeScanId,
                title: "Legacy Safe",
                domain: "example.org",
                riskScore: 6,
                verdict: "SAFE",
                topReasons: [],
                summary: "Safe",
                createdAt: new Date().toISOString(),
            },
            {
                id: legacyHighScanId,
                title: "Legacy High",
                domain: "scam.xyz",
                riskScore: 92,
                verdict: "HIGH_RISK",
                topReasons: [],
                summary: "Scam",
                createdAt: new Date().toISOString(),
            },
        ];
        expect(filterAndSortReports(sampleRows, { selectedVerdict: "LOWER_RISK" }).map((r) => r.id)).toEqual([
            legacySafeScanId,
        ]);
        expect(filterAndSortReports(sampleRows, { selectedVerdict: "CRITICAL_RISK" }).map((r) => r.id)).toEqual([
            legacyHighScanId,
        ]);
        // Also ensure DashboardTable still renders cleanly
        const html = renderToStaticMarkup(
            React.createElement(DashboardTable, {
                initialReports: [
                    {
                        id: legacySafeScanId,
                        title: "Legacy Safe",
                        domain: "example.org",
                        riskScore: 6,
                        verdict: "SAFE",
                        topReasons: [],
                        summary: "Safe",
                        createdAt: new Date().toISOString(),
                    },
                ],
            })
        );
        expect(html).toContain("Lower Risk");
    });
});

describe("Batch 2.3, 2.4 & 2.5: Report page fallback caps, real rawScore, and floor explanations", () => {
    it("uses MAX_CONTRIBUTIONS.language (35) in app/report/[id]/page.js fallback", async () => {
        const tree = await ReportPage({ params: Promise.resolve({ id: corruptedScanId }) });
        const serialized = JSON.stringify(tree);
        const parsed = JSON.parse(serialized);
        const viewProps = parsed.props.children.props;
        expect(viewProps.report.analyzerResults.language.maxContribution).toBe(MAX_CONTRIBUTIONS.language);
        expect(MAX_CONTRIBUTIONS.language).toBe(35);
    });

    it("returns real uncapped rawScore in analyzers even when scoreContribution is capped", async () => {
        const langRes = analyzeSuspiciousLanguage(
            "Share your OTP now! 100% guaranteed approval! Apply within 24 hours!"
        );
        expect(langRes.scoreContribution).toBe(35);
        expect(langRes.rawScore).toBeGreaterThanOrEqual(60);

        const contentText =
            "The Fulbright Foreign Student Program enables graduate students, young professionals and artists from abroad to study and conduct research in the United States. Operating in more than 160 countries worldwide, approximately 4,000 foreign students receive Fulbright scholarships each year.";
        const contentRes = analyzeCopiedContent({ text: contentText, domain: "fake-domain.xyz" });
        expect(contentRes.rawScore).toBeDefined();
    });

    it("explains on ReportView when the 80 or 65 minimum score floor was applied", async () => {
        const domainRes = await analyzeDomain({ domain: "" });
        const paymentRes = analyzePaymentDemands("Pay a $75 processing fee to activate your grant.");
        const fakeOrgRes = analyzeFakeOrganization({ text: "Grant notice" });
        const contentRes = analyzeCopiedContent({ text: "Grant notice" });
        const langRes = analyzeSuspiciousLanguage("Share your OTP now");
        // Clear payment so only 1 CRITICAL flag in language (35 pts) pushes floor to 80
        const floor80Analysis = aggregateRisk({
            domainResult: domainRes,
            paymentResult: analyzePaymentDemands(""),
            fakeOrgResult: fakeOrgRes,
            contentResult: contentRes,
            languageResult: langRes,
            metadata: { textLength: 50, hasUrl: false },
        });
        expect(floor80Analysis.riskScore).toBe(80);
        const html80 = renderToStaticMarkup(
            React.createElement(ReportView, {
                report: {
                    id: "floor-80",
                    title: "Floor 80 Test",
                    rawText: null,
                    createdAt: new Date().toISOString(),
                    ...floor80Analysis,
                    flags: floor80Analysis.allFlags,
                },
            })
        );
        expect(html80).toMatch(/floor of 80|80-point minimum floor/i);

        // 2 HIGH flags with category sum < 65 -> floor 65
        const floor65Analysis = aggregateRisk({
            domainResult: await analyzeDomain({ domain: "" }),
            paymentResult: analyzePaymentDemands("An application fee of $20 is required."), // HIGH (+10, +12) -> capped 22
            fakeOrgResult: analyzeFakeOrganization({ text: "Grant" }),
            contentResult: analyzeCopiedContent({ text: "Grant" }),
            languageResult: analyzeSuspiciousLanguage("100% guaranteed scholarship!"), // HIGH (+10)
            metadata: { textLength: 50, hasUrl: false },
        });
        expect(floor65Analysis.riskScore).toBe(65);
        const html65 = renderToStaticMarkup(
            React.createElement(ReportView, {
                report: {
                    id: "floor-65",
                    title: "Floor 65 Test",
                    rawText: null,
                    createdAt: new Date().toISOString(),
                    ...floor65Analysis,
                    flags: floor65Analysis.allFlags,
                },
            })
        );
        expect(html65).toMatch(/floor of 65|65-point minimum floor/i);
    });
});

describe("Batch 2.6: Dashboard uses consistent dataset and shared labels with /api/stats", () => {
    it("matches /api/stats averages and category labels even when more than 100 scans exist", async () => {
        const fakeRows = Array.from({ length: 120 }, (_, i) => ({
            id: `sim-${i}`,
            url: "https://example.org",
            domain: "example.org",
            title: `Scan ${i}`,
            targetOrg: null,
            riskScore: 80,
            verdict: "CRITICAL_RISK",
            confidence: "PARTIAL",
            summary: "Scam",
            topReasons: "[]",
            flags: JSON.stringify([{ category: "DOMAIN" }]),
            createdAt: new Date(),
        }));
        vi.spyOn(prisma.scanReport, "count").mockResolvedValue(120);
        vi.spyOn(prisma.scanReport, "findMany").mockImplementation(async (args) => {
            if (args && typeof args.take === "number") {
                return fakeRows.slice(0, args.take);
            }
            return fakeRows;
        });

        const statsRes = await statsGET();
        const statsJson = await statsRes.json();
        expect(statsJson.summary.averageRiskScore).toBe(80);
        expect(statsJson.summary.flaggedPercentage).toBe(100);

        const dashTree = await DashboardPage();
        const dashJson = JSON.stringify(dashTree);
        // Must NOT compute 80 * 100 / 120 = 67 or 100 / 120 = 83%
        expect(dashJson).not.toContain('"flaggedPercentage":83');
        expect(dashJson).toContain("Domain & Brand");
        expect(dashJson).not.toContain("Domain Spoofing");
        expect(dashJson).not.toContain('["67"]');
        expect(dashJson).not.toContain(",67,");
    });
});

describe("Batch 2.7: Brand impersonation emits one flag per analyzer", () => {
    it("emits a single brand impersonation flag in domain-analyzer and a single mismatch flag in fake-org-analyzer", async () => {
        const domainRes = await analyzeDomain({ domain: "fulbright-grants.xyz" });
        const domainBrandFlags = domainRes.flags.filter(
            (f) => f.id === "BRAND_HIJACKING" || f.id === "BRAND_DOMAIN_IMPERSONATION"
        );
        expect(domainBrandFlags).toHaveLength(1);

        const orgRes = analyzeFakeOrganization({
            text: "Official Fulbright Foreign Student Program",
            claimedOrg: "Fulbright",
            domain: "fulbright-grants.xyz",
        });
        const orgBrandFlags = orgRes.flags.filter(
            (f) => f.id === "BRAND_DOMAIN_IMPERSONATION" || f.id === "ORG_DOMAIN_MISMATCH"
        );
        expect(orgBrandFlags).toHaveLength(1);
    });
});

describe("Batch 2.8: Suspicious language analyzer per-clause negation & awareness warnings", () => {
    it("does not mark advisory warning as CRITICAL, while keeping direct OTP requests flagged", () => {
        const warningRes = analyzeSuspiciousLanguage(
            "Beware of messages asking you to share your OTP"
        );
        expect(warningRes.flags.some((f) => f.severity === "CRITICAL")).toBe(false);
        expect(warningRes.scoreContribution).toBe(0);

        const directRes = analyzeSuspiciousLanguage("Share your OTP now");
        expect(directRes.flags.some((f) => f.id === "SENSITIVE_FINANCIAL_CREDENTIALS")).toBe(true);
        expect(directRes.flags.some((f) => f.severity === "CRITICAL")).toBe(true);

        const multiClauseRes = analyzeSuspiciousLanguage("Never share your OTP. Share your ATM PIN now.");
        expect(multiClauseRes.flags.some((f) => f.id === "SENSITIVE_FINANCIAL_CREDENTIALS")).toBe(true);
    });
});

describe("Batch 2.9: Payment analyzer UPI without prefix, rupaye order, Devanagari Hindi & Odia", () => {
    it("detects UPI IDs tied to payment without 'UPI:' prefix", () => {
        const res1 = analyzePaymentDemands("Send Rs 499 to grant@okaxis to activate your award.");
        expect(res1.flags.some((f) => f.id === "UPI_ID_PAYMENT_REQUEST")).toBe(true);

        const res2 = analyzePaymentDemands("Pay processing charge to scholar@ybl today.");
        expect(res2.flags.some((f) => f.id === "UPI_ID_PAYMENT_REQUEST")).toBe(true);
    });

    it("does not treat normal email addresses as UPI IDs", () => {
        const res1 = analyzePaymentDemands("Send your application documents to admissions@harvard.edu.");
        expect(res1.flags).toEqual([]);

        const res2 = analyzePaymentDemands("Questions? Contact help@gmail.com or support@chevening.org.");
        expect(res2.flags).toEqual([]);
    });

    it("detects 'rupaye 499' word order", () => {
        const res = analyzePaymentDemands("Scholarship ke liye rupaye 499 jama karein.");
        expect(res.flags.some((f) => f.id === "ROMAN_HINDI_PAYMENT_DEMAND")).toBe(true);
    });

    // REVIEW: Hindi & Odia test samples for manual language verification
    it("detects Devanagari Hindi and Odia payment demands and keeps negatives unflagged", () => {
        const hindiDemand = analyzePaymentDemands("छात्रवृत्ति पाने के लिए 499 रुपये जमा करें।");
        expect(hindiDemand.flags.length).toBeGreaterThan(0);

        const odiaDemand = analyzePaymentDemands("ଛାତ୍ରବୃତ୍ତି ପାଇବା ପାଇଁ 499 ଟଙ୍କା ଜମା କରନ୍ତୁ।");
        expect(odiaDemand.flags.length).toBeGreaterThan(0);

        const englishNeg = analyzePaymentDemands("Never share your OTP. We charge no application fee.");
        expect(englishNeg.flags).toEqual([]);

        const hindiNeg = analyzePaymentDemands("कोई भी आवेदन शुल्क नहीं है। कोई पैसा जमा न करें।");
        expect(hindiNeg.flags).toEqual([]);

        const odiaNeg = analyzePaymentDemands("କୌଣସି ଆବେଦନ ଶୁଳ୍କ ନାହିଁ। କୌଣସି ଟଙ୍କା ଜମା କରନ୍ତୁ ନାହିଁ।");
        expect(odiaNeg.flags).toEqual([]);
    });
});
