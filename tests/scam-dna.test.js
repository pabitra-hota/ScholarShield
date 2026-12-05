import { describe, it, expect, beforeEach, afterAll } from "vitest";
import fs from "fs";
import path from "path";
import { NextRequest } from "next/server";
import { prisma } from "../lib/prisma";
import { runScholarshipAnalysis } from "../lib/engine";
import {
    extractIdentifiers,
    maskIdentifier,
    maskTextIdentifiers,
    normalizePhoneNumber,
} from "../lib/scam-dna";
import { getMaskedFamilyData, listMaskedFamilies } from "../lib/scam-dna-db";
import { GET as familyGET } from "../app/api/family/[familyId]/route";
import { analyzePaymentDemands } from "../lib/analyzers/payment-analyzer";
import { GET as reportsGET } from "../app/api/reports/route";
import { GET as reportScamGET } from "../app/api/report-scam/route";

const TEST_TAG = "ZzScamDnaTest";

async function cleanupTestRecords() {
    const testScans = await prisma.scanReport.findMany({
        where: {
            OR: [
                { title: { contains: TEST_TAG } },
                { targetOrg: { contains: TEST_TAG } },
                { rawText: { contains: TEST_TAG } },
                { url: { contains: "dna-test-" } },
            ],
        },
        select: { id: true, familyId: true },
    });

    const scanIds = testScans.map((s) => s.id);
    const familyIds = Array.from(new Set(testScans.map((s) => s.familyId).filter(Boolean)));

    if (scanIds.length > 0) {
        await prisma.identifier.deleteMany({ where: { scanReportId: { in: scanIds } } });
        await prisma.scanReport.deleteMany({ where: { id: { in: scanIds } } });
    }
    if (familyIds.length > 0) {
        await prisma.scamFamily.deleteMany({ where: { id: { in: familyIds } } });
    }
}

beforeEach(cleanupTestRecords);
afterAll(cleanupTestRecords);

describe("Scam DNA pure extraction & masking", () => {
    it("extracts and normalizes +91 phones, UPI IDs, emails, and domains while ignoring official domains", () => {
        const longPrefix = "Scholarship notice details. ".repeat(220); // > 5000 chars
        const text = `${longPrefix}
            Contact our desk on +91 98765 43210 or 9876543210.
            Pay Rs 499 to demo-grant@okaxis or email help.desk@fake-portal.xyz.
            Ignore official info@chevening.org and https://www.chevening.org/apply.`;

        expect(text.length).toBeGreaterThan(5000);

        const extracted = extractIdentifiers({
            url: "https://dna-test-alpha.xyz/claim",
            domain: "dna-test-alpha.xyz",
            text,
        });

        const values = extracted.map((i) => `${i.type}:${i.value}`);
        expect(values).toContain("PHONE:9876543210");
        expect(values).toContain("UPI:demo-grant@okaxis");
        expect(values).toContain("EMAIL:help.desk@fake-portal.xyz");
        expect(values).toContain("DOMAIN:dna-test-alpha.xyz");
        // Official domains & emails on official domains must be ignored
        expect(values.some((v) => v.includes("chevening.org"))).toBe(false);
        expect(normalizePhoneNumber("+91 98765-43210")).toBe("9876543210");
        expect(maskIdentifier("PHONE", "9876543210")).toBe("98xxxxxx10");
    });

    it("masks phones, UPI IDs, and emails inside free-text strings", () => {
        const masked = maskTextIdentifiers("Call 9876543210 or pay demo-grant@okaxis or email scammer.help@gmail.com");
        expect(masked).not.toContain("9876543210");
        expect(masked).not.toContain("demo-grant@okaxis");
        expect(masked).not.toContain("scammer.help@gmail.com");
        expect(masked).toContain("98xxxxxx10");
    });
});

describe("Scam DNA acceptance tests (A–G)", () => {
    it("A. Two scam texts with different org names and URLs but the same UPI ID (demo-grant@okaxis) form one family", async () => {
        const first = await runScholarshipAnalysis({
            url: "https://dna-test-one.xyz/apply",
            targetOrg: `${TEST_TAG} Alpha Grant`,
            text: `${TEST_TAG} Alpha scholarship! Pay Rs 499 processing fee to UPI: demo-grant@okaxis within 24 hours.`,
        });
        const second = await runScholarshipAnalysis({
            url: "https://dna-test-two.top/register",
            targetOrg: `${TEST_TAG} Beta Bursary`,
            text: `${TEST_TAG} Beta student award. Send 499 rupaye jama karein to demo-grant@okaxis immediately!`,
        });

        expect(first.analysis.riskScore).toBeGreaterThanOrEqual(25);
        expect(second.analysis.riskScore).toBeGreaterThanOrEqual(25);
        expect(second.scamDna.familyId).toBeTruthy();

        const updatedFirst = await prisma.scanReport.findUnique({ where: { id: first.reportId } });
        expect(updatedFirst.familyId).toBe(second.scamDna.familyId);

        const family = await getMaskedFamilyData(second.scamDna.familyId);
        expect(family.memberCount).toBe(2);
        expect(family.notice).toBe("Automated match, not verified");
        expect(family.sharedIdentifiers.some((i) => i.type === "UPI")).toBe(true);
    }, 15000);

    it("B. Two near-identical texts with no shared identifier form one family", async () => {
        const sharedBody = `${TEST_TAG} National Merit Aid Guarantee Program offers direct tuition support and instant grant release for international students once the mandatory verification deposit is sent immediately before midnight tonight with guaranteed selection and no GPA cutoff required.`;

        const first = await runScholarshipAnalysis({
            targetOrg: `${TEST_TAG} Org One`,
            text: sharedBody,
        });
        const second = await runScholarshipAnalysis({
            targetOrg: `${TEST_TAG} Org Two`,
            text: sharedBody.replace("National Merit Aid", "Global Merit Aid"),
        });

        expect(second.scamDna.familyId).toBeTruthy();
        const family = await getMaskedFamilyData(second.scamDna.familyId);
        expect(family.memberCount).toBe(2);
        expect(family.links.some((l) => l.kind === "TEXT_SIMILARITY")).toBe(true);
    });

    it("C. Two unrelated scams do not link", async () => {
        const first = await runScholarshipAnalysis({
            url: "https://dna-test-unrelated-a.xyz/offer",
            targetOrg: `${TEST_TAG} Unrelated Alpha`,
            text: `${TEST_TAG} Pay $80 processing fee via Western Union to western.alpha@gmail.com for aviation grant.`,
        });
        const second = await runScholarshipAnalysis({
            url: "https://dna-test-unrelated-b.click/claim",
            targetOrg: `${TEST_TAG} Unrelated Beta`,
            text: `${TEST_TAG} Share your ATM PIN and Aadhaar scan on WhatsApp +91 91234 56789 to unlock robotics fellowship.`,
        });

        const s1 = await prisma.scanReport.findUnique({ where: { id: first.reportId } });
        const s2 = await prisma.scanReport.findUnique({ where: { id: second.reportId } });
        expect(s1.familyId).toBeNull();
        expect(s2.familyId).toBeNull();
    }, 15000);

    it("D. Legitimate official scholarships never join a family", async () => {
        const legit1 = await runScholarshipAnalysis({
            url: "https://www.chevening.org/apply",
            targetOrg: "Chevening",
            text: `${TEST_TAG} Chevening is the UK Government's global scholarship programme. The application process is free and has no application fee.`,
        });
        const legit2 = await runScholarshipAnalysis({
            url: "https://foreign.fulbrightonline.org/apply",
            targetOrg: "Fulbright Program",
            text: `${TEST_TAG} The Fulbright Foreign Student Program enables graduate students from abroad to study in the United States. No application fee is charged to applicants.`,
        });

        expect(legit1.analysis.riskScore).toBeLessThan(25);
        expect(legit2.analysis.riskScore).toBeLessThan(25);
        expect(legit1.scamDna.familyId).toBeNull();
        expect(legit2.scamDna.familyId).toBeNull();
    }, 15000);

    it("E. Re-submitting the same text and URL twice does not inflate the count", async () => {
        const payload = {
            url: "https://dna-test-dup.xyz/apply",
            targetOrg: `${TEST_TAG} Dup Org`,
            text: `${TEST_TAG} Guaranteed grant! Pay Rs 499 processing fee to upi id repeat-scam@okaxis today.`,
        };

        // Submit 1st time and 2nd time identically -> must NOT create a 2-member family
        const r1 = await runScholarshipAnalysis(payload);
        const r2 = await runScholarshipAnalysis(payload);
        expect(r2.scamDna.skipped).toBe("DUPLICATE_SUBMISSION");
        const r1Row = await prisma.scanReport.findUnique({ where: { id: r1.reportId } });
        expect(r1Row.familyId).toBeNull();

        // Add a distinct 2nd scan sharing the UPI ID -> creates 2-member family
        const r3 = await runScholarshipAnalysis({
            url: "https://dna-test-dup-other.top/offer",
            targetOrg: `${TEST_TAG} Other Dup Org`,
            text: `${TEST_TAG} Different wording entirely, send 499 rupaye jama karein via repeat-scam@okaxis right now.`,
        });
        expect(r3.scamDna.familyId).toBeTruthy();

        // Submit payload again -> count MUST remain 2
        const r4 = await runScholarshipAnalysis(payload);
        expect(r4.scamDna.skipped).toBe("DUPLICATE_SUBMISSION");
        const family = await getMaskedFamilyData(r3.scamDna.familyId);
        expect(family.memberCount).toBe(2);
    }, 15000);

    it("Merges two existing families inside a transaction when a new scan bridges them", async () => {
        // Family 1 via phone +91 98111 22233
        await runScholarshipAnalysis({
            url: "https://dna-test-merge1.xyz/a",
            targetOrg: `${TEST_TAG} Merge One`,
            text: `${TEST_TAG} Guaranteed grant! Pay $50 fee by calling +91 98111 22233 today.`,
        });
        const f1Second = await runScholarshipAnalysis({
            url: "https://dna-test-merge2.xyz/b",
            targetOrg: `${TEST_TAG} Merge Two`,
            text: `${TEST_TAG} Instant bursary approval. Send processing fee after messaging 9811122233.`,
        });
        const fam1Id = f1Second.scamDna.familyId;
        expect(fam1Id).toBeTruthy();

        // Family 2 via UPI bridge-pay@okaxis
        await runScholarshipAnalysis({
            url: "https://dna-test-merge3.top/c",
            targetOrg: `${TEST_TAG} Merge Three`,
            text: `${TEST_TAG} Award approved! Pay Rs 700 processing fee to bridge-pay@okaxis now.`,
        });
        const f2Second = await runScholarshipAnalysis({
            url: "https://dna-test-merge4.top/d",
            targetOrg: `${TEST_TAG} Merge Four`,
            text: `${TEST_TAG} Scholarship clearance fee Rs 700 required via UPI: bridge-pay@okaxis.`,
        });
        const fam2Id = f2Second.scamDna.familyId;
        expect(fam2Id).toBeTruthy();
        expect(fam2Id).not.toBe(fam1Id);

        // Bridge scan containing both phone 9811122233 and UPI bridge-pay@okaxis
        const bridge = await runScholarshipAnalysis({
            url: "https://dna-test-bridge.click/e",
            targetOrg: `${TEST_TAG} Bridge Org`,
            text: `${TEST_TAG} Urgent award! Call 98111 22233 and pay Rs 700 to bridge-pay@okaxis.`,
        });

        expect(bridge.scamDna.familyId).toBe(fam1Id);
        const mergedFamily = await getMaskedFamilyData(fam1Id);
        expect(mergedFamily.memberCount).toBe(5);
        const deletedFam2 = await prisma.scamFamily.findUnique({ where: { id: fam2Id } });
        expect(deletedFam2).toBeNull();
    }, 15000);

    it("F. Never includes unmasked phones, UPI IDs, emails, or rawText in family data", async () => {
        const secretPhone = "9876501234";
        const secretUpi = "secret-collect@okaxis";
        const secretEmail = "private.scam@gmail.com";

        await runScholarshipAnalysis({
            url: "https://dna-test-mask1.xyz/a",
            targetOrg: `${TEST_TAG} Mask Org ${secretEmail}`,
            text: `${TEST_TAG} Pay Rs 499 to ${secretUpi} or call +91 ${secretPhone} or email ${secretEmail}.`,
        });
        const second = await runScholarshipAnalysis({
            url: "https://dna-test-mask2.xyz/b",
            targetOrg: `${TEST_TAG} Mask Org Two`,
            text: `${TEST_TAG} Send 499 rupaye jama karein to ${secretUpi} immediately.`,
        });

        const familyData = await getMaskedFamilyData(second.scamDna.familyId);
        const listData = await listMaskedFamilies();
        const apiRes = await familyGET(new NextRequest(`http://localhost:3000/api/family/${second.scamDna.familyId}`), {
            params: Promise.resolve({ familyId: second.scamDna.familyId }),
        });
        expect(apiRes.status).toBe(200);
        const apiJson = await apiRes.json();
        const combinedJson = JSON.stringify({ familyData, listData, apiJson });

        expect(combinedJson).not.toContain(secretPhone);
        expect(combinedJson).not.toContain(secretUpi);
        expect(combinedJson).not.toContain(secretEmail);
        expect(combinedJson).not.toContain("rawText");
        expect(combinedJson).toContain("98xxxxxx34");
    }, 15000);

    it("G. Verifies all 5 required fixes (SQLite, no reporterEmail, clause negation, Rs/UPI/Hinglish, /api/reports filters)", async () => {
        // 1. SQLite consistency
        const schema = fs.readFileSync(path.join(process.cwd(), "prisma/schema.prisma"), "utf-8");
        const envExample = fs.readFileSync(path.join(process.cwd(), ".env.example"), "utf-8");
        expect(schema).toContain('provider = "sqlite"');
        expect(schema).not.toContain("directUrl");
        expect(envExample).toContain("file:./dev.db");
        expect(envExample).not.toContain("DIRECT_URL");

        // 2. GET /api/report-scam omits reporterEmail
        const rep = await prisma.communityReport.create({
            data: {
                url: "https://dna-test-community.xyz/a",
                domain: "dna-test-community.xyz",
                scamType: "OTHER",
                description: `${TEST_TAG} community leak test`,
                reporterEmail: "hidden.student@example.edu",
            },
        });
        const getRes = await reportScamGET(
            new NextRequest("http://localhost:3000/api/report-scam")
        );
        const getJson = JSON.stringify(await getRes.json());
        expect(getJson).not.toContain("reporterEmail");
        expect(getJson).not.toContain("hidden.student@example.edu");
        await prisma.communityReport.delete({ where: { id: rep.id } });

        // 3 & 4. Payment analyzer clause negation + Rs/₹/UPI/Hinglish
        expect(analyzePaymentDemands("Do not miss it! Pay the processing fee today.").flags.length).toBeGreaterThan(0);
        expect(analyzePaymentDemands("We charge no application fee.").flags).toEqual([]);
        expect(analyzePaymentDemands("499 rupaye jama karein").flags.length).toBeGreaterThan(0);
        expect(analyzePaymentDemands("Send ₹499 to demo-grant@okaxis").flags.length).toBeGreaterThan(0);

        // 5. /api/reports search does not overwrite verdict filter
        await runScholarshipAnalysis({
            url: "https://www.chevening.org/apply",
            targetOrg: `Chevening ${TEST_TAG} SearchFilterCheck`,
            text: `${TEST_TAG} SearchFilterCheck Chevening scholarship has no application fee.`,
        });
        await runScholarshipAnalysis({
            url: "https://dna-test-filter.xyz/a",
            targetOrg: `${TEST_TAG} SearchFilterCheck Scam`,
            text: `${TEST_TAG} SearchFilterCheck Pay Rs 499 processing fee to filter-scam@okaxis now!`,
        });
        const res = await reportsGET(
            new NextRequest("http://localhost:3000/api/reports?search=SearchFilterCheck&verdict=LOWER_RISK")
        );
        const body = await res.json();
        expect(body.reports.length).toBe(1);
        expect(body.reports[0].verdict).toBe("LOWER_RISK");
    }, 15000);
});
