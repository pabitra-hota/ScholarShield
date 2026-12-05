import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { NextRequest } from "next/server";
import { prisma } from "../lib/prisma";
import { GET as communityGET } from "../app/api/report-scam/route";
import { GET as reportsGET } from "../app/api/reports/route";
import { analyzePaymentDemands } from "../lib/analyzers/payment-analyzer";

const BASE = "http://localhost:3000";
const DOMAIN = "phase1-test-domain.xyz";
const MARKER = "Zzphaseone";

async function cleanUp() {
    await prisma.communityReport.deleteMany({ where: { domain: DOMAIN } });
    await prisma.scanReport.deleteMany({ where: { title: { startsWith: MARKER } } });
}

function request(path, options = {}) {
    return new NextRequest(`${BASE}${path}`, options);
}

beforeAll(async () => {
    await cleanUp();
    await prisma.communityReport.create({
        data: {
            url: `https://${DOMAIN}/apply`,
            domain: DOMAIN,
            scamType: "OTHER",
            description: "Report used by the Phase 1 tests.",
            reporterEmail: "private.reporter@test.local",
        },
    });
    const scan = { rawText: "x", confidence: "LIMITED", summary: "x", topReasons: "[]", analyzerResults: "{}", flags: "[]" };
    await prisma.scanReport.createMany({
        data: [
            { ...scan, title: `${MARKER} safe`, riskScore: 0, verdict: "LOWER_RISK" },
            { ...scan, title: `${MARKER} critical`, riskScore: 90, verdict: "CRITICAL_RISK" },
        ],
    });
});

afterAll(cleanUp);

describe("GET /api/report-scam", () => {
    it("returns the reports without reporter emails", async () => {
        const res = await communityGET(request("/api/report-scam?status=PENDING_REVIEW"));
        expect(res.status).toBe(200);
        const body = await res.json();
        expect(body.reports.some((r) => r.domain === DOMAIN)).toBe(true);
        expect(JSON.stringify(body)).not.toContain("reporterEmail");
        expect(JSON.stringify(body)).not.toContain("private.reporter@test.local");
    });
});

describe("GET /api/reports", () => {
    async function titles(query) {
        const res = await reportsGET(request(`/api/reports?${query}`));
        return (await res.json()).reports.map((r) => r.title);
    }

    it("applies the search and the risk filter together", async () => {
        expect(await titles(`search=${MARKER}&verdict=LOWER_RISK`)).toEqual([`${MARKER} safe`]);
        expect(await titles(`search=${MARKER}&verdict=CRITICAL_RISK`)).toEqual([`${MARKER} critical`]);
    });

    it("searches without caring about upper or lower case", async () => {
        expect(await titles(`search=${MARKER.toLowerCase()}`)).toHaveLength(2);
    });
});

describe("Payment analyzer clauses", () => {
    const flagged = [
        "Do not miss it! Pay the processing fee today.",
        "A one-time amount of Rs 499 is needed to activate your award. UPI: grant@okaxis",
        "Scholarship paane ke liye 499 rupaye jama karein.",
        "No application fee. However, a processing fee must be paid before release.",
        "Do not delay, pay the processing fee today.",
        "A sum of Rs. 750 is required to release your scholarship.",
    ];
    const notFlagged = [
        "Never share your OTP. We charge no application fee.",
        "There is no processing fee and no registration fee.",
        "Koi bhi paisa jama na karein.",
        "A scholarship of Rs 50,000 is given. A minimum of 60% marks is required to apply.",
    ];

    it.each(flagged)("flags: %s", (text) => {
        expect(analyzePaymentDemands(text).flags.length).toBeGreaterThan(0);
    });

    it.each(notFlagged)("does not flag: %s", (text) => {
        expect(analyzePaymentDemands(text).flags).toEqual([]);
    });
});
