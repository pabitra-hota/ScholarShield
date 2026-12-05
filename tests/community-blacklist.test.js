import { describe, it, expect, beforeEach, afterAll } from "vitest";
import { prisma } from "../lib/prisma";
import { POST } from "../app/api/report-scam/route";
import { NextRequest } from "next/server";

describe("Community Blacklist Workflow & Pending Quarantine", () => {
    const testDomain1 = "audit-test-pending-domain.xyz";
    const testDomain2 = "audit-test-reject-domain.xyz";
    async function cleanupTestDomains() {
        await prisma.communityReport.deleteMany({
            where: { domain: { in: [testDomain1, testDomain2] } },
        });
        await prisma.knownBadDomain.deleteMany({
            where: { domain: { in: [testDomain1, testDomain2] } },
        });
    }
    beforeEach(cleanupTestDomains);
    afterAll(cleanupTestDomains);

    it("assigns initial status PENDING_REVIEW and DOES NOT auto-blacklist domain", async () => {
        const req = new NextRequest("http://localhost:3000/api/report-scam", {
            method: "POST",
            body: JSON.stringify({
                url: `https://${testDomain1}/application`,
                scamType: "APPLICATION_FEE",
                description: "Requires $200 processing fee before interview scheduling.",
            }),
        });
        const res = await POST(req);
        expect(res.status).toBe(200);
        const data = await res.json();
        expect(data.success).toBe(true);
        expect(data.status).toBe("PENDING_REVIEW");

        const savedReport = await prisma.communityReport.findUnique({
            where: { id: data.id },
        });
        expect(savedReport).not.toBeNull();
        expect(savedReport?.status).toBe("PENDING_REVIEW");

        const badDomain = await prisma.knownBadDomain.findUnique({
            where: { domain: testDomain1 },
        });
        expect(badDomain).toBeNull();
    });

    it("prevents duplicate pending reports from inflating independent report counts", async () => {
        const req1 = new NextRequest("http://localhost:3000/api/report-scam", {
            method: "POST",
            body: JSON.stringify({
                url: `https://${testDomain1}/application`,
                scamType: "APPLICATION_FEE",
                description: "Initial user report regarding upfront fees.",
            }),
        });
        const res1 = await POST(req1);
        const data1 = await res1.json();
        expect(data1.status).toBe("PENDING_REVIEW");

        const req2 = new NextRequest("http://localhost:3000/api/report-scam", {
            method: "POST",
            body: JSON.stringify({
                url: `https://${testDomain1}/another-link`,
                scamType: "APPLICATION_FEE",
                description: "Second report attempting to inflate count.",
            }),
        });
        const res2 = await POST(req2);
        const data2 = await res2.json();
        expect(data2.success).toBe(true);
        expect(data2.duplicate).toBe(true);
        expect(data2.id).toBe(data1.id);

        const reports = await prisma.communityReport.findMany({
            where: { domain: testDomain1 },
        });
        expect(reports.length).toBe(1);
    });
});
