import fs from "fs";
import path from "path";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import { NextRequest } from "next/server";
import { prisma } from "../lib/prisma";
import { createSession, SESSION_COOKIE_NAME } from "../lib/auth";
import { linkScanReportToScamDna } from "../lib/dna/match";
import {
    getApprovedFamilyIds,
    getPublicApprovedFamilyById,
    getPublicMaskedMemberSummary,
} from "../lib/dna/family";
import { GET as adminFamiliesGET, PATCH as adminFamiliesPATCH } from "../app/api/admin/families/route";
import FamilyPage, { generateStaticParams, revalidate as familyRevalidate } from "../app/family/[id]/page";
import FamilyModalDefault from "../app/family/[id]/@modal/default";
import MemberFullPage from "../app/family/[id]/members/[reportId]/page";
import MemberModalPage from "../app/family/[id]/@modal/(.)members/[reportId]/page";
import AdminPage from "../app/admin/page";

const MARKER = "batch4fam";
const SECRET_RAW = "SECRET_BATCH4_RAW_TEXT_DO_NOT_LEAK";
const RAW_UPI = "b4scamupi99@okaxis";
const RAW_PHONE = "+91 98222 33445";
const RAW_EMAIL = "b4scammer99@gmail.com";
const RAW_REPORTER_EMAIL = "student.reporter.b4@example.edu";

let adminCookieValue;
let userCookieValue;
let currentCookieValue = undefined;
const mockNotFound = vi.fn(() => {
    const err = new Error("NEXT_NOT_FOUND");
    err.digest = "NEXT_HTTP_ERROR_FALLBACK;404";
    throw err;
});
const mockRedirect = vi.fn((dest) => {
    const err = new Error(`NEXT_REDIRECT:${dest}`);
    err.digest = `NEXT_REDIRECT;replace;${dest}`;
    throw err;
});
const mockRevalidatePath = vi.fn();

vi.mock("next/headers", () => ({
    cookies: async () => ({
        get: (name) => (name === SESSION_COOKIE_NAME && currentCookieValue ? { value: currentCookieValue } : undefined),
    }),
    headers: async () => new Headers(),
}));

vi.mock("next/navigation", () => ({
    notFound: () => mockNotFound(),
    redirect: (dest) => mockRedirect(dest),
    useRouter: () => ({ back: vi.fn(), push: vi.fn(), refresh: vi.fn() }),
    usePathname: () => "/family",
}));

vi.mock("next/cache", () => ({
    revalidatePath: (...args) => mockRevalidatePath(...args),
}));

const createdReportIds = [];
const createdFamilyIds = [];
const createdCommunityIds = [];
const createdUserIds = [];

let familyId = "";
let reportAId = "";
let reportBId = "";

async function cleanUp() {
    const trackedReports = await prisma.scanReport.findMany({
        where: {
            OR: [{ id: { in: createdReportIds } }, { title: { startsWith: MARKER } }],
        },
        select: {
            id: true,
            scamFamilyId: true,
            identifiers: { select: { identifierId: true } },
        },
    });
    const reportIds = trackedReports.map((r) => r.id);
    const familyIds = Array.from(
        new Set([...createdFamilyIds, ...trackedReports.map((r) => r.scamFamilyId).filter(Boolean)])
    );
    const identIds = Array.from(
        new Set(trackedReports.flatMap((r) => r.identifiers.map((x) => x.identifierId)))
    );

    if (reportIds.length > 0) {
        await prisma.scanReport.deleteMany({ where: { id: { in: reportIds } } });
    }
    if (familyIds.length > 0) {
        await prisma.scamFamily.deleteMany({
            where: { id: { in: familyIds }, reports: { none: {} } },
        });
    }
    if (identIds.length > 0) {
        await prisma.identifier.deleteMany({
            where: { id: { in: identIds }, reports: { none: {} } },
        });
    }
    if (createdCommunityIds.length > 0) {
        await prisma.communityReport.deleteMany({ where: { id: { in: createdCommunityIds } } });
    }
    if (createdUserIds.length > 0) {
        await prisma.user.deleteMany({ where: { id: { in: createdUserIds } } });
    }
}

beforeAll(async () => {
    await cleanUp();

    const adminUser = await prisma.user.create({
        data: {
            email: `${MARKER}-admin-${Date.now()}@scholarshield.org`,
            name: "Batch4 Admin",
            passwordHash: "hash",
            role: "ADMIN",
        },
    });
    const studentUser = await prisma.user.create({
        data: {
            email: `${MARKER}-user-${Date.now()}@scholarshield.org`,
            name: "Batch4 Student",
            passwordHash: "hash",
            role: "USER",
        },
    });
    createdUserIds.push(adminUser.id, studentUser.id);
    adminCookieValue = (await createSession(adminUser.id)).token;
    userCookieValue = (await createSession(studentUser.id)).token;

    const rA = await prisma.scanReport.create({
        data: {
            url: "https://b4-alpha-grant.xyz/apply",
            domain: "b4-alpha-grant.xyz",
            title: `${MARKER} Alpha Grant`,
            targetOrg: "Alpha Trust",
            rawText: `${SECRET_RAW} Pay fee Rs 499 to ${RAW_UPI} or message ${RAW_PHONE} or ${RAW_EMAIL}`,
            riskScore: 90,
            verdict: "CRITICAL_RISK",
            confidence: "SUBSTANTIAL",
            summary: `High risk payment demand via ${RAW_UPI}`,
            topReasons: JSON.stringify([`UPI requested: ${RAW_UPI}`]),
            analyzerResults: "{}",
            flags: "[]",
        },
    });
    const rB = await prisma.scanReport.create({
        data: {
            url: "https://b4-beta-fellowship.top/claim",
            domain: "b4-beta-fellowship.top",
            title: `${MARKER} Beta Fellowship`,
            targetOrg: "Beta Council",
            rawText: `${SECRET_RAW} Activation charge Rs 499 to ${RAW_UPI} immediately.`,
            riskScore: 88,
            verdict: "CRITICAL_RISK",
            confidence: "SUBSTANTIAL",
            summary: `Advance fee request linked to ${RAW_UPI}`,
            topReasons: JSON.stringify([`UPI requested: ${RAW_UPI}`]),
            analyzerResults: "{}",
            flags: "[]",
        },
    });
    createdReportIds.push(rA.id, rB.id);
    reportAId = rA.id;
    reportBId = rB.id;

    await linkScanReportToScamDna(rA.id);
    const linkRes = await linkScanReportToScamDna(rB.id);
    familyId = linkRes.familyId;
    if (familyId) {
        createdFamilyIds.push(familyId);
    }

    const commReport = await prisma.communityReport.create({
        data: {
            url: "https://b4-community-fake.xyz/apply",
            domain: "b4-community-fake.xyz",
            orgName: "Fake B4 Trust",
            scamType: "APPLICATION_FEE",
            description: `Demands processing payment to ${RAW_UPI} via ${RAW_PHONE}`,
            evidenceNotes: `Contact ${RAW_EMAIL}`,
            reporterEmail: RAW_REPORTER_EMAIL,
            status: "PENDING_REVIEW",
        },
    });
    createdCommunityIds.push(commReport.id);
});

afterAll(async () => {
    await cleanUp();
});

beforeEach(() => {
    currentCookieValue = undefined;
    mockNotFound.mockClear();
    mockRedirect.mockClear();
    mockRevalidatePath.mockClear();
});

afterEach(() => {
    vi.restoreAllMocks();
});

describe("Batch 4.1: Approved-only family visibility & server masking", () => {
    it("blocks public access while family is PENDING and reveals masked data once APPROVED", async () => {
        expect(familyId).toBeTruthy();

        // While PENDING, public helpers and page must block / notFound
        expect(await getPublicApprovedFamilyById(familyId)).toBeNull();
        expect(await getPublicMaskedMemberSummary(familyId, reportAId)).toBeNull();

        await expect(FamilyPage({ params: Promise.resolve({ id: familyId }) })).rejects.toThrow("NEXT_NOT_FOUND");
        await expect(
            MemberFullPage({ params: Promise.resolve({ id: familyId, reportId: reportAId }) })
        ).rejects.toThrow("NEXT_NOT_FOUND");
        expect(FamilyModalDefault()).toBeNull();

        const beforeIds = (await getApprovedFamilyIds()).map((x) => x.id);
        expect(beforeIds).not.toContain(familyId);

        // Unauthorized / non-admin / cross-origin calls to /api/admin/families must fail
        const unauthRes = await adminFamiliesPATCH(
            new NextRequest("http://localhost:3000/api/admin/families", {
                method: "PATCH",
                headers: { "content-type": "application/json", origin: "http://localhost:3000" },
                body: JSON.stringify({ familyId, action: "APPROVE" }),
            })
        );
        expect(unauthRes.status).toBe(401);

        const userRes = await adminFamiliesPATCH(
            new NextRequest("http://localhost:3000/api/admin/families", {
                method: "PATCH",
                headers: {
                    "content-type": "application/json",
                    origin: "http://localhost:3000",
                    cookie: `${SESSION_COOKIE_NAME}=${userCookieValue}`,
                },
                body: JSON.stringify({ familyId, action: "APPROVE" }),
            })
        );
        expect(userRes.status).toBe(403);

        const csrfRes = await adminFamiliesPATCH(
            new NextRequest("http://localhost:3000/api/admin/families", {
                method: "PATCH",
                headers: {
                    "content-type": "application/json",
                    origin: "https://evil.example",
                    cookie: `${SESSION_COOKIE_NAME}=${adminCookieValue}`,
                },
                body: JSON.stringify({ familyId, action: "APPROVE" }),
            })
        );
        expect(csrfRes.status).toBe(403);

        // Authorized admin APPROVE succeeds and calls revalidatePath
        const approveRes = await adminFamiliesPATCH(
            new NextRequest("http://localhost:3000/api/admin/families", {
                method: "PATCH",
                headers: {
                    "content-type": "application/json",
                    origin: "http://localhost:3000",
                    cookie: `${SESSION_COOKIE_NAME}=${adminCookieValue}`,
                },
                body: JSON.stringify({ familyId, action: "APPROVE" }),
            })
        );
        expect(approveRes.status).toBe(200);
        expect(mockRevalidatePath).toHaveBeenCalledWith("/family");
        expect(mockRevalidatePath).toHaveBeenCalledWith(`/family/${familyId}`);

        const afterParams = await generateStaticParams();
        expect(afterParams.map((x) => x.id)).toContain(familyId);
        expect(familyRevalidate).toBeGreaterThan(0);

        // Render approved public /family/[id] page
        const familyTree = await FamilyPage({ params: Promise.resolve({ id: familyId }) });
        const serializedProps = JSON.stringify(familyTree);
        const familyHtml = renderToStaticMarkup(familyTree);

        expect(familyHtml).toContain("b4***@okaxis");
        expect(familyHtml).toContain("98xxxxxx45");
        expect(familyHtml).toContain("reported");
        expect(familyHtml.toLowerCase()).not.toContain("proven scammer");
        expect(serializedProps).not.toContain(RAW_UPI);
        expect(serializedProps).not.toContain("9822233445");
        expect(serializedProps).not.toContain(RAW_PHONE);
        expect(serializedProps).not.toContain(RAW_EMAIL);
        expect(serializedProps).not.toContain(SECRET_RAW);
    });
});

describe("Batch 4.2: Parallel & intercepting @modal member summary and lazy SVG graph", () => {
    it("renders masked member summary for both direct page and intercepted modal without leaking raw text", async () => {
        const [directTree, modalTree] = await Promise.all([
            MemberFullPage({ params: Promise.resolve({ id: familyId, reportId: reportBId }) }),
            MemberModalPage({ params: Promise.resolve({ id: familyId, reportId: reportBId }) }),
        ]);

        const directSerialized = JSON.stringify(directTree);
        const modalSerialized = JSON.stringify(modalTree);
        const modalHtml = renderToStaticMarkup(modalTree);

        expect(modalHtml).toContain("b4-beta-fellowship.top");
        expect(modalHtml).toContain("b4***@okaxis");
        expect(directSerialized).not.toContain(SECRET_RAW);
        expect(directSerialized).not.toContain(RAW_UPI);
        expect(modalSerialized).not.toContain(SECRET_RAW);
        expect(modalSerialized).not.toContain(RAW_UPI);

        // Verify lazy-loading & default.js usage in source files
        const graphLoaderSrc = fs.readFileSync(
            path.join(process.cwd(), "components", "family-graph-loader.js"),
            "utf-8"
        );
        expect(graphLoaderSrc).toContain("next/dynamic");
        expect(fs.existsSync(path.join(process.cwd(), "app", "family", "[id]", "@modal", "default.js"))).toBe(true);
        expect(fs.existsSync(path.join(process.cwd(), "app", "family", "[id]", "default.js"))).toBe(true);
    });
});

describe("Batch 4.3: /admin role enforcement & server-side identifier masking", () => {
    it("redirects unauthenticated users, blocks non-admin USER role, and masks identifiers for ADMIN", async () => {
        // 1. Logged out -> redirect to /login
        currentCookieValue = undefined;
        await expect(AdminPage()).rejects.toThrow("NEXT_REDIRECT:/login?next=/admin");

        // 2. Logged in as USER -> forbidden without querying data
        currentCookieValue = userCookieValue;
        const userTree = await AdminPage();
        const userHtml = renderToStaticMarkup(userTree);
        expect(userHtml).toMatch(/Administrator access required|Access Denied/i);
        expect(userHtml).not.toContain("b4-community-fake.xyz");

        // 3. Logged in as ADMIN -> renders community reports & families with masked identifiers
        currentCookieValue = adminCookieValue;
        const adminTree = await AdminPage();
        const adminSerialized = JSON.stringify(adminTree);
        const adminHtml = renderToStaticMarkup(adminTree);

        expect(adminHtml).toContain("b4-community-fake.xyz");
        expect(adminHtml).toContain("b4***@okaxis");
        expect(adminSerialized).not.toContain(RAW_REPORTER_EMAIL);
        expect(adminSerialized).not.toContain(RAW_UPI);
        expect(adminSerialized).not.toContain("9822233445");
        expect(adminSerialized).not.toContain(RAW_EMAIL);
        expect(adminSerialized).not.toContain(SECRET_RAW);

        // Verify GET /api/admin/families also enforces masking and auth
        const apiUnauth = await adminFamiliesGET(new NextRequest("http://localhost:3000/api/admin/families"));
        expect(apiUnauth.status).toBe(401);

        const apiAdmin = await adminFamiliesGET(
            new NextRequest("http://localhost:3000/api/admin/families", {
                headers: { cookie: `${SESSION_COOKIE_NAME}=${adminCookieValue}` },
            })
        );
        expect(apiAdmin.status).toBe(200);
        const apiText = await apiAdmin.text();
        expect(apiText).toContain("b4***@okaxis");
        expect(apiText).not.toContain(RAW_UPI);
        expect(apiText).not.toContain("9822233445");
        expect(apiText).not.toContain(SECRET_RAW);
    });
});
