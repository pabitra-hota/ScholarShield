import { prisma } from "../prisma";
import { classifyRiskLevel } from "../types";
import { maskIdentifierValue, maskTextIdentifiers } from "../mask";

const FAMILY_REPORT_SELECT = {
    id: true,
    url: true,
    domain: true,
    title: true,
    targetOrg: true,
    riskScore: true,
    verdict: true,
    confidence: true,
    summary: true,
    topReasons: true,
    dnaMatchInfo: true,
    createdAt: true,
    identifiers: {
        select: {
            identifier: {
                select: {
                    id: true,
                    type: true,
                    value: true,
                },
            },
        },
    },
};

function safeParseJsonArray(value) {
    if (!value || typeof value !== "string")
        return [];
    try {
        const parsed = JSON.parse(value);
        return Array.isArray(parsed) ? parsed : [];
    }
    catch {
        return [];
    }
}

function safeParseMatchInfo(value) {
    if (!value || typeof value !== "string")
        return null;
    try {
        return JSON.parse(value);
    }
    catch {
        return null;
    }
}

/**
 * Formats a ScamFamily database record into a strict server-masked view model.
 * Never outputs rawText, unmasked UPI/phone/email identifiers, or reporter emails.
 */
export function formatMaskedFamily(family) {
    if (!family)
        return null;

    const identifierMap = new Map();
    const members = (family.reports || []).map((r) => {
        const memberIdentifiers = [];
        for (const si of r.identifiers || []) {
            const ident = si.identifier;
            if (!ident)
                continue;
            const maskedVal = maskIdentifierValue(ident.type, ident.value);
            memberIdentifiers.push({
                id: ident.id,
                type: ident.type,
                value: maskedVal,
            });
            const prev = identifierMap.get(ident.id) || {
                id: ident.id,
                type: ident.type,
                value: maskedVal,
                reportIds: new Set(),
            };
            prev.reportIds.add(r.id);
            identifierMap.set(ident.id, prev);
        }

        const matchInfo = safeParseMatchInfo(r.dnaMatchInfo);
        const topReasons = safeParseJsonArray(r.topReasons).map(maskTextIdentifiers);

        return {
            id: r.id,
            url: r.url || null,
            domain: r.domain || null,
            title: maskTextIdentifiers(r.title || "Reported Scholarship Listing"),
            targetOrg: maskTextIdentifiers(r.targetOrg || ""),
            riskScore: r.riskScore,
            verdict: classifyRiskLevel(r.riskScore),
            confidence: r.confidence,
            summary: maskTextIdentifiers(r.summary || ""),
            topReasons,
            maxSimilarity: typeof matchInfo?.maxSimilarity === "number" ? matchInfo.maxSimilarity : null,
            identifiers: memberIdentifiers,
            createdAt: r.createdAt instanceof Date ? r.createdAt.toISOString() : String(r.createdAt),
        };
    });

    const identifiers = Array.from(identifierMap.values())
        .map((item) => ({
            id: item.id,
            type: item.type,
            value: item.value,
            reportCount: item.reportIds.size,
        }))
        .sort((a, b) => b.reportCount - a.reportCount);

    const timeline = [...members]
        .sort((a, b) => new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime())
        .map((m) => ({
            id: m.id,
            date: m.createdAt,
            title: m.title,
            domain: m.domain || "Text-only listing",
            riskScore: m.riskScore,
            verdict: m.verdict,
        }));

    const edges = [];
    for (const member of members) {
        for (const ident of member.identifiers) {
            edges.push({ fromMemberId: member.id, toIdentifierId: ident.id });
        }
    }

    return {
        id: family.id,
        slug: family.slug,
        title: maskTextIdentifiers(family.title),
        status: family.status,
        summary: maskTextIdentifiers(family.summary || ""),
        createdAt: family.createdAt instanceof Date ? family.createdAt.toISOString() : String(family.createdAt),
        updatedAt: family.updatedAt instanceof Date ? family.updatedAt.toISOString() : String(family.updatedAt),
        memberCount: members.length,
        identifiers,
        members,
        timeline,
        graph: {
            familyLabel: maskTextIdentifiers(family.title),
            identifiers: identifiers.slice(0, 8),
            members: members.slice(0, 8).map((m) => ({
                id: m.id,
                label: m.domain || m.title,
                riskScore: m.riskScore,
            })),
            edges,
        },
    };
}

/**
 * Returns IDs of APPROVED families for Next.js generateStaticParams (ISR).
 */
export async function getApprovedFamilyIds() {
    try {
        const rows = await prisma.scamFamily.findMany({
            where: { status: "APPROVED" },
            orderBy: { createdAt: "desc" },
            take: 50,
            select: { id: true },
        });
        return rows.map((r) => ({ id: r.id }));
    }
    catch {
        return [];
    }
}

/**
 * Returns server-masked summaries for all publicly APPROVED scam families.
 */
export async function getApprovedFamiliesList() {
    const families = await prisma.scamFamily.findMany({
        where: { status: "APPROVED" },
        orderBy: { updatedAt: "desc" },
        take: 50,
        include: {
            reports: {
                orderBy: { createdAt: "desc" },
                select: FAMILY_REPORT_SELECT,
            },
        },
    });
    return families.map(formatMaskedFamily);
}

/**
 * Fetches a single APPROVED scam family with all identifiers and texts masked on the server.
 * Returns null for PENDING, REJECTED, or missing families so public pages return 404.
 */
export async function getPublicApprovedFamilyById(id) {
    if (!id)
        return null;
    const family = await prisma.scamFamily.findUnique({
        where: { id },
        include: {
            reports: {
                orderBy: { createdAt: "desc" },
                select: FAMILY_REPORT_SELECT,
            },
        },
    });
    if (!family || family.status !== "APPROVED") {
        return null;
    }
    return formatMaskedFamily(family);
}

/**
 * Returns a server-masked summary of a single reported scan inside an APPROVED family.
 * Used by both direct member route and @modal intercepting route.
 */
export async function getPublicMaskedMemberSummary(familyId, reportId) {
    if (!familyId || !reportId)
        return null;
    const report = await prisma.scanReport.findUnique({
        where: { id: reportId },
        select: {
            ...FAMILY_REPORT_SELECT,
            scamFamilyId: true,
            scamFamily: {
                select: {
                    id: true,
                    title: true,
                    status: true,
                },
            },
        },
    });
    if (!report || report.scamFamilyId !== familyId || report.scamFamily?.status !== "APPROVED") {
        return null;
    }

    const matchInfo = safeParseMatchInfo(report.dnaMatchInfo);
    const identifiers = [];
    const seen = new Set();
    for (const si of report.identifiers || []) {
        const ident = si.identifier;
        if (!ident || seen.has(ident.id))
            continue;
        seen.add(ident.id);
        identifiers.push({
            id: ident.id,
            type: ident.type,
            value: maskIdentifierValue(ident.type, ident.value),
        });
    }

    return {
        id: report.id,
        familyId: report.scamFamily.id,
        familyTitle: maskTextIdentifiers(report.scamFamily.title),
        url: report.url || null,
        domain: report.domain || null,
        title: maskTextIdentifiers(report.title || "Reported Scholarship Listing"),
        targetOrg: maskTextIdentifiers(report.targetOrg || ""),
        riskScore: report.riskScore,
        verdict: classifyRiskLevel(report.riskScore),
        confidence: report.confidence,
        summary: maskTextIdentifiers(report.summary || ""),
        topReasons: safeParseJsonArray(report.topReasons).map(maskTextIdentifiers),
        maxSimilarity: typeof matchInfo?.maxSimilarity === "number" ? matchInfo.maxSimilarity : null,
        identifiers,
        createdAt: report.createdAt instanceof Date ? report.createdAt.toISOString() : String(report.createdAt),
    };
}

/**
 * Fetches scam families for the /admin console and admin API with server-side masking.
 */
export async function getAdminFamiliesList(statusFilter) {
    const where = statusFilter && ["PENDING", "APPROVED", "REJECTED"].includes(statusFilter)
        ? { status: statusFilter }
        : {};
    const families = await prisma.scamFamily.findMany({
        where,
        orderBy: { updatedAt: "desc" },
        take: 100,
        include: {
            reports: {
                orderBy: { createdAt: "desc" },
                select: FAMILY_REPORT_SELECT,
            },
        },
    });
    return families.map(formatMaskedFamily);
}

/**
 * Fetches community reports for the /admin console without reporterEmail and with masked PII.
 */
export async function getAdminCommunityReports() {
    const reports = await prisma.communityReport.findMany({
        orderBy: { createdAt: "desc" },
        take: 100,
        select: {
            id: true,
            url: true,
            domain: true,
            orgName: true,
            scamType: true,
            description: true,
            evidenceNotes: true,
            status: true,
            createdAt: true,
        },
    });
    return reports.map((r) => ({
        id: r.id,
        url: r.url,
        domain: r.domain,
        orgName: maskTextIdentifiers(r.orgName || ""),
        scamType: r.scamType,
        description: maskTextIdentifiers(r.description || ""),
        evidenceNotes: maskTextIdentifiers(r.evidenceNotes || ""),
        status: r.status,
        createdAt: r.createdAt instanceof Date ? r.createdAt.toISOString() : String(r.createdAt),
    }));
}
