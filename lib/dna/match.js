import { prisma } from "../prisma";
import { classifyRiskLevel } from "../types";
import { maskIdentifierValue, maskTextIdentifiers } from "../mask";
import { tokenizeText, generateShingles, calculateJaccardSimilarity } from "../analyzers/copied-content-analyzer";
import { extractScamIdentifiers, isOfficialOrWhitelistedDomain } from "./extract";

/** Minimum 3-gram Jaccard similarity needed to link two reports by text alone. */
export const DNA_SIMILARITY_THRESHOLD = 0.5;

/** Minimum text size guards to avoid linking generic one-line greetings or stubs. */
export const MIN_SIMILARITY_TOKENS = 15;
export const MIN_SIMILARITY_CHARS = 80;

const IDENTIFIER_WEIGHT = {
    UPI: 4,
    PHONE: 3,
    EMAIL: 2,
    DOMAIN: 1,
};

/**
 * Returns true only for suspicious scans (MODERATE_RISK or higher) on non-official domains.
 */
export function isSuspiciousForDna(report) {
    if (!report)
        return false;
    if (classifyRiskLevel(report.riskScore) === "LOWER_RISK")
        return false;
    if (report.domain && isOfficialOrWhitelistedDomain(report.domain))
        return false;
    return true;
}

function safeParseJson(str, fallback) {
    if (!str || typeof str !== "string")
        return fallback;
    try {
        return JSON.parse(str);
    }
    catch {
        return fallback;
    }
}

function buildMaskedFamilyTitle(sharedIdentifiers, fallbackDomain) {
    if (sharedIdentifiers.length > 0) {
        const sorted = [...sharedIdentifiers].sort(
            (a, b) => (IDENTIFIER_WEIGHT[b.type] || 0) - (IDENTIFIER_WEIGHT[a.type] || 0)
        );
        const primary = sorted[0];
        const masked = maskIdentifierValue(primary.type, primary.value);
        if (primary.type === "UPI")
            return `Reported UPI Cluster (${masked})`;
        if (primary.type === "PHONE")
            return `Reported Phone Cluster (${masked})`;
        if (primary.type === "EMAIL")
            return `Reported Email Cluster (${masked})`;
        return `Reported Domain Cluster (${masked})`;
    }
    return `Text Pattern Cluster (${fallbackDomain || "Scholarship Lures"})`;
}

function buildMaskedFamilySummary(sharedIdentifiers, maxSimilarity) {
    const parts = [];
    if (sharedIdentifiers.length > 0) {
        const labels = sharedIdentifiers
            .slice(0, 3)
            .map((i) => `${i.type}: ${maskIdentifierValue(i.type, i.value)}`);
        parts.push(`Linked via shared ${labels.join(", ")}`);
    }
    if (typeof maxSimilarity === "number" && maxSimilarity >= DNA_SIMILARITY_THRESHOLD) {
        parts.push(`${Math.round(maxSimilarity * 100)}% 3-gram text similarity`);
    }
    return parts.join("; ") || "Reports linked by Scam DNA indicators.";
}

function choosePrimaryFamily(families) {
    const statusPriority = { APPROVED: 0, PENDING: 1, REJECTED: 2 };
    return [...families].sort((a, b) => {
        const pa = statusPriority[a.status] ?? 3;
        const pb = statusPriority[b.status] ?? 3;
        if (pa !== pb)
            return pa - pb;
        return new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime();
    })[0];
}

function mergeMatchInfo(existingJson, update) {
    const prev = safeParseJson(existingJson, {});
    const matchedBy = Array.from(new Set([...(prev.matchedBy || []), ...(update.matchedBy || [])]));
    const idMap = new Map();
    for (const item of [...(prev.matchedIdentifiers || []), ...(update.matchedIdentifiers || [])]) {
        idMap.set(`${item.type}:${item.value}`, item);
    }
    const peerMap = new Map();
    for (const p of [...(prev.matchedReports || []), ...(update.matchedReports || [])]) {
        peerMap.set(p.id, p);
    }
    const maxSimilarity = Math.max(prev.maxSimilarity || 0, update.maxSimilarity || 0);
    return JSON.stringify({
        matchedBy,
        matchedIdentifiers: Array.from(idMap.values()),
        maxSimilarity: maxSimilarity > 0 ? Number(maxSimilarity.toFixed(3)) : null,
        matchedReports: Array.from(peerMap.values()).slice(0, 10),
        updatedAt: new Date().toISOString(),
    });
}

function hasEnoughTextForSimilarity(text) {
    if (!text || typeof text !== "string")
        return { eligible: false, shingles: null };
    if (text.trim().length < MIN_SIMILARITY_CHARS)
        return { eligible: false, shingles: null };
    const tokens = tokenizeText(text);
    if (tokens.length < MIN_SIMILARITY_TOKENS)
        return { eligible: false, shingles: null };
    return { eligible: true, shingles: generateShingles(tokens, 3) };
}

/**
 * Extracts Scam DNA identifiers for a ScanReport, links it with matching suspicious scans
 * via shared strong identifiers or 3-gram Jaccard similarity >= 0.5, and merges connected families.
 */
export async function linkScanReportToScamDna(scanReportId) {
    const report = await prisma.scanReport.findUnique({
        where: { id: scanReportId },
        select: {
            id: true,
            url: true,
            domain: true,
            title: true,
            targetOrg: true,
            rawText: true,
            riskScore: true,
            scamFamilyId: true,
            dnaMatchInfo: true,
            metadata: true,
        },
    });

    if (!report) {
        return { linked: false, reason: "REPORT_NOT_FOUND", matchedBy: [] };
    }
    if (!isSuspiciousForDna(report)) {
        return { linked: false, reason: "NOT_SUSPICIOUS", matchedBy: [] };
    }

    const parsedMeta = safeParseJson(report.metadata, {});
    const extracted = extractScamIdentifiers({
        url: report.url,
        domain: report.domain,
        text: report.rawText,
        contactEmails: Array.isArray(parsedMeta?.contactEmails) ? parsedMeta.contactEmails : [],
    });

    // Persist normalized Identifier rows & ScanIdentifier links
    const myIdentifiers = [];
    for (const item of extracted) {
        const idRow = await prisma.identifier.upsert({
            where: { type_value: { type: item.type, value: item.value } },
            update: {},
            create: { type: item.type, value: item.value },
        });
        await prisma.scanIdentifier.upsert({
            where: { scanReportId_identifierId: { scanReportId: report.id, identifierId: idRow.id } },
            update: { rawMatch: item.rawMatch || item.value },
            create: { scanReportId: report.id, identifierId: idRow.id, rawMatch: item.rawMatch || item.value },
        });
        myIdentifiers.push(idRow);
    }

    const peerMatches = new Map();
    const ensurePeer = (cand) => {
        if (!peerMatches.has(cand.id)) {
            peerMatches.set(cand.id, {
                report: cand,
                sharedIdentifiers: [],
                similarity: null,
            });
        }
        return peerMatches.get(cand.id);
    };

    // 1. Match by shared strong identifiers
    if (myIdentifiers.length > 0) {
        const sharedLinks = await prisma.scanIdentifier.findMany({
            where: {
                identifierId: { in: myIdentifiers.map((x) => x.id) },
                scanReportId: { not: report.id },
                scanReport: { riskScore: { gte: 25 } },
            },
            include: {
                identifier: { select: { type: true, value: true } },
                scanReport: {
                    select: {
                        id: true,
                        title: true,
                        domain: true,
                        riskScore: true,
                        scamFamilyId: true,
                        dnaMatchInfo: true,
                        rawText: true,
                    },
                },
            },
        });

        for (const link of sharedLinks) {
            if (!isSuspiciousForDna(link.scanReport))
                continue;
            const entry = ensurePeer(link.scanReport);
            entry.sharedIdentifiers.push({
                type: link.identifier.type,
                value: link.identifier.value,
            });
        }
    }

    // 2. Match by 3-gram Jaccard text similarity >= DNA_SIMILARITY_THRESHOLD
    const mySimData = hasEnoughTextForSimilarity(report.rawText);
    if (mySimData.eligible && mySimData.shingles) {
        const candidates = await prisma.scanReport.findMany({
            where: {
                id: { not: report.id },
                riskScore: { gte: 25 },
            },
            orderBy: { createdAt: "desc" },
            take: 200,
            select: {
                id: true,
                title: true,
                domain: true,
                riskScore: true,
                scamFamilyId: true,
                dnaMatchInfo: true,
                rawText: true,
            },
        });

        for (const cand of candidates) {
            if (!isSuspiciousForDna(cand))
                continue;
            const candSimData = hasEnoughTextForSimilarity(cand.rawText);
            if (!candSimData.eligible || !candSimData.shingles)
                continue;

            const sim = calculateJaccardSimilarity(mySimData.shingles, candSimData.shingles);
            if (sim >= DNA_SIMILARITY_THRESHOLD) {
                const entry = ensurePeer(cand);
                entry.similarity = sim;
            }
            else if (peerMatches.has(cand.id)) {
                peerMatches.get(cand.id).similarity = sim;
            }
        }
    }

    if (peerMatches.size === 0) {
        return {
            linked: false,
            reason: "NO_MATCHES",
            identifierCount: myIdentifiers.length,
            matchedBy: [],
        };
    }

    // Summarize match reasons across all linked peers
    const sharedIdMap = new Map();
    let highestSimilarity = 0;
    const matchedBySet = new Set();

    for (const match of peerMatches.values()) {
        if (match.sharedIdentifiers.length > 0) {
            matchedBySet.add("IDENTIFIER");
            for (const ident of match.sharedIdentifiers) {
                sharedIdMap.set(`${ident.type}:${ident.value}`, ident);
            }
        }
        if (typeof match.similarity === "number" && match.similarity >= DNA_SIMILARITY_THRESHOLD) {
            matchedBySet.add("TEXT_SIMILARITY");
            highestSimilarity = Math.max(highestSimilarity, match.similarity);
        }
    }

    const sharedIdentifiersList = Array.from(sharedIdMap.values());
    const matchedBy = Array.from(matchedBySet);

    const familyIdsToLoad = Array.from(
        new Set(
            [
                report.scamFamilyId,
                ...Array.from(peerMatches.values()).map((m) => m.report.scamFamilyId),
            ].filter(Boolean)
        )
    );

    const peerSummaryList = Array.from(peerMatches.values()).map((m) => ({
        id: m.report.id,
        title: maskTextIdentifiers(m.report.title || "Scholarship Scan"),
        domain: m.report.domain || null,
        similarity: m.similarity !== null ? Number(m.similarity.toFixed(3)) : null,
        sharedIdentifiers: m.sharedIdentifiers,
    }));

    // Perform family creation / joining / merging atomically inside one transaction
    const txResult = await prisma.$transaction(async (tx) => {
        const existingFamilies = familyIdsToLoad.length > 0
            ? await tx.scamFamily.findMany({
                where: { id: { in: familyIdsToLoad } },
                select: { id: true, status: true, createdAt: true, title: true, slug: true },
            })
            : [];

        let primaryFamily;
        let absorbedIds = [];

        if (existingFamilies.length === 0) {
            primaryFamily = await tx.scamFamily.create({
                data: {
                    slug: `family-${report.id.slice(-8)}-${Date.now().toString(36)}`,
                    title: buildMaskedFamilyTitle(sharedIdentifiersList, report.domain),
                    status: "PENDING",
                    summary: buildMaskedFamilySummary(sharedIdentifiersList, highestSimilarity),
                },
            });
        }
        else if (existingFamilies.length === 1) {
            primaryFamily = existingFamilies[0];
        }
        else {
            primaryFamily = choosePrimaryFamily(existingFamilies);
            absorbedIds = existingFamilies
                .filter((f) => f.id !== primaryFamily.id)
                .map((f) => f.id);

            await tx.scanReport.updateMany({
                where: { scamFamilyId: { in: absorbedIds } },
                data: { scamFamilyId: primaryFamily.id },
            });
            await tx.scamFamily.deleteMany({
                where: { id: { in: absorbedIds } },
            });
        }

        // Update current report's family & match explanation
        const reportMatchInfo = mergeMatchInfo(report.dnaMatchInfo, {
            matchedBy,
            matchedIdentifiers: sharedIdentifiersList,
            maxSimilarity: highestSimilarity,
            matchedReports: peerSummaryList,
        });
        await tx.scanReport.update({
            where: { id: report.id },
            data: {
                scamFamilyId: primaryFamily.id,
                dnaMatchInfo: reportMatchInfo,
            },
        });

        // Attach & explain on every matched peer (including newly clustered ungrouped peers)
        const currentReportSummary = {
            id: report.id,
            title: maskTextIdentifiers(report.title || "Scholarship Scan"),
            domain: report.domain || null,
        };
        for (const match of peerMatches.values()) {
            const peerMatchInfo = mergeMatchInfo(match.report.dnaMatchInfo, {
                matchedBy,
                matchedIdentifiers: match.sharedIdentifiers,
                maxSimilarity: match.similarity && match.similarity >= DNA_SIMILARITY_THRESHOLD ? match.similarity : 0,
                matchedReports: [
                    {
                        ...currentReportSummary,
                        similarity: match.similarity !== null ? Number(match.similarity.toFixed(3)) : null,
                        sharedIdentifiers: match.sharedIdentifiers,
                    },
                ],
            });
            await tx.scanReport.update({
                where: { id: match.report.id },
                data: {
                    scamFamilyId: primaryFamily.id,
                    dnaMatchInfo: peerMatchInfo,
                },
            });
        }

        return {
            familyId: primaryFamily.id,
            familyStatus: primaryFamily.status,
            mergedFamilyCount: existingFamilies.length,
        };
    });

    return {
        linked: true,
        familyId: txResult.familyId,
        familyStatus: txResult.familyStatus,
        mergedFamilyCount: txResult.mergedFamilyCount,
        matchedBy,
        matchedIdentifiers: sharedIdentifiersList,
        maxSimilarity: highestSimilarity,
        matchedCount: peerMatches.size,
    };
}

