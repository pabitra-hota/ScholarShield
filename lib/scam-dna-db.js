import { revalidatePath } from "next/cache";
import { prisma } from "./prisma";
import {
    IDENTIFIER_LABELS,
    computeTextSimilarity,
    maskTextIdentifiers,
} from "./scam-dna";

const LATEST_SCAN_COMPARE_LIMIT = 500;
const MIN_RISK_SCORE = 25;
const JACCARD_THRESHOLD = 0.5;

function safeRevalidateFamily(familyId) {
    try {
        revalidatePath("/family");
        if (familyId) {
            revalidatePath(`/family/${familyId}`);
        }
    } catch {
        // Running outside Next.js request context (e.g. Vitest or backfill CLI)
    }
}

function parseJsonSafe(raw, fallback) {
    if (!raw) return fallback;
    try {
        return JSON.parse(raw);
    } catch {
        return fallback;
    }
}

function buildFamilyTitle(scans, identifiers) {
    const orgs = Array.from(
        new Set(
            scans
                .map((s) => maskTextIdentifiers((s.targetOrg || "").trim()))
                .filter(Boolean)
        )
    );
    if (orgs.length > 0) {
        return orgs.slice(0, 2).join(" / ");
    }
    const primary = identifiers[0];
    if (primary) {
        return `Cluster via ${IDENTIFIER_LABELS[primary.type] || primary.type} (${primary.maskedValue})`;
    }
    return "Cluster via near-identical text";
}

function dedupeEdges(edges) {
    const seen = new Set();
    const result = [];
    for (const edge of edges) {
        const key = `${edge.fromScanId}|${edge.toScanId}|${edge.kind}|${edge.reason}`;
        if (!seen.has(key)) {
            seen.add(key);
            result.push(edge);
        }
    }
    return result;
}

/**
 * Links an analyzed ScanReport into a ScamFamily if:
 * - riskScore >= 25
 * - it is not an identical duplicate submission (same contentHash)
 * - it shares an Identifier OR 3-gram Jaccard similarity >= 0.5 with at least one
 *   of the latest 500 eligible scans.
 * Merges families inside a Prisma transaction if the new scan bridges two families.
 */
export async function linkScanToScamFamily({
    scanId,
    title,
    targetOrg,
    riskScore,
    fullText,
    contentHash,
    extractedIdentifiers = [],
    skipDuplicateCheck = false,
}) {
    if (riskScore < MIN_RISK_SCORE) {
        return { familyId: null, reason: null, skipped: "BELOW_THRESHOLD" };
    }

    // Prevent identical re-submissions from inflating member counts
    if (!skipDuplicateCheck && contentHash) {
        const duplicate = await prisma.scanReport.findFirst({
            where: {
                contentHash,
                id: { not: scanId },
            },
            orderBy: { createdAt: "asc" },
            select: {
                id: true,
                familyId: true,
                familyReason: true,
            },
        });
        if (duplicate) {
            return {
                familyId: null,
                duplicateOfId: duplicate.id,
                duplicateFamilyId: duplicate.familyId,
                reason: duplicate.familyReason,
                skipped: "DUPLICATE_SUBMISSION",
            };
        }
    }

    // Persist extracted identifiers for this scan
    for (const ident of extractedIdentifiers) {
        await prisma.identifier.upsert({
            where: {
                scanReportId_type_value: {
                    scanReportId: scanId,
                    type: ident.type,
                    value: ident.value,
                },
            },
            update: { maskedValue: ident.maskedValue },
            create: {
                scanReportId: scanId,
                type: ident.type,
                value: ident.value,
                maskedValue: ident.maskedValue,
            },
        });
    }

    // Track matched scans and reasons: scanId -> array of link edges
    const matchedReasonsByScan = new Map();
    const matchedScanMeta = new Map();

    // 1. Match by shared identifiers
    if (extractedIdentifiers.length > 0) {
        const identMatches = await prisma.identifier.findMany({
            where: {
                scanReportId: { not: scanId },
                OR: extractedIdentifiers.map((i) => ({ type: i.type, value: i.value })),
                scanReport: { riskScore: { gte: MIN_RISK_SCORE } },
            },
            include: {
                scanReport: {
                    select: {
                        id: true,
                        familyId: true,
                        title: true,
                        targetOrg: true,
                        createdAt: true,
                    },
                },
            },
        });

        for (const m of identMatches) {
            const label = IDENTIFIER_LABELS[m.type] || m.type;
            const reason = `Shared ${label}: ${m.maskedValue}`;
            if (!matchedReasonsByScan.has(m.scanReportId)) {
                matchedReasonsByScan.set(m.scanReportId, []);
            }
            matchedReasonsByScan.get(m.scanReportId).push({
                fromScanId: scanId,
                toScanId: m.scanReportId,
                kind: m.type,
                reason,
            });
            matchedScanMeta.set(m.scanReportId, m.scanReport);
        }
    }

    // 2. Match by 3-gram Jaccard similarity >= 0.5 against latest 500 eligible scans
    const recentEligible = await prisma.scanReport.findMany({
        where: {
            id: { not: scanId },
            riskScore: { gte: MIN_RISK_SCORE },
        },
        orderBy: { createdAt: "desc" },
        take: LATEST_SCAN_COMPARE_LIMIT,
        select: {
            id: true,
            familyId: true,
            title: true,
            targetOrg: true,
            rawText: true,
            createdAt: true,
        },
    });

    for (const candidate of recentEligible) {
        const sim = computeTextSimilarity(fullText || "", candidate.rawText || "");
        if (sim >= JACCARD_THRESHOLD) {
            const pct = Math.round(sim * 100);
            const reason = `Text similarity: ${pct}%`;
            if (!matchedReasonsByScan.has(candidate.id)) {
                matchedReasonsByScan.set(candidate.id, []);
            }
            matchedReasonsByScan.get(candidate.id).push({
                fromScanId: scanId,
                toScanId: candidate.id,
                kind: "TEXT_SIMILARITY",
                reason,
            });
            matchedScanMeta.set(candidate.id, candidate);
        }
    }

    // No matches yet -> a single scan never forms a 1-member family
    if (matchedReasonsByScan.size === 0) {
        return { familyId: null, reason: null };
    }

    const allEdges = [];
    for (const edges of matchedReasonsByScan.values()) {
        allEdges.push(...edges);
    }
    const primaryReason = allEdges[0]?.reason || "Automated pattern match";

    const matchedFamilyIds = Array.from(
        new Set(
            Array.from(matchedScanMeta.values())
                .map((s) => s.familyId)
                .filter(Boolean)
        )
    );
    const unassignedMatchedScanIds = Array.from(matchedScanMeta.values())
        .filter((s) => !s.familyId)
        .map((s) => s.id);

    // 3. Create, join, or merge families atomically inside a transaction
    const finalFamilyId = await prisma.$transaction(async (tx) => {
        if (matchedFamilyIds.length === 0) {
            // First link between standalone eligible scans -> create a new 2+ member family
            const participatingIds = [scanId, ...unassignedMatchedScanIds];
            const participatingScans = [
                { title, targetOrg },
                ...Array.from(matchedScanMeta.values()),
            ];
            const family = await tx.scamFamily.create({
                data: {
                    title: buildFamilyTitle(participatingScans, extractedIdentifiers),
                    links: JSON.stringify(dedupeEdges(allEdges)),
                },
            });

            await tx.scanReport.update({
                where: { id: scanId },
                data: { familyId: family.id, familyReason: primaryReason },
            });

            for (const otherId of unassignedMatchedScanIds) {
                const otherReason = matchedReasonsByScan.get(otherId)?.[0]?.reason || primaryReason;
                await tx.scanReport.update({
                    where: { id: otherId },
                    data: { familyId: family.id, familyReason: otherReason },
                });
            }

            await tx.identifier.updateMany({
                where: { scanReportId: { in: participatingIds } },
                data: { familyId: family.id },
            });

            return family.id;
        }

        // One or more existing families matched -> merge into the earliest family
        const existingFamilies = await tx.scamFamily.findMany({
            where: { id: { in: matchedFamilyIds } },
            orderBy: { createdAt: "asc" },
        });
        const survivor = existingFamilies[0];
        const absorbedIds = existingFamilies.slice(1).map((f) => f.id);

        const combinedLinks = [];
        let combinedMeToo = 0;
        for (const fam of existingFamilies) {
            combinedLinks.push(...parseJsonSafe(fam.links, []));
            combinedMeToo += fam.meTooCount || 0;
        }
        combinedLinks.push(...allEdges);

        if (absorbedIds.length > 0) {
            await tx.scanReport.updateMany({
                where: { familyId: { in: absorbedIds } },
                data: { familyId: survivor.id },
            });
            await tx.identifier.updateMany({
                where: { familyId: { in: absorbedIds } },
                data: { familyId: survivor.id },
            });
            await tx.scamFamily.deleteMany({
                where: { id: { in: absorbedIds } },
            });
        }

        const newlyAssignedIds = [scanId, ...unassignedMatchedScanIds];
        await tx.scanReport.update({
            where: { id: scanId },
            data: { familyId: survivor.id, familyReason: primaryReason },
        });

        for (const otherId of unassignedMatchedScanIds) {
            const otherReason = matchedReasonsByScan.get(otherId)?.[0]?.reason || primaryReason;
            await tx.scanReport.update({
                where: { id: otherId },
                data: { familyId: survivor.id, familyReason: otherReason },
            });
        }

        await tx.identifier.updateMany({
            where: { scanReportId: { in: newlyAssignedIds } },
            data: { familyId: survivor.id },
        });

        await tx.scamFamily.update({
            where: { id: survivor.id },
            data: {
                links: JSON.stringify(dedupeEdges(combinedLinks)),
                meTooCount: combinedMeToo,
            },
        });

        return survivor.id;
    });

    safeRevalidateFamily(finalFamilyId);
    for (const oldId of matchedFamilyIds) {
        if (oldId !== finalFamilyId) safeRevalidateFamily(oldId);
    }

    return {
        familyId: finalFamilyId,
        reason: primaryReason,
    };
}

/**
 * Returns strictly masked ScamFamily details safe for public pages, modals, and APIs.
 * Never returns rawScan text or unmasked phone numbers, UPI IDs, or emails.
 */
export async function getMaskedFamilyData(familyId) {
    if (!familyId) return null;

    const family = await prisma.scamFamily.findUnique({
        where: { id: familyId },
        include: {
            scans: {
                orderBy: { createdAt: "asc" },
                select: {
                    id: true,
                    url: true,
                    domain: true,
                    title: true,
                    targetOrg: true,
                    riskScore: true,
                    verdict: true,
                    familyReason: true,
                    createdAt: true,
                },
            },
            identifiers: {
                select: {
                    id: true,
                    type: true,
                    maskedValue: true,
                    scanReportId: true,
                },
            },
        },
    });

    if (!family) return null;

    const orgNames = Array.from(
        new Set(
            family.scans
                .map((s) => maskTextIdentifiers((s.targetOrg || "").trim()))
                .filter(Boolean)
        )
    );

    // Group identifiers and mark which ones appear across 2+ scans
    const identGroups = new Map();
    for (const ident of family.identifiers) {
        const key = `${ident.type}:${ident.maskedValue}`;
        if (!identGroups.has(key)) {
            identGroups.set(key, {
                type: ident.type,
                maskedValue: ident.maskedValue,
                scanIds: new Set(),
            });
        }
        identGroups.get(key).scanIds.add(ident.scanReportId);
    }

    const identifiers = Array.from(identGroups.values())
        .map((g) => ({
            type: g.type,
            maskedValue: g.maskedValue,
            scanCount: g.scanIds.size,
            shared: g.scanIds.size >= 2,
        }))
        .sort((a, b) => b.scanCount - a.scanCount);

    const sharedIdentifiers = identifiers.filter((i) => i.shared);

    const members = family.scans.map((s) => ({
        id: s.id,
        title: maskTextIdentifiers(s.title || "Scholarship Verification Scan"),
        targetOrg: s.targetOrg ? maskTextIdentifiers(s.targetOrg) : null,
        domain: s.domain || null,
        riskScore: s.riskScore,
        verdict: s.verdict,
        matchReason: s.familyReason ? maskTextIdentifiers(s.familyReason) : null,
        createdAt: s.createdAt.toISOString(),
    }));

    const rawEdges = parseJsonSafe(family.links, []);
    const memberIdSet = new Set(members.map((m) => m.id));
    const links = rawEdges
        .filter((e) => memberIdSet.has(e.fromScanId) && memberIdSet.has(e.toScanId))
        .map((e) => ({
            fromScanId: e.fromScanId,
            toScanId: e.toScanId,
            kind: e.kind,
            reason: maskTextIdentifiers(e.reason || ""),
        }));

    return {
        id: family.id,
        title: maskTextIdentifiers(family.title),
        notice: "Automated match, not verified",
        memberCount: members.length,
        meTooCount: family.meTooCount,
        orgNames,
        sharedIdentifiers,
        identifiers,
        members,
        links,
        createdAt: family.createdAt.toISOString(),
        updatedAt: family.updatedAt.toISOString(),
    };
}

/**
 * Lists all ScamFamilies with masked summaries for /family.
 */
export async function listMaskedFamilies() {
    const families = await prisma.scamFamily.findMany({
        orderBy: { updatedAt: "desc" },
        include: {
            scans: {
                orderBy: { createdAt: "desc" },
                select: {
                    id: true,
                    targetOrg: true,
                    domain: true,
                    riskScore: true,
                    createdAt: true,
                },
            },
            identifiers: {
                select: {
                    type: true,
                    maskedValue: true,
                    scanReportId: true,
                },
            },
        },
    });

    return families
        .filter((f) => f.scans.length >= 2)
        .map((f) => {
            const orgNames = Array.from(
                new Set(
                    f.scans
                        .map((s) => maskTextIdentifiers((s.targetOrg || "").trim()))
                        .filter(Boolean)
                )
            );
            const seenIdents = new Map();
            for (const i of f.identifiers) {
                const k = `${i.type}:${i.maskedValue}`;
                if (!seenIdents.has(k)) {
                    seenIdents.set(k, { type: i.type, maskedValue: i.maskedValue, scanIds: new Set() });
                }
                seenIdents.get(k).scanIds.add(i.scanReportId);
            }
            const sharedIdentifiers = Array.from(seenIdents.values())
                .filter((x) => x.scanIds.size >= 2)
                .map((x) => ({ type: x.type, maskedValue: x.maskedValue }));

            const maxRiskScore = Math.max(...f.scans.map((s) => s.riskScore));

            return {
                id: f.id,
                title: maskTextIdentifiers(f.title),
                notice: "Automated match, not verified",
                memberCount: f.scans.length,
                meTooCount: f.meTooCount,
                maxRiskScore,
                orgNames,
                sharedIdentifiers,
                updatedAt: f.updatedAt.toISOString(),
            };
        });
}

