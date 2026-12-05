import { prisma } from "../lib/prisma";
import { computeContentHash, extractIdentifiers } from "../lib/scam-dna";
import { linkScanToScamFamily } from "../lib/scam-dna-db";

/**
 * Backfills Scam DNA identifiers and family links for existing ScanReport rows.
 * Safe to run multiple times: skips scans that already have a contentHash or family link.
 */
async function backfillScamDna() {
    const reports = await prisma.scanReport.findMany({
        orderBy: { createdAt: "asc" },
        select: {
            id: true,
            url: true,
            domain: true,
            title: true,
            targetOrg: true,
            rawText: true,
            riskScore: true,
            contentHash: true,
            familyId: true,
            _count: { select: { identifiers: true } },
        },
    });

    let updated = 0;
    let linked = 0;

    for (const report of reports) {
        const hash = report.contentHash || computeContentHash({
            url: report.url || "",
            text: report.rawText || "",
        });

        // Skip duplicates of an already-processed scan so counts never inflate
        const earlierDuplicate = await prisma.scanReport.findFirst({
            where: {
                contentHash: hash,
                id: { not: report.id },
                createdAt: { lte: report.createdAt },
            },
            select: { id: true },
        });

        if (!report.contentHash) {
            await prisma.scanReport.update({
                where: { id: report.id },
                data: { contentHash: hash },
            });
            updated++;
        }

        if (earlierDuplicate || report.riskScore < 25 || report.familyId || report._count.identifiers > 0) {
            continue;
        }

        const extracted = extractIdentifiers({
            url: report.url || "",
            domain: report.domain || "",
            text: report.rawText || "",
        });

        const familyResult = await linkScanToScamFamily({
            scanId: report.id,
            title: report.title,
            targetOrg: report.targetOrg,
            riskScore: report.riskScore,
            fullText: report.rawText,
            contentHash: hash,
            extractedIdentifiers: extracted,
            skipDuplicateCheck: true,
        });

        if (familyResult?.familyId) {
            linked++;
        }
    }

    const totalFamilies = await prisma.scamFamily.count();
    console.log(`Scam DNA backfill finished. Processed: ${reports.length}, hashed: ${updated}, newly linked: ${linked}, total families: ${totalFamilies}`);
}

backfillScamDna()
    .catch((err) => {
        console.error("Scam DNA backfill failed:", err);
        process.exit(1);
    })
    .finally(async () => {
        await prisma.$disconnect();
    });

