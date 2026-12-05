import { prisma } from "./prisma";
import { classifyRiskLevel } from "./types";

export const CATEGORY_LABELS = {
    PAYMENT: "Payment Demands",
    DOMAIN: "Domain & Brand",
    FAKE_ORG: "Fake Org & Contacts",
    CONTENT: "Plagiarized Text",
    LANGUAGE: "High-Pressure Language",
};

/**
 * Computes summary KPIs and Recharts datasets from a single consistent array of ScanReport rows.
 */
export function buildDashboardStats(reports) {
    const totalScans = reports.length;
    let lowerCount = 0;
    let moderateCount = 0;
    let highRiskCount = 0;
    let criticalCount = 0;

    for (const r of reports) {
        const level = classifyRiskLevel(r.riskScore);
        if (level === "LOWER_RISK")
            lowerCount++;
        else if (level === "MODERATE_RISK")
            moderateCount++;
        else if (level === "HIGH_RISK")
            highRiskCount++;
        else
            criticalCount++;
    }

    const flaggedCount = moderateCount + highRiskCount + criticalCount;
    const flaggedPercentage = totalScans > 0 ? Math.round((flaggedCount / totalScans) * 100) : 0;
    const totalScoreSum = reports.reduce((acc, curr) => acc + curr.riskScore, 0);
    const averageRiskScore = totalScans > 0 ? Math.round(totalScoreSum / totalScans) : 0;

    const riskDistribution = [
        { name: "Lower Risk", value: lowerCount, color: "#10b981" },
        { name: "Moderate Risk", value: moderateCount, color: "#f59e0b" },
        { name: "High Risk", value: highRiskCount, color: "#ef4444" },
        { name: "Critical Risk", value: criticalCount, color: "#dc2626" },
    ];

    const categoryCounts = {
        [CATEGORY_LABELS.PAYMENT]: 0,
        [CATEGORY_LABELS.DOMAIN]: 0,
        [CATEGORY_LABELS.FAKE_ORG]: 0,
        [CATEGORY_LABELS.CONTENT]: 0,
        [CATEGORY_LABELS.LANGUAGE]: 0,
    };

    for (const report of reports) {
        try {
            const parsedFlags = JSON.parse(report.flags);
            for (const flag of parsedFlags) {
                const label = CATEGORY_LABELS[flag.category];
                if (label) {
                    categoryCounts[label]++;
                }
            }
        }
        catch {
            // ignore parse errors
        }
    }

    const categoriesChart = Object.entries(categoryCounts).map(([category, count]) => ({
        category,
        count,
    }));

    const timelineMap = new Map();
    for (const r of reports) {
        const dateStr = new Date(r.createdAt).toLocaleDateString("en-US", { month: "short", day: "numeric" });
        const current = timelineMap.get(dateStr) || { date: dateStr, safe: 0, flagged: 0, total: 0 };
        current.total++;
        if (classifyRiskLevel(r.riskScore) === "LOWER_RISK")
            current.safe++;
        else
            current.flagged++;
        timelineMap.set(dateStr, current);
    }
    const timelineChart = Array.from(timelineMap.values());

    return {
        summary: {
            totalScans,
            safeCount: lowerCount,
            suspiciousCount: moderateCount,
            highRiskCount: highRiskCount + criticalCount,
            flaggedCount,
            flaggedPercentage,
            averageRiskScore,
        },
        charts: {
            riskDistribution,
            categoriesChart,
            timelineChart,
        },
    };
}

/**
 * Fetches all ScanReports (minimal columns) and builds consistent dashboard stats.
 */
export async function getDashboardStats() {
    const reports = await prisma.scanReport.findMany({
        select: {
            riskScore: true,
            flags: true,
            createdAt: true,
        },
        orderBy: { createdAt: "asc" },
    });
    return buildDashboardStats(reports);
}
