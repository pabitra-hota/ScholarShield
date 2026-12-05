import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import { getSessionUser } from "@/lib/auth";
import { sanitizeReportListItem } from "@/lib/mask";
export async function GET(req) {
    try {
        const viewer = await getSessionUser(req);
        const isAdmin = viewer?.role === "ADMIN";
        const { searchParams } = new URL(req.url);
        const search = searchParams.get("search")?.trim() || "";
        const verdict = searchParams.get("verdict")?.trim() || "";
        const page = Math.max(1, parseInt(searchParams.get("page") || "1", 10));
        const limit = Math.min(50, Math.max(1, parseInt(searchParams.get("limit") || "10", 10)));
        const skip = (page - 1) * limit;
        // Filter building
        // Each filter is one entry in AND, so they never overwrite each other
        const filters = [];
        const validVerdicts = ["SAFE", "SUSPICIOUS", "HIGH_RISK", "LOWER_RISK", "MODERATE_RISK", "CRITICAL_RISK"];
        if (verdict && validVerdicts.includes(verdict.toUpperCase())) {
            const v = verdict.toUpperCase();
            // Handle mapping if older records used SAFE / SUSPICIOUS
            if (v === "LOWER_RISK") {
                filters.push({ OR: [{ verdict: "LOWER_RISK" }, { verdict: "SAFE" }] });
            }
            else if (v === "MODERATE_RISK") {
                filters.push({ OR: [{ verdict: "MODERATE_RISK" }, { verdict: "SUSPICIOUS" }] });
            }
            else {
                filters.push({ verdict: v });
            }
        }
        if (search) {
            // PostgreSQL is case-sensitive unless we ask for "insensitive"
            const match = { contains: search, mode: "insensitive" };
            filters.push({
                OR: [{ title: match }, { domain: match }, { targetOrg: match }, { summary: match }],
            });
        }
        const where = { AND: filters };
        const [total, reports] = await Promise.all([
            prisma.scanReport.count({ where }),
            prisma.scanReport.findMany({
                where,
                orderBy: { createdAt: "desc" },
                skip,
                take: limit,
                select: {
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
                    createdAt: true,
                },
            }),
        ]);
        const formattedReports = reports.map((r) => {
            let reasons = [];
            try {
                reasons = JSON.parse(r.topReasons);
            }
            catch {
                reasons = [];
            }
            return sanitizeReportListItem({
                ...r,
                topReasons: reasons,
            }, isAdmin);
        });
        return NextResponse.json({
            reports: formattedReports,
            pagination: {
                page,
                limit,
                total,
                totalPages: Math.ceil(total / limit),
            },
        });
    }
    catch (err) {
        console.error("API /api/reports error:", err);
        return NextResponse.json({ error: "Failed to retrieve scan reports" }, { status: 500 });
    }
}
