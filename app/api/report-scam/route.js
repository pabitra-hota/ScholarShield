import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "../../../lib/prisma";
import { checkRateLimit } from "../../../lib/rate-limit";
const reportScamSchema = z.object({
    url: z.string().trim().url({ message: "Please provide a valid URL (starting with http:// or https://)" }),
    orgName: z.string().trim().optional(),
    scamType: z.enum([
        "APPLICATION_FEE",
        "IDENTITY_THEFT",
        "FAKE_ORG",
        "IMPERSONATION",
        "OTHER",
    ]),
    description: z.string().trim().min(10, { message: "Please provide a description of at least 10 characters." }),
    evidenceNotes: z.string().trim().optional(),
    reporterEmail: z.string().trim().email().optional().or(z.literal("")),
});
export async function POST(req) {
    try {
        const clientIp = req.headers.get("x-forwarded-for")?.split(",")[0] || "127.0.0.1";
        const { allowed } = checkRateLimit(`report-scam-${clientIp}`, 10, 60 * 1000);
        if (!allowed) {
            return NextResponse.json({ error: "Too many community reports submitted. Please wait before submitting again." }, { status: 429 });
        }
        const body = await req.json();
        const result = reportScamSchema.safeParse(body);
        if (!result.success) {
            return NextResponse.json({ error: result.error.errors[0]?.message || "Validation failed" }, { status: 400 });
        }
        const { url, orgName, scamType, description, evidenceNotes, reporterEmail } = result.data;
        const parsed = new URL(url);
        const domain = parsed.hostname.toLowerCase();
        // Prevent duplicate pending reports from inflating independent report counts
        const existingPending = await prisma.communityReport.findFirst({
            where: {
                domain,
                status: "PENDING_REVIEW",
            },
        });
        if (existingPending) {
            return NextResponse.json({
                success: true,
                id: existingPending.id,
                status: "PENDING_REVIEW",
                message: "A report for this domain is already recorded and pending review.",
                duplicate: true,
            });
        }
        // Save report in PENDING_REVIEW status (NOT auto-blacklisted)
        const report = await prisma.communityReport.create({
            data: {
                url,
                domain,
                orgName: orgName || null,
                scamType,
                description,
                evidenceNotes: evidenceNotes || null,
                reporterEmail: reporterEmail || null,
                status: "PENDING_REVIEW",
            },
        });
        return NextResponse.json({
            success: true,
            id: report.id,
            status: "PENDING_REVIEW",
            message: "Report submitted successfully and recorded with status PENDING_REVIEW.",
            domainPendingReview: domain,
        });
    }
    catch (err) {
        console.error("API /api/report-scam POST error:", err);
        return NextResponse.json({ error: "Failed to submit scam report" }, { status: 500 });
    }
}
export async function GET(req) {
    try {
        const status = req.nextUrl.searchParams.get("status");
        const whereClause = status ? { status } : {};
        const reports = await prisma.communityReport.findMany({
            where: whereClause,
            orderBy: { createdAt: "desc" },
            take: 50,
            // reporterEmail is deliberately omitted from all API responses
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
        return NextResponse.json({ reports });
    }
    catch (err) {
        console.error("API /api/report-scam GET error:", err);
        return NextResponse.json({ error: "Failed to fetch community reports" }, { status: 500 });
    }
}
