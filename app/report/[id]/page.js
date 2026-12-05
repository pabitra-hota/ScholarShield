import { notFound } from "next/navigation";
import { prisma } from "@/lib/prisma";
import { getServerSessionUser } from "@/lib/auth";
import { maskTextIdentifiers, sanitizeScanReportForViewer, sanitizeDnaDataForViewer } from "@/lib/mask";
import { MAX_CONTRIBUTIONS } from "@/lib/risk";
import { classifyRiskLevel } from "@/lib/types";
import { ReportView } from "@/components/report-view";
export async function generateMetadata({ params }) {
    const { id } = await params;
    const [report, viewer] = await Promise.all([
        prisma.scanReport.findUnique({
            where: { id },
            select: { title: true, riskScore: true, verdict: true, domain: true },
        }),
        getServerSessionUser(),
    ]);
    if (!report) {
        return { title: "Report Not Found — ScholarShield" };
    }
    const isAdmin = viewer?.role === "ADMIN";
    const safeTitle = isAdmin ? report.title : maskTextIdentifiers(report.title);
    const level = classifyRiskLevel(report.riskScore);
    return {
        title: `${safeTitle || "Scholarship Scan"} (${level}) — ScholarShield Report`,
        description: `ScholarShield verification result for ${report.domain || "scholarship"}: ${level}.`,
    };
}
/** Default analyzer result when JSON parsing fails */
function defaultAnalyzerResult(name, maxContribution) {
    return {
        analyzerName: name,
        rawScore: 0,
        score: 0,
        maxContribution,
        scoreContribution: 0,
        flags: [],
        evidence: [],
    };
}
export default async function ReportPage({ params }) {
    const { id } = await params;
    const [report, viewer] = await Promise.all([
        prisma.scanReport.findUnique({
            where: { id },
            include: {
                scamFamily: {
                    select: {
                        id: true,
                        slug: true,
                        title: true,
                        status: true,
                        summary: true,
                        reports: {
                            orderBy: { createdAt: "desc" },
                            take: 20,
                            select: {
                                id: true,
                                title: true,
                                domain: true,
                                riskScore: true,
                                createdAt: true,
                            },
                        },
                    },
                },
                identifiers: {
                    include: {
                        identifier: {
                            select: {
                                id: true,
                                type: true,
                                value: true,
                            },
                        },
                    },
                },
            },
        }),
        getServerSessionUser(),
    ]);
    if (!report) {
        notFound();
    }
    const isAdmin = viewer?.role === "ADMIN";
    // Parse JSON fields stored in SQLite
    let topReasons = [];
    let analyzerResults = {
        domain: defaultAnalyzerResult("Domain Analyzer", MAX_CONTRIBUTIONS.domain),
        payment: defaultAnalyzerResult("Payment Demand Analyzer", MAX_CONTRIBUTIONS.payment),
        fakeOrg: defaultAnalyzerResult("Organization Verification", MAX_CONTRIBUTIONS.fakeOrg),
        content: defaultAnalyzerResult("Copied Content Analyzer", MAX_CONTRIBUTIONS.content),
        language: defaultAnalyzerResult("Suspicious Language Analyzer", MAX_CONTRIBUTIONS.language),
    };
    let flags = [];
    let metadata = {};
    let dnaMatchInfo = null;
    try {
        topReasons = JSON.parse(report.topReasons);
    }
    catch {
        topReasons = [];
    }
    try {
        analyzerResults = JSON.parse(report.analyzerResults);
    }
    catch {
        // fallback default
    }
    try {
        flags = JSON.parse(report.flags);
    }
    catch {
        flags = [];
    }
    try {
        metadata = report.metadata ? JSON.parse(report.metadata) : {};
    }
    catch {
        metadata = {};
    }
    try {
        dnaMatchInfo = report.dnaMatchInfo ? JSON.parse(report.dnaMatchInfo) : null;
    }
    catch {
        dnaMatchInfo = null;
    }
    const siblingReports = (report.scamFamily?.reports || []).filter((r) => r.id !== report.id);
    const rawMatchedIdentifiers = Array.isArray(dnaMatchInfo?.matchedIdentifiers)
        ? dnaMatchInfo.matchedIdentifiers
        : [];
    const dnaData = report.scamFamily || rawMatchedIdentifiers.length > 0
        ? {
            family: report.scamFamily
                ? {
                    id: report.scamFamily.id,
                    slug: report.scamFamily.slug,
                    title: report.scamFamily.title,
                    status: report.scamFamily.status,
                    summary: report.scamFamily.summary,
                    canViewPublicFamily: report.scamFamily.status === "APPROVED",
                    memberCount: (report.scamFamily.reports || []).length,
                }
                : null,
            matchedBy: Array.isArray(dnaMatchInfo?.matchedBy) ? dnaMatchInfo.matchedBy : [],
            matchedIdentifiers: rawMatchedIdentifiers,
            maxSimilarity: typeof dnaMatchInfo?.maxSimilarity === "number" ? dnaMatchInfo.maxSimilarity : null,
            linkedReports: siblingReports.map((r) => ({
                id: r.id,
                title: r.title,
                domain: r.domain,
                riskScore: r.riskScore,
                verdict: classifyRiskLevel(r.riskScore),
                createdAt: r.createdAt instanceof Date ? r.createdAt.toISOString() : String(r.createdAt),
            })),
            extractedIdentifiers: (report.identifiers || []).map((si) => ({
                type: si.identifier.type,
                value: si.identifier.value,
            })),
        }
        : null;
    const safeDnaData = sanitizeDnaDataForViewer(dnaData, isAdmin);
    const reportForViewer = {
        ...report,
        verdict: classifyRiskLevel(report.riskScore),
        confidence: report.confidence,
        topReasons,
        analyzerResults,
        flags,
        metadata,
        createdAt: report.createdAt.toISOString(),
    };
    delete reportForViewer.dnaMatchInfo;
    delete reportForViewer.identifiers;
    delete reportForViewer.scamFamily;
    const safeReport = sanitizeScanReportForViewer(reportForViewer, isAdmin);
    return (<div className="w-full px-4 sm:px-6 lg:px-8 py-10">
      <ReportView report={safeReport} dnaData={safeDnaData} isAdminView={isAdmin}/>
    </div>);
}
