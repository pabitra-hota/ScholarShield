import { notFound } from "next/navigation";
import { prisma } from "@/lib/prisma";
import { getServerSessionUser } from "@/lib/auth";
import { maskTextIdentifiers, sanitizeScanReportForViewer } from "@/lib/mask";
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
    const formattedReport = {
        ...report,
        verdict: classifyRiskLevel(report.riskScore),
        confidence: report.confidence,
        topReasons,
        analyzerResults,
        flags,
        metadata,
        createdAt: report.createdAt.toISOString(),
    };
    const safeReport = sanitizeScanReportForViewer(formattedReport, isAdmin);
    return (<div className="w-full px-4 sm:px-6 lg:px-8 py-10">
      <ReportView report={safeReport} isAdminView={isAdmin}/>
    </div>);
}
