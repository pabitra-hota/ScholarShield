import { prisma } from "@/lib/prisma";
import { getServerSessionUser } from "@/lib/auth";
import { sanitizeReportListItem } from "@/lib/mask";
import { getDashboardStats } from "@/lib/stats";
import { DashboardCharts } from "@/components/dashboard-charts";
import { DashboardTable } from "@/components/dashboard-table";
import { ShieldCheck, ShieldAlert, AlertTriangle, Activity, BarChart3 } from "lucide-react";
import { classifyRiskLevel } from "@/lib/types";
export const metadata = {
    title: "Scam Detection Analytics Dashboard — ScholarShield",
    description: "Explore scholarship scam statistics, risk score distributions, and comprehensive historical scan logs.",
};
export const dynamic = "force-dynamic";
export default async function DashboardPage() {
    // 1. Fetch aggregate statistics (rawText and metadata are omitted from DB select)
    const [stats, recentReports, viewer] = await Promise.all([
        getDashboardStats(),
        prisma.scanReport.findMany({
            orderBy: { createdAt: "desc" },
            take: 100,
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
        getServerSessionUser(),
    ]);
    const isAdmin = viewer?.role === "ADMIN";
    const { totalScans, safeCount: lowerCount, flaggedCount, flaggedPercentage, averageRiskScore: avgRiskScore } = stats.summary;
    // 2. Format recent reports for table
    const formattedReports = recentReports.map((r) => {
        let topReasons = [];
        try {
            topReasons = JSON.parse(r.topReasons);
        }
        catch {
            topReasons = [];
        }
        return sanitizeReportListItem({
            id: r.id,
            url: r.url,
            domain: r.domain,
            title: r.title,
            targetOrg: r.targetOrg,
            riskScore: r.riskScore,
            verdict: classifyRiskLevel(r.riskScore),
            confidence: r.confidence,
            summary: r.summary,
            topReasons,
            createdAt: r.createdAt.toISOString(),
        }, isAdmin);
    });
    return (<div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-10 space-y-10">
      {/* Header */}
      <div className="space-y-1.5">
        <div className="inline-flex items-center gap-2 px-3 py-1 rounded-md bg-accent text-accent-foreground text-xs font-semibold">
          <BarChart3 className="w-4 h-4 text-primary"/>
          Real-Time Intelligence Dashboard
        </div>
        <h1 className="text-3xl sm:text-[34px] font-bold text-foreground tracking-tight">
          Scholarship Risk Analytics
        </h1>
        <p className="text-[15px] text-muted-foreground">
          Aggregated scan metrics, risk distributions, and searchable verification logs.
        </p>
      </div>

      {/* Metric Cards Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
        <div className="p-6 rounded-xl bg-card border border-border shadow-sm space-y-2">
          <div className="flex items-center justify-between text-muted-foreground">
            <span className="text-xs font-semibold uppercase tracking-wider">Total Scans</span>
            <Activity className="w-4 h-4 text-primary"/>
          </div>
          <div className="text-3xl font-bold text-foreground">{totalScans}</div>
          <p className="text-xs text-muted-foreground">Verified scholarship evaluations</p>
        </div>

        <div className="p-6 rounded-xl bg-card border border-border shadow-sm space-y-2">
          <div className="flex items-center justify-between text-muted-foreground">
            <span className="text-xs font-semibold uppercase tracking-wider">Scam Flag Rate</span>
            <AlertTriangle className="w-4 h-4 text-red-500"/>
          </div>
          <div className="text-3xl font-bold text-red-600 dark:text-red-400">
            {flaggedPercentage}%
          </div>
          <p className="text-xs text-muted-foreground">{flaggedCount} opportunities flagged</p>
        </div>

        <div className="p-6 rounded-xl bg-card border border-border shadow-sm space-y-2">
          <div className="flex items-center justify-between text-muted-foreground">
            <span className="text-xs font-semibold uppercase tracking-wider">Lower Risk</span>
            <ShieldCheck className="w-4 h-4 text-emerald-500"/>
          </div>
          <div className="text-3xl font-bold text-emerald-600 dark:text-emerald-400">
            {lowerCount}
          </div>
          <p className="text-xs text-muted-foreground">Standard verification recommended</p>
        </div>

        <div className="p-6 rounded-xl bg-card border border-border shadow-sm space-y-2">
          <div className="flex items-center justify-between text-muted-foreground">
            <span className="text-xs font-semibold uppercase tracking-wider">Avg Risk Score</span>
            <ShieldAlert className="w-4 h-4 text-amber-500"/>
          </div>
          <div className="text-3xl font-bold text-foreground">
            {avgRiskScore}
            <span className="text-sm font-normal text-muted-foreground">/100</span>
          </div>
          <p className="text-xs text-muted-foreground">Across all analyzed samples</p>
        </div>
      </div>

      {/* Visual Charts */}
      <DashboardCharts charts={stats.charts}/>

      {/* Searchable History Table */}
      <DashboardTable initialReports={formattedReports}/>
    </div>);
}
