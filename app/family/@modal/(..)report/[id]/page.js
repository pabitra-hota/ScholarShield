import { notFound } from "next/navigation";
import { AlertTriangle, Calendar, ExternalLink, Globe, ShieldAlert } from "lucide-react";
import { prisma } from "@/lib/prisma";
import { classifyRiskLevel, riskLevelLabel } from "@/lib/types";
import { maskAtIdentifier, maskTextIdentifiers } from "@/lib/scam-dna";
import { FamilyModal } from "@/components/family-modal";

// Syllabus: Intercepting Route (..)report/[id] inside @modal parallel slot (rawText never loaded)
export default async function FamilyReportSummaryModal({ params }) {
    const { id } = await params;

    const report = await prisma.scanReport.findUnique({
        where: { id },
        select: {
            id: true,
            domain: true,
            title: true,
            targetOrg: true,
            riskScore: true,
            verdict: true,
            summary: true,
            topReasons: true,
            metadata: true,
            familyReason: true,
            createdAt: true,
        },
    });

    if (!report) {
        notFound();
    }

    let topReasons = [];
    try {
        const parsed = JSON.parse(report.topReasons || "[]");
        if (Array.isArray(parsed)) {
            topReasons = parsed.map((r) => maskTextIdentifiers(String(r)));
        }
    } catch {
        topReasons = [];
    }

    let maskedEmails = [];
    try {
        const meta = report.metadata ? JSON.parse(report.metadata) : {};
        if (Array.isArray(meta.contactEmails)) {
            maskedEmails = meta.contactEmails.map((em) => maskAtIdentifier(String(em).toLowerCase()));
        }
    } catch {
        maskedEmails = [];
    }

    const level = classifyRiskLevel(report.riskScore);
    const safeTitle = maskTextIdentifiers(report.title || "Scholarship Verification Report");
    const safeOrg = report.targetOrg ? maskTextIdentifiers(report.targetOrg) : null;
    const safeSummary = maskTextIdentifiers(report.summary);
    const safeMatchReason = report.familyReason ? maskTextIdentifiers(report.familyReason) : null;

    return (
        <FamilyModal title={safeTitle}>
            <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="px-2.5 py-0.5 rounded-full bg-rose-500/15 text-rose-700 dark:text-rose-300 font-bold">
                    {riskLevelLabel(level)} ({report.riskScore}/100)
                </span>
                <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full bg-amber-500/10 text-amber-700 dark:text-amber-300 font-semibold">
                    <ShieldAlert className="w-3 h-3" />
                    Automated match, not verified
                </span>
                <span className="text-muted-foreground inline-flex items-center gap-1">
                    <Calendar className="w-3 h-3" />
                    {new Date(report.createdAt).toLocaleDateString("en-US", {
                        month: "short",
                        day: "numeric",
                        year: "numeric",
                    })}
                </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                {report.domain && (
                    <div className="p-3 rounded-xl bg-muted/40 border border-border">
                        <span className="text-muted-foreground block">Domain</span>
                        <span className="font-mono font-semibold text-foreground inline-flex items-center gap-1">
                            <Globe className="w-3.5 h-3.5 text-primary" />
                            {report.domain}
                        </span>
                    </div>
                )}
                {safeOrg && (
                    <div className="p-3 rounded-xl bg-muted/40 border border-border">
                        <span className="text-muted-foreground block">Claimed Organization</span>
                        <span className="font-semibold text-foreground">{safeOrg}</span>
                    </div>
                )}
            </div>

            {safeMatchReason && (
                <div className="p-3 rounded-xl bg-primary/5 border border-primary/20 text-xs text-foreground">
                    <strong>Family match reason:</strong> {safeMatchReason}
                </div>
            )}

            <p className="text-xs text-muted-foreground leading-relaxed bg-muted/30 p-3.5 rounded-xl border border-border">
                {safeSummary}
            </p>

            {maskedEmails.length > 0 && (
                <div className="text-xs space-y-1">
                    <span className="font-semibold text-foreground">Masked Contact Emails:</span>
                    <div className="flex flex-wrap gap-1.5">
                        {maskedEmails.map((em) => (
                            <span key={em} className="font-mono px-2 py-0.5 rounded bg-muted border border-border">
                                {em}
                            </span>
                        ))}
                    </div>
                </div>
            )}

            {topReasons.length > 0 && (
                <div className="space-y-1.5 text-xs">
                    <span className="font-semibold text-foreground">Top Diagnostic Findings:</span>
                    <ul className="space-y-1 text-muted-foreground">
                        {topReasons.slice(0, 3).map((reason, idx) => (
                            <li key={idx} className="flex items-start gap-1.5">
                                <AlertTriangle className="w-3.5 h-3.5 text-rose-500 shrink-0 mt-0.5" />
                                <span>{reason}</span>
                            </li>
                        ))}
                    </ul>
                </div>
            )}

            <div className="pt-2 border-t border-border flex items-center justify-between text-xs">
                <span className="text-muted-foreground">Raw scan text hidden in family modal</span>
                <a
                    href={`/report/${report.id}`}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-primary text-white font-semibold hover:bg-primary/90 transition-colors"
                >
                    <span>Open Full Report Page</span>
                    <ExternalLink className="w-3.5 h-3.5" />
                </a>
            </div>
        </FamilyModal>
    );
}

