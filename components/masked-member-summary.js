import Link from "next/link";
import { AlertTriangle, Calendar, ExternalLink, ArrowLeft, ShieldAlert } from "lucide-react";
import { riskLevelLabel } from "@/lib/types";

export function MaskedMemberSummary({ member, isModal = false }) {
    return (
        <div className="space-y-5">
            {!isModal && (
                <Link
                    href={`/family/${member.familyId}`}
                    className="inline-flex items-center gap-1.5 text-xs font-semibold text-muted-foreground hover:text-foreground transition-colors"
                >
                    <ArrowLeft className="w-3.5 h-3.5"/>
                    Back to {member.familyTitle}
                </Link>
            )}

            <div className="space-y-2 pr-8">
                <div className="flex flex-wrap items-center gap-2">
                    <span className="px-2.5 py-0.5 rounded-full text-[11px] font-bold uppercase tracking-wider bg-rose-500/15 text-rose-600 dark:text-rose-400 border border-rose-500/25">
                        {riskLevelLabel(member.verdict)} ({member.riskScore}/100)
                    </span>
                    <span className="text-xs text-muted-foreground flex items-center gap-1">
                        <Calendar className="w-3.5 h-3.5"/>
                        Reported {new Date(member.createdAt).toLocaleDateString("en-US", {
                            month: "short",
                            day: "numeric",
                            year: "numeric",
                        })}
                    </span>
                </div>

                <h2 className="text-xl font-bold text-foreground">{member.title}</h2>
                {member.domain && (
                    <p className="text-xs font-mono text-primary">{member.domain}</p>
                )}
            </div>

            <div className="p-4 rounded-2xl border border-border bg-muted/30 space-y-1.5">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                    Masked Automated Summary
                </p>
                <p className="text-sm text-foreground leading-relaxed">{member.summary}</p>
            </div>

            {(member.identifiers?.length ?? 0) > 0 && (
                <div className="space-y-2">
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                        Reported Identifiers (Masked)
                    </h3>
                    <div className="flex flex-wrap gap-2">
                        {member.identifiers.map((ident) => (
                            <span
                                key={ident.id}
                                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border border-amber-500/30 bg-amber-500/10 text-xs font-mono text-foreground"
                            >
                                <span className="font-bold text-amber-600 dark:text-amber-400">{ident.type}:</span>
                                {ident.value}
                            </span>
                        ))}
                    </div>
                </div>
            )}

            {(member.topReasons?.length ?? 0) > 0 && (
                <div className="space-y-2">
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                        Top Reported Indicators
                    </h3>
                    <ul className="space-y-1.5 text-xs text-foreground">
                        {member.topReasons.map((reason, idx) => (
                            <li key={idx} className="flex items-start gap-2">
                                <AlertTriangle className="w-3.5 h-3.5 text-rose-500 shrink-0 mt-0.5"/>
                                <span>{reason}</span>
                            </li>
                        ))}
                    </ul>
                </div>
            )}

            <div className="pt-2 border-t border-border flex flex-wrap items-center justify-between gap-3">
                <span className="text-[11px] text-muted-foreground flex items-center gap-1.5">
                    <ShieldAlert className="w-3.5 h-3.5"/>
                    Raw text omitted for privacy. Reflects reported indicators only.
                </span>
                <Link
                    href={`/report/${member.id}`}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-primary text-white text-xs font-semibold hover:opacity-90 transition-opacity"
                >
                    Open Full Report
                    <ExternalLink className="w-3.5 h-3.5"/>
                </Link>
            </div>
        </div>
    );
}
