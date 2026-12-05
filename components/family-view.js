import Link from "next/link";
import { AlertTriangle, Calendar, Clock, Link2, ShieldAlert, ArrowRight, Info } from "lucide-react";
import { riskLevelLabel } from "@/lib/types";
import { FamilyGraphLoader } from "./family-graph-loader";

export function FamilyView({ family }) {
    return (
        <div className="space-y-8">
            {/* Cluster Summary Card */}
            <div className="rounded-3xl border border-amber-500/30 bg-card p-6 sm:p-8 shadow-sm space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                    <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-bold uppercase tracking-wider bg-amber-500/15 text-amber-700 dark:text-amber-300 border border-amber-500/30">
                        <Link2 className="w-3.5 h-3.5"/>
                        Moderator-Approved Reported Cluster
                    </span>
                    <span className="text-xs text-muted-foreground">
                        {family.memberCount} linked reported listing{family.memberCount === 1 ? "" : "s"}
                    </span>
                </div>

                <h1 className="text-2xl sm:text-3xl font-extrabold text-foreground tracking-tight">
                    {family.title}
                </h1>

                {family.summary && (
                    <p className="text-sm text-foreground/90 leading-relaxed bg-muted/30 p-4 rounded-xl border border-border/80">
                        {family.summary}
                    </p>
                )}

                <div className="flex items-start gap-2.5 text-xs text-muted-foreground bg-muted/20 p-3 rounded-xl border border-border/70">
                    <Info className="w-4 h-4 text-primary shrink-0 mt-0.5"/>
                    <p>
                        All identifiers shown here are masked on the server and represent <strong>reported</strong> patterns across multiple automated scans, not a legal determination.
                    </p>
                </div>
            </div>

            {/* Matched Identifiers */}
            <div className="rounded-3xl border border-border bg-card p-6 shadow-sm space-y-4">
                <h2 className="text-lg font-bold text-foreground">Matched Reported Identifiers</h2>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                    {family.identifiers.map((ident) => (
                        <div
                            key={ident.id}
                            className="p-3.5 rounded-2xl border border-border bg-muted/20 flex items-center justify-between gap-2"
                        >
                            <div className="min-w-0">
                                <span className="text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded bg-amber-500/15 text-amber-700 dark:text-amber-300">
                                    {ident.type}
                                </span>
                                <p className="mt-1.5 text-sm font-mono font-semibold text-foreground truncate">
                                    {ident.value}
                                </p>
                            </div>
                            <span className="shrink-0 text-xs text-muted-foreground">
                                {ident.reportCount} report{ident.reportCount === 1 ? "" : "s"}
                            </span>
                        </div>
                    ))}
                </div>
            </div>

            {/* Lazy-Loaded Connection Graph */}
            <div className="rounded-3xl border border-border bg-card p-6 shadow-sm space-y-3">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1">
                    <h2 className="text-lg font-bold text-foreground">Campaign Connection Graph</h2>
                    <span className="text-xs text-muted-foreground">
                        Visualizing shared identifiers across reported listings
                    </span>
                </div>
                <FamilyGraphLoader graph={family.graph}/>
            </div>

            {/* Members + Timeline Grid */}
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                {/* Reported Listings (opens @modal intercepting route on click) */}
                <div className="lg:col-span-2 rounded-3xl border border-border bg-card p-6 shadow-sm space-y-4">
                    <div className="flex items-center justify-between">
                        <h2 className="text-lg font-bold text-foreground">Reported Listings in This Cluster</h2>
                        <span className="text-xs text-muted-foreground">Click any item for summary modal</span>
                    </div>

                    <div className="space-y-3">
                        {family.members.map((member) => (
                            <Link
                                key={member.id}
                                href={`/family/${family.id}/members/${member.id}`}
                                className="block p-4 rounded-2xl border border-border bg-muted/20 hover:bg-muted/40 hover:border-primary/40 transition-all group"
                            >
                                <div className="flex items-start justify-between gap-3">
                                    <div className="min-w-0 space-y-1">
                                        <p className="text-sm font-bold text-foreground group-hover:text-primary transition-colors truncate">
                                            {member.title}
                                        </p>
                                        <p className="text-xs font-mono text-muted-foreground truncate">
                                            {member.domain || "Text-only reported listing"}
                                        </p>
                                    </div>
                                    <div className="shrink-0 text-right space-y-1">
                                        <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-rose-500/15 text-rose-600 dark:text-rose-400">
                                            <ShieldAlert className="w-3 h-3"/>
                                            {member.riskScore}/100
                                        </span>
                                        <p className="text-[10px] text-muted-foreground">
                                            {riskLevelLabel(member.verdict)}
                                        </p>
                                    </div>
                                </div>
                                <div className="mt-2.5 flex items-center justify-between text-xs text-muted-foreground">
                                    <span className="flex items-center gap-1">
                                        <Calendar className="w-3.5 h-3.5"/>
                                        {new Date(member.createdAt).toLocaleDateString("en-US", {
                                            month: "short",
                                            day: "numeric",
                                            year: "numeric",
                                        })}
                                    </span>
                                    <span className="inline-flex items-center gap-1 font-semibold text-primary">
                                        Inspect Summary
                                        <ArrowRight className="w-3.5 h-3.5"/>
                                    </span>
                                </div>
                            </Link>
                        ))}
                    </div>
                </div>

                {/* Chronological Timeline */}
                <div className="rounded-3xl border border-border bg-card p-6 shadow-sm space-y-4">
                    <h2 className="text-lg font-bold text-foreground flex items-center gap-2">
                        <Clock className="w-4 h-4 text-primary"/>
                        Activity Timeline
                    </h2>
                    <ol className="relative border-l border-border ml-2 space-y-5">
                        {family.timeline.map((event, idx) => (
                            <li key={event.id} className="ml-4 space-y-1">
                                <span className="absolute -left-1.5 mt-1 w-3 h-3 rounded-full bg-amber-500 border-2 border-card"/>
                                <p className="text-[11px] font-semibold text-muted-foreground">
                                    {idx === 0 ? "First Reported" : "Linked Scan"} •{" "}
                                    {new Date(event.date).toLocaleDateString("en-US", {
                                        month: "short",
                                        day: "numeric",
                                        year: "numeric",
                                    })}
                                </p>
                                <p className="text-xs font-bold text-foreground">{event.title}</p>
                                <p className="text-[11px] font-mono text-muted-foreground flex items-center gap-1">
                                    <AlertTriangle className="w-3 h-3 text-rose-500 shrink-0"/>
                                    {event.domain} ({event.riskScore}/100)
                                </p>
                            </li>
                        ))}
                    </ol>
                </div>
            </div>
        </div>
    );
}
