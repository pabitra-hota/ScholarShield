"use client";
import { useState } from "react";
import Link from "next/link";
import { CheckCircle, XCircle, Link2, AlertTriangle, ExternalLink, Clock, ShieldCheck } from "lucide-react";

export function AdminConsole({ initialFamilies, initialReports }) {
    const [activeTab, setActiveTab] = useState("all");
    const [families, setFamilies] = useState(initialFamilies || []);
    const [reports, setReports] = useState(initialReports || []);
    const [familyFilter, setFamilyFilter] = useState("ALL");
    const [reportFilter, setReportFilter] = useState("ALL");
    const [busyId, setBusyId] = useState(null);
    const [feedback, setFeedback] = useState(null);

    const handleFamilyAction = async (familyId, action) => {
        setBusyId(familyId);
        setFeedback(null);
        try {
            const res = await fetch("/api/admin/families", {
                method: "PATCH",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ familyId, action }),
            });
            const data = await res.json();
            if (!res.ok) {
                setFeedback({ type: "error", message: data.error || "Action failed" });
            }
            else {
                setFamilies((prev) => prev.map((f) => (f.id === familyId ? { ...f, status: data.status } : f)));
                setFeedback({ type: "success", message: data.message });
            }
        }
        catch {
            setFeedback({ type: "error", message: "Network error updating scam family." });
        }
        finally {
            setBusyId(null);
        }
    };

    const handleReportAction = async (reportId, action) => {
        setBusyId(reportId);
        setFeedback(null);
        try {
            const res = await fetch("/api/report-scam", {
                method: "PATCH",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ reportId, action }),
            });
            const data = await res.json();
            if (!res.ok) {
                setFeedback({ type: "error", message: data.error || "Failed to review report" });
            }
            else {
                setReports((prev) => prev.map((r) => (r.id === reportId ? { ...r, status: data.status } : r)));
                setFeedback({ type: "success", message: data.message });
            }
        }
        catch {
            setFeedback({ type: "error", message: "Network error updating community report." });
        }
        finally {
            setBusyId(null);
        }
    };

    const filteredFamilies = families.filter((f) => (familyFilter === "ALL" ? true : f.status === familyFilter));
    const filteredReports = reports.filter((r) => (reportFilter === "ALL" ? true : r.status === reportFilter));

    return (
        <div className="space-y-6">
            {feedback && (
                <div
                    className={`p-4 rounded-2xl border text-xs font-medium flex items-center gap-2 ${feedback.type === "error"
                        ? "border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-400"
                        : "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"}`}
                >
                    {feedback.type === "error" ? <XCircle className="w-4 h-4 shrink-0"/> : <CheckCircle className="w-4 h-4 shrink-0"/>}
                    <span>{feedback.message}</span>
                </div>
            )}

            {/* Main Moderation Queue Tabs */}
            <div className="flex flex-wrap items-center gap-2 border-b border-border pb-3">
                <button
                    type="button"
                    onClick={() => setActiveTab("all")}
                    className={`inline-flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-semibold transition-colors ${activeTab === "all"
                        ? "bg-primary text-white shadow-sm"
                        : "bg-muted text-muted-foreground hover:text-foreground"}`}
                >
                    <ShieldCheck className="w-4 h-4"/>
                    All Moderation Queues
                </button>
                <button
                    type="button"
                    onClick={() => setActiveTab("families")}
                    className={`inline-flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-semibold transition-colors ${activeTab === "families"
                        ? "bg-primary text-white shadow-sm"
                        : "bg-muted text-muted-foreground hover:text-foreground"}`}
                >
                    <Link2 className="w-4 h-4"/>
                    Scam DNA Families ({families.length})
                </button>
                <button
                    type="button"
                    onClick={() => setActiveTab("reports")}
                    className={`inline-flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-semibold transition-colors ${activeTab === "reports"
                        ? "bg-primary text-white shadow-sm"
                        : "bg-muted text-muted-foreground hover:text-foreground"}`}
                >
                    <AlertTriangle className="w-4 h-4"/>
                    Community Scam Reports ({reports.length})
                </button>
            </div>

            {(activeTab === "all" || activeTab === "families") && (
                <section className="space-y-4">
                    <h2 className="text-lg font-bold text-foreground">Scam DNA Families Queue</h2>
                    <div className="flex flex-wrap items-center gap-2">
                        {["ALL", "PENDING", "APPROVED", "REJECTED"].map((statusKey) => (
                            <button
                                key={statusKey}
                                type="button"
                                onClick={() => setFamilyFilter(statusKey)}
                                className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors ${familyFilter === statusKey
                                    ? "bg-foreground text-background"
                                    : "bg-muted text-muted-foreground hover:text-foreground"}`}
                            >
                                {statusKey}
                            </button>
                        ))}
                    </div>

                    {filteredFamilies.length === 0 ? (
                        <div className="p-8 rounded-2xl border border-border bg-card text-center text-xs text-muted-foreground">
                            No Scam DNA families in this status bucket.
                        </div>
                    ) : (
                        <div className="space-y-4">
                            {filteredFamilies.map((family) => (
                                <div key={family.id} className="rounded-2xl border border-border bg-card p-5 shadow-sm space-y-4">
                                    <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                                        <div className="space-y-1">
                                            <div className="flex flex-wrap items-center gap-2">
                                                <span
                                                    className={`px-2.5 py-0.5 rounded-full text-[10px] font-bold uppercase tracking-wider ${family.status === "APPROVED"
                                                        ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
                                                        : family.status === "REJECTED"
                                                            ? "bg-rose-500/15 text-rose-600 dark:text-rose-400"
                                                            : "bg-amber-500/15 text-amber-600 dark:text-amber-400"}`}
                                                >
                                                    {family.status}
                                                </span>
                                                <span className="text-xs text-muted-foreground flex items-center gap-1">
                                                    <Clock className="w-3.5 h-3.5"/>
                                                    {family.memberCount} linked listing{family.memberCount === 1 ? "" : "s"}
                                                </span>
                                            </div>
                                            <h3 className="text-base font-bold text-foreground">{family.title}</h3>
                                            {family.summary && <p className="text-xs text-muted-foreground">{family.summary}</p>}
                                        </div>

                                        <div className="flex flex-wrap items-center gap-2 shrink-0">
                                            {family.status === "APPROVED" && (
                                                <Link
                                                    href={`/family/${family.id}`}
                                                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-border text-xs font-semibold text-primary hover:bg-muted transition-colors"
                                                >
                                                    Public Page
                                                    <ExternalLink className="w-3.5 h-3.5"/>
                                                </Link>
                                            )}
                                            <button
                                                type="button"
                                                disabled={busyId === family.id || family.status === "APPROVED"}
                                                onClick={() => handleFamilyAction(family.id, "APPROVE")}
                                                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-emerald-600 text-white text-xs font-semibold hover:bg-emerald-700 disabled:opacity-40 transition-colors"
                                            >
                                                <CheckCircle className="w-3.5 h-3.5"/>
                                                Approve
                                            </button>
                                            <button
                                                type="button"
                                                disabled={busyId === family.id || family.status === "REJECTED"}
                                                onClick={() => handleFamilyAction(family.id, "REJECT")}
                                                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-rose-600 text-white text-xs font-semibold hover:bg-rose-700 disabled:opacity-40 transition-colors"
                                            >
                                                <XCircle className="w-3.5 h-3.5"/>
                                                Reject
                                            </button>
                                        </div>
                                    </div>

                                    {(family.identifiers?.length ?? 0) > 0 && (
                                        <div className="flex flex-wrap gap-1.5">
                                            {family.identifiers.map((ident) => (
                                                <span
                                                    key={ident.id}
                                                    className="px-2.5 py-1 rounded-lg bg-muted/60 border border-border/80 text-[11px] font-mono text-foreground"
                                                >
                                                    <strong className="text-amber-600 dark:text-amber-400">{ident.type}:</strong> {ident.value}
                                                </span>
                                            ))}
                                        </div>
                                    )}

                                    {(family.members?.length ?? 0) > 0 && (
                                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-1">
                                            {family.members.slice(0, 4).map((m) => (
                                                <Link
                                                    key={m.id}
                                                    href={`/report/${m.id}`}
                                                    className="p-2.5 rounded-xl border border-border/70 bg-muted/20 hover:bg-muted/40 text-xs flex items-center justify-between gap-2"
                                                >
                                                    <span className="truncate font-medium text-foreground">
                                                        {m.domain || m.title}
                                                    </span>
                                                    <span className="shrink-0 font-bold text-rose-600 dark:text-rose-400">
                                                        {m.riskScore}/100
                                                    </span>
                                                </Link>
                                            ))}
                                        </div>
                                    )}
                                </div>
                            ))}
                        </div>
                    )}
                </section>
            )}

            {(activeTab === "all" || activeTab === "reports") && (
                <section className="space-y-4">
                    <h2 className="text-lg font-bold text-foreground">Community Scam Reports Queue</h2>
                    <div className="flex flex-wrap items-center gap-2">
                        {["ALL", "PENDING_REVIEW", "VERIFIED", "REJECTED"].map((statusKey) => (
                            <button
                                key={statusKey}
                                type="button"
                                onClick={() => setReportFilter(statusKey)}
                                className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors ${reportFilter === statusKey
                                    ? "bg-foreground text-background"
                                    : "bg-muted text-muted-foreground hover:text-foreground"}`}
                            >
                                {statusKey}
                            </button>
                        ))}
                    </div>

                    {filteredReports.length === 0 ? (
                        <div className="p-8 rounded-2xl border border-border bg-card text-center text-xs text-muted-foreground">
                            No community reports matching this filter.
                        </div>
                    ) : (
                        <div className="space-y-3">
                            {filteredReports.map((report) => (
                                <div key={report.id} className="rounded-2xl border border-border bg-card p-5 shadow-sm space-y-3">
                                    <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                                        <div className="space-y-1 min-w-0">
                                            <div className="flex flex-wrap items-center gap-2">
                                                <span
                                                    className={`px-2.5 py-0.5 rounded-full text-[10px] font-bold uppercase tracking-wider ${report.status === "VERIFIED"
                                                        ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
                                                        : report.status === "REJECTED"
                                                            ? "bg-rose-500/15 text-rose-600 dark:text-rose-400"
                                                            : "bg-amber-500/15 text-amber-600 dark:text-amber-400"}`}
                                                >
                                                    {report.status}
                                                </span>
                                                <span className="text-[11px] font-mono text-muted-foreground">{report.scamType}</span>
                                            </div>
                                            <p className="text-sm font-bold text-foreground font-mono truncate">{report.domain}</p>
                                            {report.orgName && <p className="text-xs text-muted-foreground">{report.orgName}</p>}
                                        </div>

                                        <div className="flex flex-wrap items-center gap-2 shrink-0">
                                            <button
                                                type="button"
                                                disabled={busyId === report.id || report.status === "VERIFIED"}
                                                onClick={() => handleReportAction(report.id, "VERIFY")}
                                                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-emerald-600 text-white text-xs font-semibold hover:bg-emerald-700 disabled:opacity-40 transition-colors"
                                            >
                                                <ShieldCheck className="w-3.5 h-3.5"/>
                                                Verify & Blacklist
                                            </button>
                                            <button
                                                type="button"
                                                disabled={busyId === report.id || report.status === "REJECTED"}
                                                onClick={() => handleReportAction(report.id, "REJECT")}
                                                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-rose-600 text-white text-xs font-semibold hover:bg-rose-700 disabled:opacity-40 transition-colors"
                                            >
                                                <XCircle className="w-3.5 h-3.5"/>
                                                Reject
                                            </button>
                                        </div>
                                    </div>
                                    <p className="text-xs text-foreground leading-relaxed">{report.description}</p>
                                    {report.evidenceNotes && (
                                        <p className="text-[11px] font-mono text-muted-foreground bg-muted/40 p-2 rounded-lg">
                                            Notes: {report.evidenceNotes}
                                        </p>
                                    )}
                                </div>
                            ))}
                        </div>
                    )}
                </section>
            )}
        </div>
    );
}
