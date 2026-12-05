import Link from "next/link";
import { Link2, ShieldAlert, ArrowRight, Info } from "lucide-react";
import { getApprovedFamiliesList } from "@/lib/dna/family";

export const revalidate = 60;

export const metadata = {
    title: "Scam DNA Campaigns — ScholarShield",
    description: "Moderator-approved reported scholarship scam clusters sharing payment handles, phone numbers, emails, or template patterns.",
};

export default async function ApprovedFamiliesDirectoryPage() {
    const families = await getApprovedFamiliesList();

    return (
        <div className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 py-10 space-y-8">
            <div className="space-y-2">
                <div className="inline-flex items-center gap-2 px-3 py-1 rounded-md bg-amber-500/15 text-amber-700 dark:text-amber-300 text-xs font-semibold">
                    <Link2 className="w-4 h-4"/>
                    Scam DNA Intelligence
                </div>
                <h1 className="text-3xl font-extrabold text-foreground tracking-tight">
                    Reported Scam Campaigns
                </h1>
                <p className="text-sm text-muted-foreground max-w-2xl">
                    Moderator-approved clusters of reported scholarship listings sharing contact, payment, or text patterns. Identifiers are masked on the server for privacy.
                </p>
            </div>

            {families.length === 0 ? (
                <div className="rounded-3xl border border-border bg-card p-10 text-center space-y-2">
                    <Info className="w-6 h-6 text-muted-foreground mx-auto"/>
                    <p className="text-sm font-semibold text-foreground">
                        No moderator-approved scam campaigns published yet.
                    </p>
                    <p className="text-xs text-muted-foreground">
                        Pending Scam DNA matches remain private until reviewed by an administrator.
                    </p>
                </div>
            ) : (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
                    {families.map((family) => (
                        <Link
                            key={family.id}
                            href={`/family/${family.id}`}
                            className="rounded-3xl border border-border bg-card p-6 shadow-sm hover:border-primary/40 hover:shadow-md transition-all flex flex-col justify-between gap-4 group"
                        >
                            <div className="space-y-3">
                                <div className="flex items-center justify-between gap-2">
                                    <span className="text-[11px] font-bold uppercase tracking-wider px-2.5 py-0.5 rounded-full bg-amber-500/15 text-amber-700 dark:text-amber-300">
                                        Reported Campaign
                                    </span>
                                    <span className="text-xs text-muted-foreground flex items-center gap-1">
                                        <ShieldAlert className="w-3.5 h-3.5 text-rose-500"/>
                                        {family.memberCount} linked report{family.memberCount === 1 ? "" : "s"}
                                    </span>
                                </div>

                                <h2 className="text-lg font-bold text-foreground group-hover:text-primary transition-colors">
                                    {family.title}
                                </h2>

                                {family.summary && (
                                    <p className="text-xs text-muted-foreground line-clamp-2">
                                        {family.summary}
                                    </p>
                                )}

                                <div className="flex flex-wrap gap-1.5 pt-1">
                                    {family.identifiers.slice(0, 4).map((ident) => (
                                        <span
                                            key={ident.id}
                                            className="px-2 py-0.5 rounded-md bg-muted text-[11px] font-mono text-foreground border border-border/70"
                                        >
                                            {ident.type}: {ident.value}
                                        </span>
                                    ))}
                                </div>
                            </div>

                            <div className="flex items-center justify-between text-xs pt-2 border-t border-border/70">
                                <span className="text-muted-foreground">
                                    Updated {new Date(family.updatedAt).toLocaleDateString("en-US", { month: "short", day: "numeric" })}
                                </span>
                                <span className="inline-flex items-center gap-1 font-semibold text-primary">
                                    Inspect Cluster
                                    <ArrowRight className="w-3.5 h-3.5"/>
                                </span>
                            </div>
                        </Link>
                    ))}
                </div>
            )}
        </div>
    );
}
