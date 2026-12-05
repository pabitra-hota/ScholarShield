import Link from "next/link";
import { GitFork, Users, ShieldAlert, ArrowRight, Hand } from "lucide-react";
import { listMaskedFamilies } from "@/lib/scam-dna-db";

// Syllabus: ISR revalidation on /family list page
export const revalidate = 60;

export const metadata = {
    title: "Scam DNA Families — ScholarShield",
    description: "Explore automated pattern clusters of scholarship scans sharing masked identifiers or near-identical wording.",
};

// Syllabus: Server Component data fetching for the Scam Families list
export default async function FamilyListPage() {
    const families = await listMaskedFamilies();

    return (
        <div className="space-y-6">
            <div className="space-y-1.5">
                <h1 className="text-2xl sm:text-3xl font-bold text-foreground tracking-tight">
                    Detected Scam DNA Families
                </h1>
                <p className="text-sm text-muted-foreground max-w-3xl">
                    Scans with a risk score of 25 or above are grouped automatically when they share a masked phone number,
                    UPI ID, email, domain, or at least 50% 3-gram text similarity. All identifiers are masked for privacy.
                </p>
            </div>

            {families.length === 0 ? (
                <div className="p-8 rounded-2xl border border-border bg-card text-center space-y-3">
                    <GitFork className="w-8 h-8 text-muted-foreground mx-auto" />
                    <h2 className="text-lg font-bold text-foreground">No Linked Families Yet</h2>
                    <p className="text-xs text-muted-foreground max-w-md mx-auto">
                        When at least two distinct scans share an identifier or near-identical text, they appear here as a cluster.
                    </p>
                    <Link
                        href="/"
                        className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-primary text-white text-xs font-semibold hover:bg-primary/90 transition-colors"
                    >
                        Run Scholarship Scan
                    </Link>
                </div>
            ) : (
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
                    {families.map((fam) => (
                        <Link
                            key={fam.id}
                            href={`/family/${fam.id}`}
                            className="p-5 rounded-2xl border border-border bg-card hover:border-primary/50 shadow-sm transition-all flex flex-col justify-between space-y-4"
                        >
                            <div className="space-y-3">
                                <div className="flex items-center justify-between gap-2">
                                    <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full bg-amber-500/10 text-amber-700 dark:text-amber-300 border border-amber-500/20 text-[10px] font-semibold">
                                        <ShieldAlert className="w-3 h-3" />
                                        {fam.notice}
                                    </span>
                                    <span className="text-xs font-bold text-rose-600 dark:text-rose-400">
                                        Max Risk: {fam.maxRiskScore}/100
                                    </span>
                                </div>

                                <h2 className="text-base font-bold text-foreground line-clamp-2">
                                    {fam.title}
                                </h2>

                                {fam.orgNames.length > 0 && (
                                    <p className="text-xs text-muted-foreground line-clamp-1">
                                        Claimed orgs: {fam.orgNames.join(", ")}
                                    </p>
                                )}

                                {fam.sharedIdentifiers.length > 0 && (
                                    <div className="flex flex-wrap gap-1.5">
                                        {fam.sharedIdentifiers.slice(0, 3).map((ident) => (
                                            <span
                                                key={`${ident.type}:${ident.maskedValue}`}
                                                className="text-[11px] font-mono px-2 py-0.5 rounded bg-muted border border-border text-foreground"
                                            >
                                                {ident.type}: {ident.maskedValue}
                                            </span>
                                        ))}
                                    </div>
                                )}
                            </div>

                            <div className="pt-3 border-t border-border/80 flex items-center justify-between text-xs text-muted-foreground">
                                <div className="flex items-center gap-3">
                                    <span className="inline-flex items-center gap-1 font-semibold text-foreground">
                                        <Users className="w-3.5 h-3.5 text-primary" />
                                        {fam.memberCount} scans
                                    </span>
                                    <span className="inline-flex items-center gap-1">
                                        <Hand className="w-3.5 h-3.5 text-amber-500" />
                                        {fam.meTooCount}
                                    </span>
                                </div>
                                <span className="inline-flex items-center gap-1 font-semibold text-primary">
                                    Inspect
                                    <ArrowRight className="w-3.5 h-3.5" />
                                </span>
                            </div>
                        </Link>
                    ))}
                </div>
            )}
        </div>
    );
}

