import Link from "next/link";
import { notFound } from "next/navigation";
import { ArrowLeft, Building2, Calendar, Fingerprint, GitFork, ShieldAlert, Users, ExternalLink } from "lucide-react";
import { prisma } from "@/lib/prisma";
import { getMaskedFamilyData } from "@/lib/scam-dna-db";
import { FamilyGraphLoader } from "@/components/family-graph-loader";
import { MeTooButton } from "@/components/me-too-button";
import { WhatsAppShareButton } from "@/components/whatsapp-share-button";

// Syllabus: ISR revalidation every 60 seconds on dynamic family detail route
export const revalidate = 60;

// Syllabus: Pre-render existing ScamFamily routes at build time with generateStaticParams
export async function generateStaticParams() {
    try {
        const families = await prisma.scamFamily.findMany({
            select: { id: true },
            take: 100,
        });
        return families.map((f) => ({ familyId: f.id }));
    } catch {
        return [];
    }
}

// Syllabus: Dynamic SEO metadata via generateMetadata (using masked family data only)
export async function generateMetadata({ params }) {
    const { familyId } = await params;
    const family = await getMaskedFamilyData(familyId);
    if (!family) {
        return { title: "Scam Family Not Found — ScholarShield" };
    }
    return {
        title: `${family.title} (${family.memberCount} scans) — Scam DNA`,
        description: `${family.notice}. Pattern cluster linking ${family.memberCount} scholarship scans.`,
    };
}

// Syllabus: Server Component fetching masked ScamFamily details
export default async function FamilyDetailPage({ params }) {
    const { familyId } = await params;
    const family = await getMaskedFamilyData(familyId);

    if (!family) {
        notFound();
    }

    return (
        <div className="space-y-8">
            {/* Back Link */}
            <Link
                href="/family"
                className="inline-flex items-center gap-1.5 text-sm font-semibold text-muted-foreground hover:text-foreground transition-colors"
            >
                <ArrowLeft className="w-4 h-4" />
                Back to All Scam Families
            </Link>

            {/* Header Card */}
            <div className="rounded-2xl border border-border bg-card p-6 sm:p-8 shadow-sm space-y-5">
                <div className="flex flex-wrap items-center gap-2">
                    <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-amber-500/10 border border-amber-500/25 text-amber-700 dark:text-amber-300 text-xs font-bold">
                        <ShieldAlert className="w-3.5 h-3.5" />
                        {family.notice}
                    </span>
                    <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-primary/10 text-primary text-xs font-bold">
                        <Users className="w-3.5 h-3.5" />
                        {family.memberCount} Linked Scans
                    </span>
                </div>

                <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-5">
                    <div className="space-y-1.5">
                        <h1 className="text-2xl sm:text-3xl font-bold text-foreground tracking-tight">
                            {family.title}
                        </h1>
                        <p className="text-xs text-muted-foreground max-w-2xl">
                            This cluster was generated automatically from shared masked identifiers or near-identical text.
                            Automated matches do not prove fraud or verify institutional wrongdoing.
                        </p>
                    </div>

                    <div className="flex flex-wrap items-start gap-3">
                        <MeTooButton familyId={family.id} initialCount={family.meTooCount} />
                        <WhatsAppShareButton
                            familyId={family.id}
                            title={family.title}
                            memberCount={family.memberCount}
                            sharedIdentifiers={family.sharedIdentifiers}
                        />
                    </div>
                </div>
            </div>

            {/* Summary Grid: Claimed Orgs & Shared Masked Identifiers */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                <div className="rounded-2xl border border-border bg-card p-6 space-y-3">
                    <h2 className="text-sm font-bold text-foreground flex items-center gap-2">
                        <Building2 className="w-4 h-4 text-primary" />
                        Organization Names Claimed in Scans
                    </h2>
                    {family.orgNames.length > 0 ? (
                        <div className="flex flex-wrap gap-2">
                            {family.orgNames.map((org) => (
                                <span
                                    key={org}
                                    className="px-3 py-1 rounded-lg bg-muted border border-border text-xs font-medium text-foreground"
                                >
                                    {org}
                                </span>
                            ))}
                        </div>
                    ) : (
                        <p className="text-xs text-muted-foreground">No specific organization names listed.</p>
                    )}
                </div>

                <div className="rounded-2xl border border-border bg-card p-6 space-y-3">
                    <h2 className="text-sm font-bold text-foreground flex items-center gap-2">
                        <Fingerprint className="w-4 h-4 text-primary" />
                        Shared Identifiers (Masked for Privacy)
                    </h2>
                    {family.identifiers.length > 0 ? (
                        <div className="flex flex-wrap gap-2">
                            {family.identifiers.map((ident) => (
                                <span
                                    key={`${ident.type}:${ident.maskedValue}`}
                                    className={`px-3 py-1 rounded-lg border text-xs font-mono ${
                                        ident.shared
                                            ? "bg-rose-500/10 border-rose-500/25 text-rose-700 dark:text-rose-300 font-semibold"
                                            : "bg-muted border-border text-muted-foreground"
                                    }`}
                                >
                                    {ident.type}: {ident.maskedValue} ({ident.scanCount})
                                </span>
                            ))}
                        </div>
                    ) : (
                        <p className="text-xs text-muted-foreground">
                            Linked via 3-gram text similarity rather than shared contact identifiers.
                        </p>
                    )}
                </div>
            </div>

            {/* Lazy-Loaded SVG Connection Graph */}
            <div className="rounded-2xl border border-border bg-card p-6 space-y-4">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                    <h2 className="text-base font-bold text-foreground flex items-center gap-2">
                        <GitFork className="w-4 h-4 text-primary" />
                        Scam DNA Connection Graph
                    </h2>
                    <span className="text-xs text-muted-foreground">
                        Click any node to inspect its masked summary
                    </span>
                </div>
                <FamilyGraphLoader members={family.members} links={family.links} />
            </div>

            {/* Chronological Timeline of Member Scans */}
            <div className="rounded-2xl border border-border bg-card p-6 space-y-4">
                <div className="flex items-center justify-between">
                    <h2 className="text-base font-bold text-foreground flex items-center gap-2">
                        <Calendar className="w-4 h-4 text-primary" />
                        Member Timeline ({family.members.length})
                    </h2>
                    <span className="text-xs text-muted-foreground">
                        Click a member to open its summary modal
                    </span>
                </div>

                <div className="space-y-3">
                    {family.members.map((member, index) => (
                        <div
                            key={member.id}
                            className="p-4 rounded-xl border border-border bg-muted/20 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                        >
                            <div className="space-y-1 min-w-0">
                                <div className="flex flex-wrap items-center gap-2 text-xs">
                                    <span className="font-mono text-muted-foreground">#{index + 1}</span>
                                    <span className="font-bold text-foreground truncate">{member.title}</span>
                                    <span className="px-2 py-0.5 rounded-full bg-rose-500/10 text-rose-700 dark:text-rose-300 font-semibold text-[11px]">
                                        Risk {member.riskScore}/100
                                    </span>
                                </div>
                                <div className="flex flex-wrap items-center gap-3 text-xs text-muted-foreground">
                                    <span>{new Date(member.createdAt).toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" })}</span>
                                    {member.domain && <span className="font-mono">{member.domain}</span>}
                                    {member.matchReason && (
                                        <span className="text-foreground/80">Match: {member.matchReason}</span>
                                    )}
                                </div>
                            </div>

                            <Link
                                href={`/report/${member.id}`}
                                className="shrink-0 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-border bg-card hover:bg-muted text-xs font-semibold text-primary transition-colors"
                            >
                                <span>View Summary</span>
                                <ExternalLink className="w-3.5 h-3.5" />
                            </Link>
                        </div>
                    ))}
                </div>
            </div>
        </div>
    );
}

