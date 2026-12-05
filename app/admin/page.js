import { redirect } from "next/navigation";
import { ShieldCheck, ShieldAlert } from "lucide-react";
import { getServerSessionUser } from "@/lib/auth";
import { getAdminFamiliesList, getAdminCommunityReports } from "@/lib/dna/family";
import { AdminConsole } from "@/components/admin-console";

export const dynamic = "force-dynamic";

export const metadata = {
    title: "Admin Moderation Console — ScholarShield",
    description: "Authorized administrator console for verifying community scam reports and approving Scam DNA campaign clusters.",
};

export default async function AdminModerationPage() {
    const viewer = await getServerSessionUser();
    if (!viewer) {
        redirect("/login?next=/admin");
    }

    if (viewer.role !== "ADMIN") {
        return (
            <div className="max-w-3xl mx-auto px-4 sm:px-6 lg:px-8 py-16">
                <div className="rounded-3xl border border-rose-500/30 bg-card p-8 text-center space-y-3 shadow-sm">
                    <ShieldAlert className="w-10 h-10 text-rose-500 mx-auto"/>
                    <h1 className="text-2xl font-bold text-foreground">Access Denied</h1>
                    <p className="text-sm text-muted-foreground">
                        Administrator access required. Signed-in accounts without the ADMIN role cannot view or moderate reports.
                    </p>
                </div>
            </div>
        );
    }

    const [families, reports] = await Promise.all([
        getAdminFamiliesList(),
        getAdminCommunityReports(),
    ]);

    return (
        <div className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 py-10 space-y-8">
            <div className="space-y-2">
                <div className="inline-flex items-center gap-2 px-3 py-1 rounded-md bg-primary/10 text-primary text-xs font-semibold">
                    <ShieldCheck className="w-4 h-4"/>
                    Authorized Moderator Console
                </div>
                <h1 className="text-3xl font-extrabold text-foreground tracking-tight">
                    Moderation & Scam DNA Review
                </h1>
                <p className="text-sm text-muted-foreground">
                    Approve or reject linked Scam DNA campaign clusters and verify community submissions. Identifiers remain masked on the server for privacy.
                </p>
            </div>

            <AdminConsole initialFamilies={families} initialReports={reports}/>
        </div>
    );
}
