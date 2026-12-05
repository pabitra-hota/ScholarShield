import Link from "next/link";
import { ArrowLeft, Link2 } from "lucide-react";

export default function FamilyClusterLayout({ children, modal }) {
    return (
        <div className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 py-8 space-y-6">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-4">
                <Link
                    href="/family"
                    className="inline-flex items-center gap-2 text-sm font-semibold text-muted-foreground hover:text-foreground transition-colors"
                >
                    <ArrowLeft className="w-4 h-4"/>
                    All Approved Campaigns
                </Link>
                <div className="inline-flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
                    <Link2 className="w-3.5 h-3.5 text-amber-500"/>
                    Scam DNA Family View (Identifiers Masked)
                </div>
            </div>
            {children}
            {modal}
        </div>
    );
}
