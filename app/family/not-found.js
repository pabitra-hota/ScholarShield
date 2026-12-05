import Link from "next/link";
import { ShieldAlert, ArrowLeft } from "lucide-react";

// Syllabus: Route segment not-found.js UI for missing /family/[familyId] records
export default function FamilyNotFound() {
    return (
        <div className="p-8 rounded-2xl border border-border bg-card text-center space-y-4 max-w-lg mx-auto my-8">
            <ShieldAlert className="w-8 h-8 text-amber-500 mx-auto" />
            <div className="space-y-1">
                <h2 className="text-xl font-bold text-foreground">Scam Family Not Found</h2>
                <p className="text-xs text-muted-foreground">
                    This Scam DNA family ID does not exist or may have been merged into another family.
                </p>
            </div>
            <Link
                href="/family"
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-primary text-white text-xs font-semibold hover:bg-primary/90 transition-colors"
            >
                <ArrowLeft className="w-3.5 h-3.5" />
                Back to Scam Families
            </Link>
        </div>
    );
}

