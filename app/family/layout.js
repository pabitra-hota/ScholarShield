import Link from "next/link";
import { GitFork, ShieldAlert } from "lucide-react";

// Syllabus: Nested layout wrapping /family routes and rendering the @modal parallel slot
export default function FamilyLayout({ children, modal }) {
    return (
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8 space-y-6">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-4 border-b border-border">
                <div className="flex items-center gap-2.5">
                    <div className="w-8 h-8 rounded-lg bg-primary/10 text-primary flex items-center justify-center">
                        <GitFork className="w-4 h-4" />
                    </div>
                    <div>
                        <Link href="/family" className="font-bold text-base text-foreground hover:text-primary transition-colors">
                            Scam DNA Explorer
                        </Link>
                        <p className="text-xs text-muted-foreground">
                            Pattern clusters linking scans with shared masked identifiers or near-identical text
                        </p>
                    </div>
                </div>
                <span className="inline-flex items-center gap-1.5 self-start sm:self-auto px-3 py-1 rounded-full bg-amber-500/10 border border-amber-500/25 text-amber-700 dark:text-amber-300 text-xs font-semibold">
                    <ShieldAlert className="w-3.5 h-3.5" />
                    Automated match, not verified
                </span>
            </div>
            {children}
            {modal}
        </div>
    );
}
