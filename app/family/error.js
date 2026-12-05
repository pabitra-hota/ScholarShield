"use client";

import Link from "next/link";
import { AlertCircle, RefreshCw } from "lucide-react";

// Syllabus: Route segment error.js boundary for /family routes
export default function FamilyError({ reset }) {
    return (
        <div className="p-8 rounded-2xl border border-border bg-card text-center space-y-4 max-w-lg mx-auto my-8">
            <AlertCircle className="w-8 h-8 text-destructive mx-auto" />
            <div className="space-y-1">
                <h2 className="text-lg font-bold text-foreground">Unable to Load Scam DNA Data</h2>
                <p className="text-xs text-muted-foreground">
                    An unexpected error occurred while loading this pattern family.
                </p>
            </div>
            <div className="flex items-center justify-center gap-3">
                <button
                    type="button"
                    onClick={() => reset()}
                    className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-primary text-white text-xs font-semibold hover:bg-primary/90 transition-colors"
                >
                    <RefreshCw className="w-3.5 h-3.5" />
                    Try Again
                </button>
                <Link
                    href="/family"
                    className="px-4 py-2 rounded-lg border border-border text-xs font-semibold text-foreground hover:bg-muted transition-colors"
                >
                    All Families
                </Link>
            </div>
        </div>
    );
}

