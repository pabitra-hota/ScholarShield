"use client";

import { useEffect } from "react";
import { useRouter } from "next/navigation";
import { X } from "lucide-react";

// Syllabus: Client modal wrapper for Parallel + Intercepting Route; router.back() closes the modal
export function FamilyModal({ title, children }) {
    const router = useRouter();

    useEffect(() => {
        const onKeyDown = (e) => {
            if (e.key === "Escape") {
                router.back();
            }
        };
        window.addEventListener("keydown", onKeyDown);
        return () => window.removeEventListener("keydown", onKeyDown);
    }, [router]);

    return (
        <div
            className="fixed inset-0 z-50 bg-black/60 backdrop-blur-sm flex items-center justify-center p-4"
            role="dialog"
            aria-modal="true"
            aria-label={title || "Report summary modal"}
            onClick={(e) => {
                if (e.target === e.currentTarget) {
                    router.back();
                }
            }}
        >
            <div className="w-full max-w-2xl rounded-2xl border border-border bg-card shadow-2xl overflow-hidden max-h-[90vh] flex flex-col">
                <div className="px-6 py-4 border-b border-border flex items-center justify-between gap-4">
                    <h2 className="text-base font-bold text-foreground truncate">
                        {title || "Scan Summary"}
                    </h2>
                    <button
                        type="button"
                        onClick={() => router.back()}
                        aria-label="Close modal"
                        className="p-1.5 rounded-lg text-muted-foreground hover:text-foreground hover:bg-muted transition-colors"
                    >
                        <X className="w-4 h-4" />
                    </button>
                </div>
                <div className="p-6 overflow-y-auto space-y-4">{children}</div>
            </div>
        </div>
    );
}

