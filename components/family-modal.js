"use client";
import { useEffect } from "react";
import { useRouter } from "next/navigation";
import { X } from "lucide-react";

export function FamilyModal({ children }) {
    const router = useRouter();

    const handleClose = () => {
        router.back();
    };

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
            className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm p-4"
            role="dialog"
            aria-modal="true"
            aria-label="Reported Listing Summary Modal"
            onClick={handleClose}
        >
            <div
                className="relative w-full max-w-2xl max-h-[85vh] overflow-y-auto rounded-3xl border border-border bg-card p-6 shadow-2xl"
                onClick={(e) => e.stopPropagation()}
            >
                <button
                    type="button"
                    onClick={handleClose}
                    aria-label="Close modal"
                    className="absolute top-4 right-4 p-2 rounded-xl border border-border bg-background hover:bg-muted text-muted-foreground hover:text-foreground transition-colors"
                >
                    <X className="w-4 h-4"/>
                </button>
                {children}
            </div>
        </div>
    );
}
