"use client";

import { useState } from "react";
import { Share2, Check } from "lucide-react";

export function WhatsAppShareButton({ familyId, title, memberCount, sharedIdentifiers }) {
    const [copied, setCopied] = useState(false);

    const buildShareText = () => {
        const origin = typeof window !== "undefined" ? window.location.origin : "";
        const idSummary =
            sharedIdentifiers && sharedIdentifiers.length > 0
                ? sharedIdentifiers.slice(0, 3).map((i) => `${i.type}: ${i.maskedValue}`).join(", ")
                : "Near-identical wording";
        return (
            `ScholarShield Alert (Automated match, not verified): ` +
            `${memberCount} scanned scholarship messages share patterns under "${title}". ` +
            `Masked indicators: ${idSummary}. ` +
            `Check details: ${origin}/family/${familyId}`
        );
    };

    const handleWhatsAppShare = () => {
        const text = encodeURIComponent(buildShareText());
        window.open(`https://wa.me/?text=${text}`, "_blank", "noopener,noreferrer");
    };

    const handleCopy = () => {
        if (typeof navigator !== "undefined" && navigator.clipboard) {
            navigator.clipboard.writeText(buildShareText());
            setCopied(true);
            setTimeout(() => setCopied(false), 2000);
        }
    };

    return (
        <div className="flex items-center gap-2">
            <button
                type="button"
                onClick={handleWhatsAppShare}
                className="inline-flex items-center gap-2 h-10 px-4 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white text-sm font-semibold transition-colors shadow-sm"
            >
                <Share2 className="w-4 h-4" />
                <span>Share on WhatsApp</span>
            </button>
            <button
                type="button"
                onClick={handleCopy}
                className="inline-flex items-center gap-1.5 h-10 px-3 rounded-lg border border-border bg-card hover:bg-muted text-foreground text-xs font-semibold transition-colors"
            >
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : null}
                <span>{copied ? "Copied" : "Copy Alert"}</span>
            </button>
        </div>
    );
}

