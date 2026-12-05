"use client";

import { useEffect, useOptimistic, useState, useTransition } from "react";
import { Hand } from "lucide-react";
import { incrementMeTooAction } from "@/app/family/[familyId]/actions";

// Syllabus: Client Component using React 19 useOptimistic with a Server Action
export function MeTooButton({ familyId, initialCount }) {
    const [serverCount, setServerCount] = useState(initialCount);
    const [optimisticCount, addOptimistic] = useOptimistic(
        serverCount,
        (current, delta) => current + delta
    );
    const [clicked, setClicked] = useState(false);
    const [statusNote, setStatusNote] = useState(null);
    const [isPending, startTransition] = useTransition();

    useEffect(() => {
        try {
            const raw = localStorage.getItem("scholarshield_metoo_ui");
            const ids = raw ? JSON.parse(raw) : [];
            if (Array.isArray(ids) && ids.includes(familyId)) {
                // eslint-disable-next-line react-hooks/set-state-in-effect -- sync client UI hint after mount
                setClicked(true);
            }
        } catch {
            // ignore storage errors
        }
    }, [familyId]);

    const handleClick = () => {
        if (clicked || isPending) return;
        setStatusNote(null);

        startTransition(async () => {
            addOptimistic(1);
            const result = await incrementMeTooAction(familyId);
            if (result?.ok) {
                setServerCount(result.count);
                setClicked(true);
                try {
                    const raw = localStorage.getItem("scholarshield_metoo_ui");
                    const ids = raw ? JSON.parse(raw) : [];
                    const next = Array.from(new Set([...(Array.isArray(ids) ? ids : []), familyId])).slice(-50);
                    localStorage.setItem("scholarshield_metoo_ui", JSON.stringify(next));
                } catch {
                    // ignore
                }
            } else if (result?.alreadyClicked) {
                setServerCount(result.count);
                setClicked(true);
                setStatusNote("Already counted from this browser.");
            } else {
                setStatusNote(result?.error || "Could not record click.");
            }
        });
    };

    return (
        <div className="flex flex-col items-start gap-1">
            <button
                type="button"
                onClick={handleClick}
                disabled={clicked || isPending}
                className={`inline-flex items-center gap-2 h-10 px-4 rounded-lg text-sm font-semibold transition-colors ${
                    clicked
                        ? "bg-amber-500/15 text-amber-700 dark:text-amber-300 border border-amber-500/30 cursor-default"
                        : "bg-primary text-white hover:bg-primary/90 shadow-sm"
                }`}
            >
                <Hand className="w-4 h-4" />
                <span>{clicked ? "I got this too (Recorded)" : "I got this too"}</span>
                <span className="px-2 py-0.5 rounded-full text-xs font-bold bg-black/15 dark:bg-white/15">
                    {optimisticCount}
                </span>
            </button>
            {statusNote && <span className="text-xs text-muted-foreground">{statusNote}</span>}
        </div>
    );
}

