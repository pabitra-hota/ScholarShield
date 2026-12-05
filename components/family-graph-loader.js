"use client";

import dynamic from "next/dynamic";

// Syllabus: Lazy load the SVG graph component using next/dynamic inside a Client Component
const FamilyGraph = dynamic(() => import("./family-graph"), {
    ssr: false,
    loading: () => (
        <div className="h-72 rounded-xl border border-border bg-muted/30 animate-pulse flex items-center justify-center text-xs text-muted-foreground">
            Loading Scam DNA connection graph...
        </div>
    ),
});

export function FamilyGraphLoader({ members, links }) {
    return <FamilyGraph members={members} links={links} />;
}

