"use client";
import dynamic from "next/dynamic";

const LazyFamilyGraph = dynamic(
    () => import("./family-graph").then((mod) => mod.FamilyGraph),
    {
        ssr: false,
        loading: () => (
            <div className="h-64 w-full rounded-2xl border border-border bg-muted/30 animate-pulse flex items-center justify-center text-xs text-muted-foreground">
                Loading Scam DNA connection graph...
            </div>
        ),
    }
);

export function FamilyGraphLoader({ graph }) {
    return <LazyFamilyGraph graph={graph}/>;
}
