import { Loader2 } from "lucide-react";

// Syllabus: Route segment loading.js UI for /family routes
export default function FamilyLoading() {
    return (
        <div className="flex flex-col items-center justify-center min-h-[45vh] gap-3">
            <Loader2 className="w-7 h-7 text-primary animate-spin" />
            <p className="text-xs text-muted-foreground font-medium">
                Loading Scam DNA pattern cluster...
            </p>
        </div>
    );
}

