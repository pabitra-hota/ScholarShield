import { NextResponse } from "next/server";
import { getMaskedFamilyData } from "@/lib/scam-dna-db";

// Syllabus: Dynamic Route Handler (GET /api/family/[familyId]) returning masked Scam DNA JSON
export async function GET(_req, { params }) {
    try {
        const { familyId } = await params;
        const family = await getMaskedFamilyData(familyId);
        if (!family) {
            return NextResponse.json({ error: "Scam family not found" }, { status: 404 });
        }
        return NextResponse.json({ family });
    }
    catch (err) {
        console.error("API /api/family/[familyId] error:", err);
        return NextResponse.json({ error: "Failed to load scam family" }, { status: 500 });
    }
}

