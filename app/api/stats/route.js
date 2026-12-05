import { NextResponse } from "next/server";
import { getDashboardStats } from "@/lib/stats";

export async function GET() {
    try {
        const stats = await getDashboardStats();
        return NextResponse.json(stats);
    }
    catch (err) {
        console.error("API /api/stats error:", err);
        return NextResponse.json({ error: "Failed to fetch dashboard statistics" }, { status: 500 });
    }
}
