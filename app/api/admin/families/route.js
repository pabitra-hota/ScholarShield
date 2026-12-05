import { NextResponse } from "next/server";
import { revalidatePath } from "next/cache";
import { z } from "zod";
import { prisma } from "@/lib/prisma";
import { requireAdmin, verifySameOrigin } from "@/lib/auth";
import { getAdminFamiliesList } from "@/lib/dna/family";

const familyModerationSchema = z.object({
    familyId: z.string().trim().min(1, { message: "familyId is required" }),
    action: z.enum(["APPROVE", "REJECT", "PENDING"]),
    notes: z.string().trim().optional(),
});

function safeRevalidate(targetPath) {
    try {
        revalidatePath(targetPath);
    }
    catch {
        // Ignored when called outside an active Next.js request store (e.g. unit tests)
    }
}

export async function GET(req) {
    try {
        const auth = await requireAdmin(req);
        if (auth.error) {
            return NextResponse.json({ error: auth.error }, { status: auth.status });
        }

        const status = req.nextUrl.searchParams.get("status")?.toUpperCase();
        const families = await getAdminFamiliesList(status);
        return NextResponse.json({ families });
    }
    catch (err) {
        console.error("API /api/admin/families GET error:", err);
        return NextResponse.json({ error: "Failed to fetch scam families" }, { status: 500 });
    }
}

export async function PATCH(req) {
    try {
        const originCheck = verifySameOrigin(req);
        if (!originCheck.ok) {
            return NextResponse.json({ error: originCheck.error }, { status: originCheck.status });
        }

        const auth = await requireAdmin(req);
        if (auth.error) {
            return NextResponse.json({ error: auth.error }, { status: auth.status });
        }

        const body = await req.json();
        const parsed = familyModerationSchema.safeParse(body);
        if (!parsed.success) {
            return NextResponse.json(
                { error: parsed.error.errors[0]?.message || "Invalid request payload" },
                { status: 400 }
            );
        }

        const { familyId, action, notes } = parsed.data;
        const existing = await prisma.scamFamily.findUnique({
            where: { id: familyId },
            select: { id: true, status: true, summary: true },
        });
        if (!existing) {
            return NextResponse.json({ error: "Scam family not found" }, { status: 404 });
        }

        const nextStatus = action === "APPROVE" ? "APPROVED" : action === "REJECT" ? "REJECTED" : "PENDING";
        const updated = await prisma.scamFamily.update({
            where: { id: familyId },
            data: {
                status: nextStatus,
                summary: notes ? `${existing.summary ? existing.summary + " | " : ""}${notes}` : existing.summary,
            },
            select: { id: true, status: true },
        });

        safeRevalidate("/family");
        safeRevalidate(`/family/${updated.id}`);
        safeRevalidate("/admin");

        return NextResponse.json({
            success: true,
            id: updated.id,
            status: updated.status,
            message: `Campaign status updated to ${updated.status}.`,
        });
    }
    catch (err) {
        console.error("API /api/admin/families PATCH error:", err);
        return NextResponse.json({ error: "Failed to moderate scam family" }, { status: 500 });
    }
}
