"use server";

import { cookies } from "next/headers";
import { revalidatePath } from "next/cache";
import { z } from "zod";
import { prisma } from "@/lib/prisma";

const COOKIE_NAME = "scholarshield_metoo";
const meTooSchema = z.object({
    familyId: z.string().trim().min(1, "Invalid family ID"),
});

function parseCookieList(raw) {
    if (!raw) return [];
    try {
        const parsed = JSON.parse(raw);
        return Array.isArray(parsed) ? parsed.filter((x) => typeof x === "string") : [];
    } catch {
        return [];
    }
}

// Syllabus: Server Action with Zod validation, async cookies(), and revalidatePath (ISR invalidation)
export async function incrementMeTooAction(familyIdInput) {
    const parsed = meTooSchema.safeParse({ familyId: familyIdInput });
    if (!parsed.success) {
        return { ok: false, error: "Invalid family ID." };
    }
    const { familyId } = parsed.data;

    const existing = await prisma.scamFamily.findUnique({
        where: { id: familyId },
        select: { id: true, meTooCount: true },
    });
    if (!existing) {
        return { ok: false, error: "Family not found." };
    }

    // Read cookie to prevent simple repeat clicks (note: cookie-based limit is not abuse-proof)
    const cookieStore = await cookies();
    const voted = parseCookieList(cookieStore.get(COOKIE_NAME)?.value);
    if (voted.includes(familyId)) {
        return {
            ok: false,
            alreadyClicked: true,
            count: existing.meTooCount,
        };
    }

    const updated = await prisma.scamFamily.update({
        where: { id: familyId },
        data: { meTooCount: { increment: 1 } },
        select: { meTooCount: true },
    });

    const nextVoted = Array.from(new Set([...voted, familyId])).slice(-50);
    cookieStore.set(COOKIE_NAME, JSON.stringify(nextVoted), {
        httpOnly: true,
        sameSite: "lax",
        path: "/",
        maxAge: 60 * 60 * 24 * 30, // 30 days
    });

    // Syllabus: On-demand ISR revalidation via revalidatePath
    revalidatePath("/family");
    revalidatePath(`/family/${familyId}`);

    return {
        ok: true,
        alreadyClicked: false,
        count: updated.meTooCount,
    };
}

