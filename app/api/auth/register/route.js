import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "../../../../lib/prisma";
import { hashPassword, buildAuthResponse, getClientIp } from "../../../../lib/auth";
import { checkRateLimit } from "../../../../lib/rate-limit";

const registerSchema = z.object({
    name: z
        .string()
        .trim()
        .min(2, { message: "Full name must be at least 2 characters." })
        .max(80, { message: "Full name must be 80 characters or fewer." }),
    email: z.string().trim().email({ message: "Please provide a valid email address." }),
    password: z
        .string()
        .min(6, { message: "Password must be at least 6 characters." })
        .max(128, { message: "Password must be 128 characters or fewer." }),
});

/**
 * Registers a new student user account in the database and opens a session cookie.
 */
export async function POST(req) {
    try {
        const clientIp = getClientIp(req);
        const { allowed } = checkRateLimit(`auth-register-${clientIp}`, 10, 60 * 1000);
        if (!allowed) {
            return NextResponse.json(
                { error: "Too many sign-up attempts. Please wait 1 minute before trying again." },
                { status: 429 }
            );
        }

        const body = await req.json();
        const parseResult = registerSchema.safeParse(body);
        if (!parseResult.success) {
            return NextResponse.json(
                { error: parseResult.error.errors[0]?.message || "Invalid registration details." },
                { status: 400 }
            );
        }

        const { name, email, password } = parseResult.data;
        const normalizedEmail = email.toLowerCase();

        const existingUser = await prisma.user.findUnique({
            where: { email: normalizedEmail },
            select: { id: true },
        });
        if (existingUser) {
            return NextResponse.json(
                { error: "An account with this email already exists. Please log in instead." },
                { status: 409 }
            );
        }

        const passwordHash = await hashPassword(password);
        const user = await prisma.user.create({
            data: {
                name,
                email: normalizedEmail,
                passwordHash,
                role: "USER", // Never trust any client-supplied role
            },
        });

        return await buildAuthResponse(req, user, "Account created successfully.", 201);
    }
    catch (err) {
        if (err?.code === "P2002") {
            return NextResponse.json(
                { error: "An account with this email already exists. Please log in instead." },
                { status: 409 }
            );
        }
        console.error("API /api/auth/register error:", err);
        return NextResponse.json(
            { error: "Unable to create your account right now. Please try again." },
            { status: 500 }
        );
    }
}

