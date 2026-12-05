import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "../../../../lib/prisma";
import { verifyPassword, buildAuthResponse, getClientIp } from "../../../../lib/auth";
import { checkRateLimit } from "../../../../lib/rate-limit";
const loginSchema = z.object({
    email: z.string().trim().email({ message: "Please provide a valid email address." }),
    password: z.string().min(6, { message: "Password must be at least 6 characters." }),
});
export async function POST(req) {
    try {
        const clientIp = getClientIp(req);
        // Strict authentication rate limiting: 5 attempts per 60 seconds
        const { allowed } = checkRateLimit(`auth-login-${clientIp}`, 5, 60 * 1000);
        if (!allowed) {
            return NextResponse.json({ error: "Too many login attempts. Please wait 1 minute before trying again." }, { status: 429 });
        }
        const body = await req.json();
        const parseResult = loginSchema.safeParse(body);
        if (!parseResult.success) {
            return NextResponse.json({ error: parseResult.error.errors[0]?.message || "Invalid input parameters." }, { status: 400 });
        }
        const { email, password } = parseResult.data;
        const normalizedEmail = email.toLowerCase();
        // Look up user
        const user = await prisma.user.findUnique({
            where: { email: normalizedEmail },
        });
        if (!user) {
            // Use uniform message to avoid account enumeration
            return NextResponse.json({ error: "Invalid email or password. Please check your credentials." }, { status: 401 });
        }
        // Verify password hash
        const isValid = await verifyPassword(password, user.passwordHash);
        if (!isValid) {
            return NextResponse.json({ error: "Invalid email or password. Please check your credentials." }, { status: 401 });
        }
        return await buildAuthResponse(req, user, "Authentication successful.", 200);
    }
    catch (err) {
        console.error("API /api/auth/login error:", err);
        return NextResponse.json({ error: "An unexpected authentication error occurred." }, { status: 500 });
    }
}
