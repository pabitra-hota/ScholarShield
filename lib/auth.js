import crypto from "crypto";
import { cookies } from "next/headers";
import { prisma } from "./prisma";
const SESSION_COOKIE_NAME = "scholarshield_session";
const SESSION_DURATION_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
/**
 * Hashes a plaintext password using Node crypto scrypt with a cryptographically secure random salt.
 */
export async function hashPassword(password) {
    return new Promise((resolve, reject) => {
        const salt = crypto.randomBytes(16).toString("hex");
        crypto.scrypt(password, salt, 64, (err, derivedKey) => {
            if (err)
                reject(err);
            resolve(`${salt}:${derivedKey.toString("hex")}`);
        });
    });
}
/**
 * Verifies a password against a stored salt:hash string using constant-time comparison.
 */
export async function verifyPassword(password, storedHash) {
    return new Promise((resolve) => {
        const parts = storedHash.split(":");
        if (parts.length !== 2) {
            resolve(false);
            return;
        }
        const [salt, key] = parts;
        crypto.scrypt(password, salt, 64, (err, derivedKey) => {
            if (err) {
                resolve(false);
                return;
            }
            try {
                const keyBuffer = Buffer.from(key, "hex");
                const match = crypto.timingSafeEqual(keyBuffer, derivedKey);
                resolve(match);
            }
            catch {
                resolve(false);
            }
        });
    });
}
/**
 * Creates a new active session token in the database for the given user.
 */
export async function createSession(userId) {
    const token = crypto.randomBytes(32).toString("hex");
    const expiresAt = new Date(Date.now() + SESSION_DURATION_MS);
    await prisma.session.create({
        data: {
            token,
            userId,
            expiresAt,
        },
    });
    return { token, expiresAt };
}
/**
 * Validates a session token. Returns the authenticated user if valid, or null.
 */
export async function validateSession(token) {
    if (!token)
        return null;
    const session = await prisma.session.findUnique({
        where: { token },
        include: {
            user: {
                select: {
                    id: true,
                    email: true,
                    name: true,
                    role: true,
                    createdAt: true,
                },
            },
        },
    });
    if (!session)
        return null;
    // Check if session has expired
    if (session.expiresAt.getTime() < Date.now()) {
        // Delete expired session
        await prisma.session.delete({ where: { token } }).catch(() => { });
        return null;
    }
    return session.user;
}
/**
 * Deletes a session token from the database.
 */
export async function deleteSession(token) {
    if (!token)
        return;
    await prisma.session.delete({ where: { token } }).catch(() => { });
}
/**
 * Reads the current authenticated user from a NextRequest (or returns null).
 */
export async function getSessionUser(req) {
    const token = req?.cookies?.get(SESSION_COOKIE_NAME)?.value;
    return validateSession(token);
}
/**
 * Reads the current authenticated user inside a Next.js Server Component.
 */
export async function getServerSessionUser() {
    try {
        const cookieStore = await cookies();
        const token = cookieStore.get(SESSION_COOKIE_NAME)?.value;
        return validateSession(token);
    }
    catch {
        return null;
    }
}
/**
 * Checks on the server that the request comes from a signed-in ADMIN.
 * Returns { user } when allowed, otherwise { error, status } to send back.
 */
export async function requireAdmin(req) {
    const user = await getSessionUser(req);
    if (!user)
        return { error: "Please sign in.", status: 401 };
    if (user.role !== "ADMIN")
        return { error: "Administrator access required.", status: 403 };
    return { user };
}
/**
 * Verifies same-origin headers on cookie-authenticated state-changing requests.
 * Rejects mismatched Origin/Referer, "null" Origin, and cross-site Fetch Metadata.
 */
export function verifySameOrigin(req) {
    const secFetchSite = req.headers.get("sec-fetch-site");
    if (secFetchSite === "cross-site") {
        return { ok: false, error: "Cross-site requests are not allowed.", status: 403 };
    }
    const allowedOrigins = new Set();
    const host = req.headers.get("x-forwarded-host") || req.headers.get("host");
    const proto = req.headers.get("x-forwarded-proto") || req.nextUrl?.protocol?.replace(":", "") || "http";
    if (host) {
        allowedOrigins.add(`${proto}://${host}`);
    }
    if (req.nextUrl?.origin && req.nextUrl.origin !== "null") {
        allowedOrigins.add(req.nextUrl.origin);
    }
    if (process.env.NEXT_PUBLIC_APP_URL) {
        try {
            allowedOrigins.add(new URL(process.env.NEXT_PUBLIC_APP_URL).origin);
        }
        catch {
            // ignore invalid configured URL
        }
    }
    const origin = req.headers.get("origin");
    if (origin !== null) {
        if (origin === "null") {
            return { ok: false, error: "Null origin is not allowed.", status: 403 };
        }
        try {
            const parsedOrigin = new URL(origin).origin;
            if (!allowedOrigins.has(parsedOrigin)) {
                return { ok: false, error: "Origin mismatch.", status: 403 };
            }
        }
        catch {
            return { ok: false, error: "Invalid Origin header.", status: 403 };
        }
        return { ok: true };
    }
    const referer = req.headers.get("referer");
    if (referer) {
        try {
            const parsedReferer = new URL(referer).origin;
            if (!allowedOrigins.has(parsedReferer)) {
                return { ok: false, error: "Referer origin mismatch.", status: 403 };
            }
        }
        catch {
            return { ok: false, error: "Invalid Referer header.", status: 403 };
        }
    }
    return { ok: true };
}
export { SESSION_COOKIE_NAME, SESSION_DURATION_MS };
