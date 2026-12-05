const ipMap = new Map();
// Clean expired entries every 5 minutes to prevent memory leak
setInterval(() => {
    const now = Date.now();
    for (const [key, entry] of ipMap.entries()) {
        if (entry.resetAt <= now) {
            ipMap.delete(key);
        }
    }
}, 5 * 60 * 1000);

/**
 * Extracts the client IP only from headers guaranteed by the deployment platform
 * (never blindly trusting client-supplied x-forwarded-for[0]).
 */
export function getClientIp(req) {
    if (process.env.VERCEL === "1") {
        const vercelIp = req.headers.get("x-vercel-forwarded-for")?.split(",")[0]?.trim();
        if (vercelIp)
            return vercelIp;
        const realIp = req.headers.get("x-real-ip")?.trim();
        if (realIp)
            return realIp;
    }
    if (process.env.TRUST_PROXY === "true") {
        const realIp = req.headers.get("x-real-ip")?.trim();
        if (realIp)
            return realIp;
        const xff = req.headers.get("x-forwarded-for");
        if (xff) {
            const hops = xff.split(",").map((part) => part.trim()).filter(Boolean);
            if (hops.length > 0) {
                return hops[hops.length - 1];
            }
        }
    }
    if (req.ip)
        return req.ip;
    return "untrusted-client";
}

/**
 * In-memory sliding rate limiter.
 * @param key Identifier (e.g. client IP)
 * @param limit Max requests allowed in window
 * @param windowMs Time window in milliseconds (default 60 seconds)
 */
export function checkRateLimit(key, limit = 30, windowMs = 60 * 1000) {
    const now = Date.now();
    const entry = ipMap.get(key);
    if (!entry || entry.resetAt <= now) {
        ipMap.set(key, { count: 1, resetAt: now + windowMs });
        return { allowed: true, remaining: limit - 1 };
    }
    if (entry.count >= limit) {
        return { allowed: false, remaining: 0 };
    }
    entry.count++;
    return { allowed: true, remaining: limit - entry.count };
}

/**
 * Clears in-memory rate limit buckets (used for test isolation).
 */
export function clearRateLimits() {
    ipMap.clear();
}
