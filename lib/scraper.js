import * as cheerio from "cheerio";
import dns from "dns";
import http from "http";
import https from "https";
import * as net from "net";
// Maximum allowed payload size: 2MB
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
// Fetch timeout: 3 seconds (fast failure for unreachable hosts without blocking UI or tests)
const FETCH_TIMEOUT_MS = 3000;
// Maximum redirect hops allowed
const MAX_REDIRECTS = 5;
/**
 * Validates whether an IP address is private, loopback, or reserved (SSRF guard).
 * Supports IPv4, standard IPv6, and IPv4-mapped IPv6 representations.
 */
export function isPrivateOrReservedIp(rawIp) {
    if (!rawIp)
        return true;
    // Normalize: strip outer brackets if present (e.g. "[::1]" -> "::1")
    const ip = rawIp.trim().replace(/^\[|\]$/g, "").toLowerCase();
    // Handle special loopback names
    if (ip === "localhost" || ip === "::1" || ip === "0.0.0.0")
        return true;
    // Handle IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1 or ::ffff:7f00:1)
    if (ip.startsWith("::ffff:")) {
        const rest = ip.slice(7);
        // If dotted-decimal format (::ffff:127.0.0.1)
        if (rest.includes(".")) {
            return isPrivateOrReservedIp(rest);
        }
        // If hex format (::ffff:7f00:1)
        const hexParts = rest.split(":");
        if (hexParts.length === 2) {
            const high = parseInt(hexParts[0], 16);
            const low = parseInt(hexParts[1], 16);
            if (!isNaN(high) && !isNaN(low)) {
                const a = (high >> 8) & 0xff;
                const b = high & 0xff;
                const c = (low >> 8) & 0xff;
                const d = low & 0xff;
                return isPrivateOrReservedIp(`${a}.${b}.${c}.${d}`);
            }
        }
        return true; // Malformed or unrecognized IPv4-mapped IPv6 is blocked for safety
    }
    // IPv4 checks
    const ipv4Parts = ip.split(".").map(Number);
    if (ipv4Parts.length === 4 && ipv4Parts.every((p) => !isNaN(p) && p >= 0 && p <= 255)) {
        const [a, b] = ipv4Parts;
        // 0.0.0.0/8 (Current network)
        if (a === 0)
            return true;
        // 127.0.0.0/8 (Loopback)
        if (a === 127)
            return true;
        // 10.0.0.0/8 (RFC1918 Private)
        if (a === 10)
            return true;
        // 172.16.0.0/12 (RFC1918 Private: 172.16.0.0 - 172.31.255.255)
        if (a === 172 && b >= 16 && b <= 31)
            return true;
        // 192.168.0.0/16 (RFC1918 Private)
        if (a === 192 && b === 168)
            return true;
        // 169.254.0.0/16 (Link Local / Cloud Metadata endpoint 169.254.169.254)
        if (a === 169 && b === 254)
            return true;
        // 100.64.0.0/10 (Carrier-Grade NAT / Shared Address Space)
        if (a === 100 && b >= 64 && b <= 127)
            return true;
        // 100.100.100.200 (Alibaba Cloud metadata IP)
        if (ip === "100.100.100.200")
            return true;
        // 192.0.0.0/24 (IETF Protocol Assignments)
        if (a === 192 && b === 0 && ipv4Parts[2] === 0)
            return true;
        // 192.0.2.0/24 (TEST-NET-1)
        if (a === 192 && b === 0 && ipv4Parts[2] === 2)
            return true;
        // 198.51.100.0/24 (TEST-NET-2)
        if (a === 198 && b === 51 && ipv4Parts[2] === 100)
            return true;
        // 203.0.113.0/24 (TEST-NET-3)
        if (a === 203 && b === 0 && ipv4Parts[2] === 113)
            return true;
        // 224.0.0.0/4 (Multicast)
        if (a >= 224 && a <= 239)
            return true;
        // 240.0.0.0/4 (Reserved / Future Use)
        if (a >= 240)
            return true;
        // 255.255.255.255 (Broadcast)
        if (ip === "255.255.255.255")
            return true;
    }
    // IPv6 checks
    if (net.isIPv6(ip) || ip.includes(":")) {
        // ::1 / Loopback
        if (ip === "::1" || /^0*(:0*)*:1$/.test(ip))
            return true;
        // :: (Unspecified)
        if (ip === "::" || /^0*(:0*)*$/.test(ip))
            return true;
        // fe80::/10 (Link-local unicast)
        if (/^fe[89ab]/i.test(ip))
            return true;
        // fc00::/7 (Unique local address: fc00:: - fdff::)
        if (/^f[cd]/i.test(ip))
            return true;
        // ff00::/8 (Multicast)
        if (/^ff/i.test(ip))
            return true;
        // 2001:db8::/32 (Documentation)
        if (ip.startsWith("2001:db8:") || ip.startsWith("2001:0db8:"))
            return true;
    }
    return false;
}
/**
 * Validates whether a given URL is safe to fetch (blocks SSRF attacks).
 */
export async function validateSafeUrl(rawUrl) {
    try {
        const parsed = new URL(rawUrl);
        // Only allow HTTP and HTTPS
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
            return { safe: false, reason: `Invalid protocol '${parsed.protocol}'. Only http: and https: are allowed.` };
        }
        const hostname = parsed.hostname.toLowerCase();
        // Block localhost names, internal TLDs, and cloud metadata hostnames
        if (hostname === "localhost" ||
            hostname.endsWith(".localhost") ||
            hostname.endsWith(".local") ||
            hostname.endsWith(".internal") ||
            hostname.endsWith(".arpa") ||
            hostname === "metadata.google.internal" ||
            hostname === "instance-data") {
            return { safe: false, reason: "Access to local, internal, or cloud metadata hosts is strictly forbidden." };
        }
        // Direct IP address check (handles literal IPs in URLs)
        const normalizedHost = hostname.replace(/^\[|\]$/g, "");
        if (isPrivateOrReservedIp(normalizedHost)) {
            return { safe: false, reason: "Access to private, loopback, or reserved IP addresses is prohibited." };
        }
        const literalIpFamily = net.isIP(normalizedHost);
        if (literalIpFamily !== 0) {
            return {
                safe: true,
                parsedUrl: parsed,
                resolvedAddress: normalizedHost,
                resolvedFamily: literalIpFamily,
            };
        }
        // Resolve domain via DNS to prevent DNS rebinding or private IP resolution (fail closed)
        let resolvedList;
        try {
            resolvedList = await dns.promises.lookup(hostname, { all: true });
        }
        catch {
            return { safe: false, reason: "DNS lookup failed for hostname; refusing connection." };
        }
        if (!Array.isArray(resolvedList) || resolvedList.length === 0) {
            return { safe: false, reason: "DNS lookup returned no addresses; refusing connection." };
        }
        for (const record of resolvedList) {
            if (isPrivateOrReservedIp(record.address)) {
                return { safe: false, reason: `Resolved IP (${record.address}) is in a private/reserved network.` };
            }
        }
        const primary = resolvedList[0];
        const family = primary.family || (net.isIPv6(primary.address) ? 6 : 4);
        return {
            safe: true,
            parsedUrl: parsed,
            resolvedAddress: primary.address,
            resolvedFamily: family,
        };
    }
    catch (err) {
        const message = err instanceof Error ? err.message : "Malformed URL";
        return { safe: false, reason: `Malformed URL: ${message}` };
    }
}
/**
 * Extracts clean, visible text, links, metadata, and form inputs from raw HTML.
 */
export function extractDataFromHtml(html, pageUrl) {
    const $ = cheerio.load(html);
    // Extract page title
    const title = $("title").first().text().trim() || $('meta[property="og:title"]').attr("content")?.trim() || "";
    // Extract meta description
    const metaDescription = $('meta[name="description"]').attr("content")?.trim() ||
        $('meta[property="og:description"]').attr("content")?.trim() ||
        "";
    // Detect forms & input elements
    const forms = $("form");
    const formsDetected = forms.length > 0;
    const formFields = [];
    $("input, select, textarea").each((_, el) => {
        const name = $(el).attr("name") || $(el).attr("id") || $(el).attr("placeholder");
        if (name)
            formFields.push(name.toLowerCase());
    });
    // Extract outbound links
    const outboundLinks = [];
    $("a[href]").each((_, el) => {
        const href = $(el).attr("href");
        if (href && (href.startsWith("http://") || href.startsWith("https://"))) {
            outboundLinks.push(href);
        }
    });
    // Extract contact emails from mailto: links and raw text
    const emailSet = new Set();
    $('a[href^="mailto:"]').each((_, el) => {
        const href = $(el).attr("href");
        if (href) {
            const email = href.replace(/^mailto:/i, "").split("?")[0].trim().toLowerCase();
            if (email)
                emailSet.add(email);
        }
    });
    // Remove non-content elements before getting text
    $("script, style, noscript, svg, iframe").remove();
    const bodyText = $("body").text() || $.text();
    // Clean redundant whitespace
    const cleanVisibleText = bodyText
        .replace(/[\r\n\t]+/g, " ")
        .replace(/\s{2,}/g, " ")
        .trim();
    // Find regex emails in text as well
    const emailRegex = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
    const foundInText = cleanVisibleText.match(emailRegex) || [];
    for (const email of foundInText) {
        emailSet.add(email.toLowerCase());
    }
    return {
        title,
        metaDescription,
        visibleText: cleanVisibleText,
        outboundLinks: Array.from(new Set(outboundLinks)).slice(0, 30),
        contactEmails: Array.from(emailSet),
        formsDetected,
        formFields: Array.from(new Set(formFields)).slice(0, 20),
        sslValid: pageUrl ? pageUrl.startsWith("https://") : true,
    };
}
/**
 * Creates a custom net/tls lookup callback pinned to a single pre-validated IP
 * so the socket cannot re-resolve DNS (prevents DNS rebinding).
 */
function createPinnedLookup(address, family) {
    return (_hostname, opts, callback) => {
        if (typeof opts === "function") {
            return opts(null, address, family);
        }
        if (opts && opts.all) {
            return callback(null, [{ address, family }]);
        }
        return callback(null, address, family);
    };
}

/**
 * Performs a single HTTP/HTTPS request pinned to the validated IP address.
 */
function requestPinnedUrl(targetUrl, resolvedAddress, resolvedFamily, timeoutMs) {
    return new Promise((resolve, reject) => {
        const transport = targetUrl.protocol === "https:" ? https : http;
        const req = transport.request(
            {
                protocol: targetUrl.protocol,
                hostname: targetUrl.hostname,
                port: targetUrl.port || undefined,
                path: `${targetUrl.pathname}${targetUrl.search}`,
                method: "GET",
                lookup: createPinnedLookup(resolvedAddress, resolvedFamily),
                headers: {
                    "User-Agent": "ScholarShield-Verification-Bot/1.0 (+https://scholarshield.org)",
                    Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                },
            },
            (res) => {
                const status = res.statusCode || 0;
                const statusText = res.statusMessage || "";
                const headers = res.headers || {};

                // Return redirect response headers without waiting for a body
                if ([301, 302, 303, 307, 308].includes(status)) {
                    res.resume?.();
                    resolve({ status, statusText, headers, bodyBuffer: Buffer.alloc(0) });
                    return;
                }

                const chunks = [];
                let totalBytes = 0;
                let tooLarge = false;

                res.on("data", (chunk) => {
                    totalBytes += chunk.length;
                    if (totalBytes > MAX_RESPONSE_BYTES) {
                        tooLarge = true;
                        res.destroy();
                        reject(new Error(`Response exceeded maximum size limit of 2MB (${(totalBytes / 1024 / 1024).toFixed(1)}MB)`));
                        return;
                    }
                    chunks.push(chunk);
                });

                res.on("end", () => {
                    if (!tooLarge) {
                        resolve({
                            status,
                            statusText,
                            headers,
                            bodyBuffer: Buffer.concat(chunks),
                        });
                    }
                });

                res.on("error", (err) => {
                    if (!tooLarge) reject(err);
                });
            }
        );

        req.setTimeout(timeoutMs, () => {
            req.destroy(new Error("Request timed out"));
        });
        req.on("error", reject);
        req.end();
    });
}

/**
 * Safely fetches an external URL with SSRF protection, DNS-rebinding pinning, size limits, and timeout.
 */
export async function scrapeScholarshipPage(rawUrl) {
    const validation = await validateSafeUrl(rawUrl);
    if (!validation.safe || !validation.parsedUrl || !validation.resolvedAddress) {
        return {
            url: rawUrl,
            visibleText: "",
            outboundLinks: [],
            contactEmails: [],
            formsDetected: false,
            fetchError: validation.reason || "URL failed security validation",
        };
    }
    let currentUrl = validation.parsedUrl;
    let currentIp = validation.resolvedAddress;
    let currentFamily = validation.resolvedFamily || 4;
    let redirectCount = 0;
    try {
        let response;
        while (true) {
            response = await requestPinnedUrl(currentUrl, currentIp, currentFamily, FETCH_TIMEOUT_MS);
            // Handle HTTP redirects (301, 302, 303, 307, 308) with strict SSRF validation & new pinned IP
            if ([301, 302, 303, 307, 308].includes(response.status)) {
                redirectCount++;
                if (redirectCount > MAX_REDIRECTS) {
                    return {
                        url: rawUrl,
                        domain: currentUrl.hostname,
                        protocol: currentUrl.protocol,
                        visibleText: "",
                        outboundLinks: [],
                        contactEmails: [],
                        formsDetected: false,
                        fetchError: `Exceeded maximum allowed redirect hops (${MAX_REDIRECTS}). Potential redirect loop or SSRF vector.`,
                    };
                }
                const locationHeader = response.headers.location;
                const locationValue = Array.isArray(locationHeader) ? locationHeader[0] : locationHeader;
                if (!locationValue) {
                    return {
                        url: rawUrl,
                        domain: currentUrl.hostname,
                        protocol: currentUrl.protocol,
                        visibleText: "",
                        outboundLinks: [],
                        contactEmails: [],
                        formsDetected: false,
                        fetchError: `Redirect response missing 'Location' header.`,
                    };
                }
                // Resolve redirect URL (handles relative and absolute URLs)
                const nextUrl = new URL(locationValue, currentUrl);
                // Re-validate target URL and resolve DNS before following redirect
                const redirectCheck = await validateSafeUrl(nextUrl.toString());
                if (!redirectCheck.safe || !redirectCheck.parsedUrl || !redirectCheck.resolvedAddress) {
                    return {
                        url: rawUrl,
                        domain: nextUrl.hostname,
                        protocol: nextUrl.protocol,
                        visibleText: "",
                        outboundLinks: [],
                        contactEmails: [],
                        formsDetected: false,
                        fetchError: `SSRF Blocked: Unsafe redirect to ${nextUrl.toString()} (${redirectCheck.reason})`,
                    };
                }
                currentUrl = redirectCheck.parsedUrl;
                currentIp = redirectCheck.resolvedAddress;
                currentFamily = redirectCheck.resolvedFamily || 4;
                continue;
            }
            break;
        }
        if (response.status < 200 || response.status >= 300) {
            return {
                url: rawUrl,
                domain: currentUrl.hostname,
                protocol: currentUrl.protocol,
                visibleText: "",
                outboundLinks: [],
                contactEmails: [],
                formsDetected: false,
                httpStatus: response.status,
                fetchError: `HTTP Error: Received status ${response.status} ${response.statusText}`,
            };
        }
        const rawContentType = response.headers["content-type"];
        const contentType = (Array.isArray(rawContentType) ? rawContentType[0] : rawContentType) || "";
        if (!contentType.includes("text/html") && !contentType.includes("application/xhtml+xml")) {
            return {
                url: rawUrl,
                domain: currentUrl.hostname,
                protocol: currentUrl.protocol,
                visibleText: "",
                outboundLinks: [],
                contactEmails: [],
                formsDetected: false,
                fetchError: `Unsupported content-type: ${contentType}`,
            };
        }
        const html = response.bodyBuffer.toString("utf-8");
        const extracted = extractDataFromHtml(html, rawUrl);
        return {
            url: rawUrl,
            domain: currentUrl.hostname,
            protocol: currentUrl.protocol,
            httpStatus: response.status,
            ...extracted,
        };
    }
    catch (err) {
        const message = err instanceof Error ? err.message : "Network error";
        return {
            url: rawUrl,
            domain: currentUrl.hostname,
            protocol: currentUrl.protocol,
            visibleText: "",
            outboundLinks: [],
            contactEmails: [],
            formsDetected: false,
            fetchError: `Failed to fetch page: ${message}`,
        };
    }
}
